"""适配器：把各框架的工具调用形状翻译成 PolicyGate 的 Request。

提供三个轻量适配（零依赖、只做结构改写，不 import 任何框架）：

- ``AgentLoopAdapter``   适合任何「循环调工具」的 agent：给一个 call(name, args)
- ``ToolRegistry``       工具名 → (action, resource builder) 的注册表
- ``decorate``           用 gate 包一个普通 Python 函数

示例::

    reg = ToolRegistry()
    reg.register("git_push", "git.push", lambda args: Resource("repo", args["repo"]))

    adapter = AgentLoopAdapter(gate, reg, Principal("codex", {"ops"}))
    result = adapter.call("git_push", {"repo": "acme/api"})   # 被拒绝会抛 ToolDeniedError
"""

from __future__ import annotations

import functools
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..contract.model import Action, Principal, Request, Resource
from ..runtime.errors import ToolDeniedError
from ..runtime.gate import PolicyGate


class ToolRegistry:
    def __init__(self) -> None:
        self._specs: Dict[str, Tuple[str, Callable[[Dict[str, Any]], Resource]]] = {}
        self._handlers: Dict[str, Callable[..., Any]] = {}

    def register(self, name: str, action: str,
                 resource_builder: Optional[Callable[[Dict[str, Any]], Resource]] = None,
                 handler: Optional[Callable[..., Any]] = None) -> "ToolRegistry":
        if not action.strip():
            raise ValueError("action 不能为空")
        builder = resource_builder or (lambda args: Resource(
            "tool", name))
        self._specs[name] = (action, builder)
        if handler is not None:
            self._handlers[name] = handler
        return self

    def names(self) -> List[str]:
        return sorted(self._specs)

    def spec(self, name: str) -> Tuple[str, Callable[[Dict[str, Any]], Resource]]:
        if name not in self._specs:
            raise KeyError("未注册的工具: %s" % name)
        return self._specs[name]

    def handler(self, name: str) -> Optional[Callable[..., Any]]:
        return self._handlers.get(name)


class AgentLoopAdapter:
    """把 gate 塞进「模型提出调用 → 执行」的循环中间。"""

    def __init__(self, gate: PolicyGate, registry: ToolRegistry,
                 principal: Principal, session: str = "",
                 tool_handlers: Optional[Dict[str, Callable[..., Any]]] = None,
                 context: Optional[Dict[str, Any]] = None) -> None:
        self.gate = gate
        self.registry = registry
        self.principal = principal
        self.session = session
        self.context = dict(context or {})
        self.handlers: Dict[str, Callable[..., Any]] = dict(tool_handlers or {})

    def build_request(self, name: str, args: Dict[str, Any]) -> Request:
        action_str, builder = self.registry.spec(name)
        action = Action.parse(action_str)
        resource = builder(args)
        ctx = dict(self.context)
        # 参数里的 ticket 自动带到上下文，供 SOD 条件使用
        if isinstance(args, dict) and "ticket" in args and "ticket" not in ctx:
            ctx["ticket"] = args["ticket"]
        return self.gate.build_request(
            self.principal, action, resource, context=ctx,
            session=self.session, params=args)

    def check(self, name: str, args: Dict[str, Any]) -> Any:
        return self.gate.check(self.build_request(name, args))

    def call(self, name: str, args: Dict[str, Any]) -> Any:
        request = self.build_request(name, args)
        handler = self.handlers.get(name) or self.registry.handler(name)
        if handler is None:
            raise ToolDeniedError(self.gate.check(request), name)
        return self.gate.execute(request, lambda: handler(**args))

    def call_many(self, calls: List[Tuple[str, Dict[str, Any]]]) -> List[Dict[str, Any]]:
        """批量调用；单个被拒绝不中断整批，结果里记录每条的 decision。"""
        out: List[Dict[str, Any]] = []
        for name, args in calls:
            try:
                value = self.call(name, args)
                out.append({"tool": name, "allowed": True, "result": value})
            except ToolDeniedError as exc:
                out.append({"tool": name, "allowed": False,
                            "effect": exc.decision.effect,
                            "reasons": list(exc.decision.reasons)})
            except Exception as exc:  # noqa: BLE001
                out.append({"tool": name, "allowed": True, "error":
                            "%s: %s" % (type(exc).__name__, exc)})
        return out


def decorate(gate: PolicyGate, principal: Principal, action: str,
             resource_of: Callable[..., Resource],
             session: str = ""):
    """函数装饰器：调用前过 gate。 ``resource_of(*args, **kwargs)`` → Resource。"""
    def wrapper(fn: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(fn)
        def inner(*args: Any, **kwargs: Any) -> Any:
            resource = resource_of(*args, **kwargs)
            request = gate.build_request(principal, Action.parse(action),
                                         resource, session=session)
            return gate.execute(request, lambda: fn(*args, **kwargs))
        return inner
    return wrapper
