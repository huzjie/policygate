"""策略求值器：请求 → 决策。纯内存、无 IO、确定性。

评估顺序（这里写死，不留给调用方）：
1. 环境校验：角色展开、时间注入
2. 三段匹配 + 条件求值 → 命中集合
3. 合并：forbid > ask > permit > 默认拒绝
4. 预算/会话这类「运行时约束」由 runtime 层叠加，不在这一步

为什么要「纯函数」：同一请求 + 同一策略集必须得到同一决策，
这是重放和测试的基础。随机数、当前时间、IO 全部从外面传进来。
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..contract.model import ALLOW, Decision, Policy, Request
from ..contract.roles import expand, find_cycles
from ..contract.verdict import coerce_fail_closed, combine, sort_policies
from .context import build_env
from .matcher import explain_matches, find_matches


class Evaluator:
    """把一组策略编译成可复用的求值器。"""

    def __init__(self, policies: Sequence[Policy],
                 role_graph: Optional[Dict[str, frozenset]] = None,
                 env_vars: Optional[Dict[str, Any]] = None,
                 version: str = "") -> None:
        self.role_graph: Dict[str, frozenset] = dict(role_graph or {})
        cycles = find_cycles(self.role_graph)
        if cycles:
            raise ValueError("角色继承存在环: %s"
                             % "; ".join(" -> ".join(c) for c in cycles))
        self.policies: List[Policy] = sort_policies(policies)
        self.env_vars: Dict[str, Any] = dict(env_vars or {})
        self.version = version
        # 预索引：按 effect 分组，求值时先看 forbid 短路
        self._forbids = [p for p in self.policies if p.effect == "forbid"]
        self._asks = [p for p in self.policies if p.effect == "ask"]
        self._permits = [p for p in self.policies if p.effect == "permit"]
        self.last_env: Dict[str, List[Any]] = {}

    # ---- 有效角色 ----
    def effective_roles(self, request: Request) -> frozenset:
        return expand(self.role_graph, request.principal.roles)

    # ---- 主入口 ----
    def evaluate(self, request: Request) -> Decision:
        try:
            return self._evaluate(request)
        except Exception as exc:  # noqa: BLE001 —— 求值器任何异常都 fail-closed
            return coerce_fail_closed(exc, request.request_id)

    def _evaluate(self, request: Request) -> Decision:
        roles = self.effective_roles(request)
        env = build_env(request, roles=roles, env=self.env_vars)
        self.last_env = env
        matched = find_matches(self.policies, request, env, roles)
        self.last_matched = matched
        return combine(request.request_id, matched, self.version)

    # ---- 解释 ----
    def explain(self, request: Request) -> Dict[str, Any]:
        roles = self.effective_roles(request)
        env = build_env(request, roles=roles, env=self.env_vars)
        details = explain_matches(self.policies, request, env, roles)
        matched = [d.policy for d in details if d.matched]
        decision = combine(request.request_id, matched, self.version)
        return {
            "request": request.to_dict(),
            "effective_roles": sorted(roles),
            "decision": decision.to_dict(),
            "rules": [d.to_dict() for d in details],
        }

    # ---- 静态分析辅助 ----
    def would_allow(self, request: Request) -> bool:
        return self.evaluate(request).effect == ALLOW

    def count(self) -> int:
        return len(self.policies)

    def by_effect(self) -> Dict[str, int]:
        return {"forbid": len(self._forbids), "ask": len(self._asks),
                "permit": len(self._permits)}


def evaluate_once(policies: Sequence[Policy], request: Request,
                  role_graph: Optional[Dict[str, frozenset]] = None,
                  version: str = "") -> Decision:
    return Evaluator(policies, role_graph, version=version).evaluate(request)
