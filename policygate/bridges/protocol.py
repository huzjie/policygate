"""桥接层公共约定：JSON-RPC 2.0 消息与工具调用请求的翻译。

MCP 与 HTTP 两个入口都把外部请求翻译成同一个字典结构，再由
``translate.to_request`` 转成 contract 层的 Request。翻译集中在一个
地方做，避免「HTTP 入口校验一遍、MCP 入口又校验一遍」造成语义漂移。
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from ..contract.model import (Action, Principal, Request, Resource)

JSONRPC_VERSION = "2.0"

# JSON-RPC 标准错误码
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
# 应用自定义：被策略拒绝 / 需要审批
POLICY_DENIED = -32001
APPROVAL_REQUIRED = -32002


def ok_response(msg_id: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": JSONRPC_VERSION, "id": msg_id, "result": result}


def err_response(msg_id: Any, code: int, message: str,
                 data: Optional[Any] = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": JSONRPC_VERSION, "id": msg_id, "error": err}


class TranslationError(ValueError):
    """外部请求结构不合法。"""


def _require(data: Dict[str, Any], key: str) -> Any:
    if key not in data or data[key] in (None, ""):
        raise TranslationError("缺少字段 %s" % key)
    return data[key]


def to_request(data: Dict[str, Any], now: str = "") -> Request:
    """把承载协议的字典翻译成 Request。

    期望结构::

        {
          "principal": {"pid": "codex", "roles": ["ops"], "attrs": {...},
                        "chain": [...]},
          "action": "git.push" | {"ns": ..., "verb": ..., "sub": ...},
          "resource": {"kind": "repo", "rid": "acme/api",
                       "owner": "", "attrs": {}, "tags": []},
          "context": {...},
          "session": "sess-1",
          "params": {...}          # 只用于风险分类，不进 Request
        }
    """
    if not isinstance(data, dict):
        raise TranslationError("请求必须是对象")
    raw_principal = _require(data, "principal")
    if isinstance(raw_principal, str):
        principal = Principal(raw_principal)
    elif isinstance(raw_principal, dict):
        try:
            principal = Principal(
                pid=_require(raw_principal, "pid"),
                roles=frozenset(raw_principal.get("roles") or []),
                attrs=dict(raw_principal.get("attrs") or {}),
                chain=tuple(raw_principal.get("chain") or []))
        except ValueError as exc:
            raise TranslationError("principal 无效: %s" % exc) from exc
    else:
        raise TranslationError("principal 必须是字符串或对象")

    raw_action = _require(data, "action")
    try:
        if isinstance(raw_action, str):
            action = Action.parse(raw_action)
        elif isinstance(raw_action, dict):
            action = Action(raw_action["ns"], raw_action["verb"],
                            raw_action.get("sub", ""))
        else:
            raise TranslationError("action 必须是字符串或对象")
    except (KeyError, ValueError) as exc:
        raise TranslationError("action 无效: %s" % exc) from exc

    raw_resource = _require(data, "resource")
    if isinstance(raw_resource, str):
        # "repo:acme/api" 简写
        if ":" not in raw_resource:
            raise TranslationError("resource 简写必须是 kind:rid")
        kind, rid = raw_resource.split(":", 1)
        resource = Resource(kind, rid)
    elif isinstance(raw_resource, dict):
        try:
            resource = Resource(
                kind=_require(raw_resource, "kind"),
                rid=str(_require(raw_resource, "rid")),
                attrs=dict(raw_resource.get("attrs") or {}),
                owner=str(raw_resource.get("owner") or ""),
                tags=frozenset(raw_resource.get("tags") or []))
        except ValueError as exc:
            raise TranslationError("resource 无效: %s" % exc) from exc
    else:
        raise TranslationError("resource 必须是字符串或对象")

    context = data.get("context") or {}
    if not isinstance(context, dict):
        raise TranslationError("context 必须是对象")

    try:
        return Request(action=action, resource=resource, principal=principal,
                       context=dict(context),
                       session=str(data.get("session") or ""),
                       now=now)
    except ValueError as exc:
        raise TranslationError("请求构造失败: %s" % exc) from exc
