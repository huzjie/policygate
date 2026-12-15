"""把 Request 摊平成条件求值用的属性环境。

所有条件属性的根命名空间：
- action.ns / action.verb / action.sub / action.name
- principal.pid / principal.role / principal.attrs.<k> / principal.chain
  / principal.delegator / principal.untrusted
- resource.kind / resource.rid / resource.owner / resource.tags / resource.attrs.<k>
- context.<k>（请求上带的上下文）
- role.<x>（有效角色集合里是否含 x；等价于 principal.role in [x]）
- env.*（来自配置的环境变量，只读）
- time.hour / time.weekday / time.iso（固定用 request.now）

设计取舍：属性值**总是列表**，单值包装成单元素列表。
条件语义因此统一成「列表里有一个元素满足 op 就命中」——不需要区分
「这个是标量还是集合」，少一个分支就少一类 bug。
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ..contract.model import Request, parse_iso

WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set, frozenset)):
        return list(value)
    return [value]


def build_env(request: Request, roles: Optional[set] = None,
              env: Optional[Dict[str, Any]] = None) -> Dict[str, List[Any]]:
    """构造属性环境。roles 是已经展开过的有效角色集合。"""
    env = env or {}
    active = set(roles) if roles is not None else set(request.principal.roles)
    a = request.action
    r = request.resource
    p = request.principal

    out: Dict[str, List[Any]] = {}

    # ---- action ----
    out["action.ns"] = [a.ns]
    out["action.verb"] = [a.verb]
    out["action.sub"] = [a.sub] if a.sub else []
    out["action.name"] = [a.canonical]

    # ---- principal ----
    out["principal.pid"] = [p.pid]
    out["principal.role"] = sorted(active)
    out["principal.chain"] = list(p.chain)
    out["principal.delegator"] = [p.delegator] if p.delegator else []
    out["principal.untrusted"] = [bool(p.is_untrusted)]
    for k, v in p.attrs.items():
        out["principal.attrs." + k] = _as_list(v)
        out["principal." + k] = _as_list(v)

    # ---- resource ----
    out["resource.kind"] = [r.kind]
    out["resource.rid"] = [r.rid]
    out["resource.owner"] = [r.owner] if r.owner else []
    out["resource.tags"] = sorted(r.tags)
    for k, v in r.attrs.items():
        out["resource.attrs." + k] = _as_list(v)
        out["resource." + k] = _as_list(v)

    # ---- context ----
    for k, v in request.context.items():
        out["context." + k] = _as_list(v)

    # ---- env（配置注入） ----
    for k, v in env.items():
        out["env." + k] = _as_list(v)

    # ---- role.<x> 布尔化 ----
    for role in active:
        out["role." + role] = [True]

    # ---- 时间 ----
    now = parse_iso(request.now) if request.now else datetime.now(timezone.utc)
    out["time.hour"] = [now.hour]
    out["time.weekday"] = [WEEKDAYS[now.weekday()]]
    out["time.iso"] = [now.strftime("%Y-%m-%dT%H:%M:%SZ")]
    out["time.date"] = [now.strftime("%Y-%m-%d")]

    return out


def get_attr(env: Dict[str, List[Any]], path: str) -> Optional[List[Any]]:
    """取属性值。未命中的路径返回 None（与「空列表」区分：
    条件 exists 要判断属性是否出现）。"""
    if path in env:
        return env[path]
    # 支持前缀展开：principal.attrs 这种整体取不到，返回 None
    return None
