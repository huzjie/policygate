"""工具风险分级：把「动作 + 资源 + 参数」映射成一个 0-4 的风险等级。

风险等级不是标签，而是约束的抓手：策略写 ``context.risk lte 1``
就是「只允许只读类调用」；会话预算里 ``max_risk_sum`` 就是
「一小时内累计风险值不能超过 50」。

分级规则刻意保守：猜不准就给更高一档，而不是更低。
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Sequence, Tuple

from ..contract.model import (RISK_DESTRUCTIVE, RISK_MONEY, RISK_NONE,
                              RISK_READ, RISK_WRITE)

#: 默认词表：动作动词 → 风险等级。可通过配置覆盖/追加。
DEFAULT_ACTION_RISK: Dict[str, int] = {
    "read": RISK_READ, "get": RISK_READ, "list": RISK_READ, "search": RISK_READ,
    "query": RISK_READ, "stat": RISK_READ, "describe": RISK_READ,
    "inspect": RISK_READ, "view": RISK_READ, "open": RISK_READ,
    "create": RISK_WRITE, "write": RISK_WRITE, "update": RISK_WRITE,
    "put": RISK_WRITE, "patch": RISK_WRITE, "append": RISK_WRITE,
    "comment": RISK_WRITE, "post": RISK_WRITE, "edit": RISK_WRITE,
    "push": RISK_WRITE, "commit": RISK_WRITE, "merge": RISK_WRITE,
    "pay": RISK_MONEY, "transfer": RISK_MONEY, "charge": RISK_MONEY,
    "refund": RISK_MONEY, "purchase": RISK_MONEY, "withdraw": RISK_MONEY,
    "delete": RISK_DESTRUCTIVE, "drop": RISK_DESTRUCTIVE, "destroy":
        RISK_DESTRUCTIVE, "purge": RISK_DESTRUCTIVE, "wipe": RISK_DESTRUCTIVE,
    "rotate": RISK_DESTRUCTIVE, "reset": RISK_DESTRUCTIVE,
}

#: 参数关键词触发的升级：出现这些词直接提到 destructive
DESTRUCTIVE_FLAGS = ("--force", "-f", "drop", "truncate", "rm -rf",
                     "--hard", "wipe", "--no-verify")

#: 配置可覆盖的全局词表（由配置加载时注入，不修改模块级常量）
_OVERRIDES: Dict[str, int] = {}


def set_overrides(overrides: Optional[Dict[str, int]] = None) -> None:
    _OVERRIDES.clear()
    for k, v in (overrides or {}).items():
        if 0 <= int(v) <= 4:
            _OVERRIDES[str(k).lower()] = int(v)


def risk_of_action(action: Any, context: Optional[Dict[str, Any]] = None,
                   overrides: Optional[Dict[str, int]] = None) -> int:
    """按动词查表。子动作优先（``git.push.force`` 查 force）。"""
    table = dict(DEFAULT_ACTION_RISK)
    table.update(_OVERRIDES)
    table.update(overrides or {})
    verb = str(getattr(action, "verb", action)).lower()
    sub = str(getattr(action, "sub", "") or "").lower()
    if sub and sub in table:
        return table[sub]
    if verb in table:
        return table[verb]
    # 未知动词：保守给 WRITE（不是 READ）——不知道要不要改东西就当会改
    return RISK_WRITE


def escalate_by_params(base: int, params: Any) -> int:
    text = " ".join(str(x) for x in _flatten(params)).lower()
    for flag in DESTRUCTIVE_FLAGS:
        if flag in text:
            return max(base, RISK_DESTRUCTIVE)
    return base


def classify(action: Any, params: Any = None,
             overrides: Optional[Dict[str, int]] = None) -> int:
    return escalate_by_params(risk_of_action(action, overrides=overrides), params)


def _flatten(value: Any) -> Sequence[Any]:
    out = []
    if isinstance(value, dict):
        for v in value.values():
            out.extend(_flatten(v))
    elif isinstance(value, (list, tuple, set)):
        for v in value:
            out.extend(_flatten(v))
    elif value is not None:
        out.append(value)
    return out


def clamp_risk(requested: Any) -> int:
    """调用方可以主动声明更高风险，但不能声明更低——声明是用来加码的。"""
    try:
        n = int(requested)
    except (TypeError, ValueError):
        return RISK_NONE
    return max(RISK_NONE, min(RISK_DESTRUCTIVE, n))


def describe_risk(level: int) -> str:
    from ..contract.model import RISK_NAMES
    return RISK_NAMES.get(level, "unknown(%s)" % level)
