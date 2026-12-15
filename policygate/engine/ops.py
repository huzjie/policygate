"""条件运算符实现。

统一的输入形状：``values`` 是策略里写的期望值元组，``candidates`` 是
属性环境里取到的运行时值列表。

对「多值属性 + 负向运算符」有个必须想清楚的坑：
``role not_in [admin]`` 若按「存在一个候选使 not_in 成立」来算，
一个用户有 role [user, admin] 时会因为 user 命中而**反向通过**。
所以否定运算符 (ne / not_in) 的语义必须是全称：**所有**候选值都不等于
任何期望值才成立。一句话：肯定条件「任一个」，否定条件「全部不」。

``in``/``not_in``/``eq``/``ne`` 的每个期望值里都允许写通配（``deploy.*``），
这样一条策略能覆盖一类工具，而不是枚举每一个。
"""

from __future__ import annotations

from typing import Any, Optional, Sequence

from ..contract.glob_match import match as glob_match, value_match

_NUMERIC = (int, float)


def _cmp(a: Any, b: Any) -> Optional[int]:
    """返回 -1/0/1；不可比较返回 None。bool 不参与数值比较。"""
    if isinstance(a, bool) or isinstance(b, bool):
        return None
    if isinstance(a, _NUMERIC) and isinstance(b, _NUMERIC):
        return (a > b) - (a < b)
    if isinstance(a, str) and isinstance(b, str):
        return (a > b) - (a < b)
    return None


def _scalar_eq(op: str, a: Any, b: Any) -> bool:
    if isinstance(a, str) and isinstance(b, str):
        return value_match(b, a)  # 无通配时等价于 ==
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    if isinstance(a, _NUMERIC) and isinstance(b, _NUMERIC):
        return a == b
    return a == b


def evaluate_op(op: str, candidates: Sequence[Any], values: Sequence[Any]
                ) -> bool:
    """单个条件原子求值。"""
    if op == "exists":
        want = bool(values[0]) if values else True
        return (len(candidates) > 0) == want

    # ---- 否定类：全称 ----
    if op in ("ne", "not_in"):
        if not candidates:
            return True  # 属性不存在：不构成「等于」
        for a in candidates:
            for b in values:
                if _scalar_eq(op, a, b):
                    return False
        return True

    # ---- 肯定类 ----
    if op == "between":
        if len(values) != 2:
            return False
        low, high = values[0], values[1]
        for a in candidates:
            c1, c2 = _cmp(a, low), _cmp(a, high)
            if c1 is not None and c2 is not None and c1 >= 0 and c2 <= 0:
                return True
        return False

    for a in candidates:
        for b in values:
            if op in ("gt", "gte", "lt", "lte"):
                c = _cmp(a, b)
                if c is None:
                    continue
                if {"gt": c > 0, "gte": c >= 0, "lt": c < 0,
                        "lte": c <= 0}[op]:
                    return True
            elif op in ("eq", "in"):
                if _scalar_eq(op, a, b):
                    return True
            elif op == "contains":
                if isinstance(a, str) and isinstance(b, str) and b in a:
                    return True
                if isinstance(a, str) and isinstance(b, str):
                    # 路径类运算：contains 的期望可以带段通配
                    if any(glob_match(b, seg) for seg in a.split("/")):
                        return True
                if isinstance(a, (list, tuple, set, frozenset)) and a and b in a:
                    return True
            elif op in ("prefix", "suffix"):
                if not (isinstance(a, str) and isinstance(b, str)):
                    continue
                if op == "prefix" and (a.startswith(b) or glob_match(b + "*", a)):
                    return True
                if op == "suffix" and a.endswith(b):
                    return True
    return False


def explain_op(op: str, candidates: Sequence[Any], values: Sequence[Any]
               ) -> str:
    shown = ", ".join(repr(v) for v in list(candidates)[:4]) or "<无值>"
    return "%s %s %s" % (shown, op, list(values))
