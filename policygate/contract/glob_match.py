"""带段边界的通配匹配。

为什么不能用 fnmatch：fnmatch 把 ``*`` 翻成 ``.*``，会跨分隔符。
在授权系统里，「多匹配一段」就是**放宽权限**，方向错了。

语义（按段切分后逐段匹配）：
- 整段 ``*``   匹配**恰好一段**，不跨分隔符
- 整段 ``**``  匹配**零个或多个段**
- 段内 ``*``   匹配段内任意字符（可多个，可空）
- 段内 ``?``   匹配单个非分隔字符
- 其它字符    字面量

第一版在这踩过两次坑（都被自检抓出来）：
1. ``*`` 当成段内通配后，``fs:read:/work/*`` 能匹配 ``/work/a/b.csv`` ——
   因为 ``_seg_match("*", "a/b")`` 为真，跨段放宽了权限。
2. 反过来，想修成「纯 ``*`` 不能跨段」却用前缀判断，把 ``**`` 的开头也
   误伤成字面比较。所以纯通配的特判必须最先做，再谈段内模式。
"""

from __future__ import annotations

from typing import List, Sequence, Tuple


def _split(pattern: str, sep: str) -> List[str]:
    return pattern.split(sep) if pattern else [""]


def _seg_inner(pattern: str, text: str) -> bool:
    """段内通配（* 与 ?）。text/pattern 里都不含分隔符。"""
    pi = ti = 0
    star = -1
    mark = 0
    while ti < len(text):
        if pi < len(pattern) and (pattern[pi] == "?" or pattern[pi] == text[ti]):
            pi += 1
            ti += 1
        elif pi < len(pattern) and pattern[pi] == "*":
            star = pi
            mark = ti
            pi += 1
        elif star >= 0:
            pi = star + 1
            mark += 1
            ti = mark
        else:
            return False
    while pi < len(pattern) and pattern[pi] == "*":
        pi += 1
    return pi == len(pattern)


def _seg_match(pattern: str, text: str) -> bool:
    """整段匹配：段是原子的，``*`` 只在本段内起作用。"""
    if pattern == "*":
        return True
    return _seg_inner(pattern, text)


def _is_globstar(seg: str) -> bool:
    """整段 ** 才是跨段通配。``fs:read:**`` 里 ``read:**`` 是一个普通段，
    它匹配的是「段内以 read: 开头的任意串」，不跨段 —— 这正是 fnmatch 式
    直觉与段语义的分界点，也是修过两次的地方。"""
    return seg == "**"


def seg_match(pattern: Sequence[str], text: Sequence[str]) -> bool:
    """段序列匹配。``**`` 可吞零或多段，其它段逐一用 _seg_match。"""
    pi = ti = 0
    star = -1
    mark = 0
    while ti < len(text):
        if pi < len(pattern) and _is_globstar(pattern[pi]):
            star = pi
            mark = ti
            pi += 1
        elif pi < len(pattern) and _seg_match(pattern[pi], text[ti]):
            pi += 1
            ti += 1
        elif star >= 0:
            pi = star + 1
            mark += 1
            ti = mark
        else:
            return False
    while pi < len(pattern) and _is_globstar(pattern[pi]):
        pi += 1
    return pi == len(pattern)


def match(pattern: str, text: str, sep: str = ".") -> bool:
    """整串匹配。sep 由调用方按领域给出。"""
    if pattern == text:
        return True
    if pattern in ("*", "**"):
        return True
    return seg_match(_split(pattern, sep), _split(text, sep))


def match_any(patterns: Sequence[str], text: str, sep: str = ".") -> bool:
    return any(match(p, text, sep) for p in patterns)


def is_literal(pattern: str) -> bool:
    """不含任何通配符。字面策略可以做索引短路。"""
    return "*" not in pattern and "?" not in pattern


def split_segments(text: str, sep: str = ".") -> Tuple[str, ...]:
    return tuple(_split(text, sep))


def has_wildcard_segment(pattern: str, sep: str = ".") -> bool:
    return any(s in ("*", "**") for s in _split(pattern, sep))


def value_match(pattern: str, text: str) -> bool:
    """**值级**匹配（条件运算符用，不按分隔符切段）。

    和段级 match 的差别：``release/*`` 在「资源分支名 / 角色名 / 工具名」
    这类单值字符串上，表示「以 release/ 开头」，不是「两段中的第二段叫 *」。

    规则：
    - 无通配 -> ==
    - 以 ``*`` 结尾 -> 前缀匹配
    - 以 ``*`` 开头 -> 后缀匹配
    - 同时被 ``*x*`` 包裹 -> 子串包含
    - 其它含 ``*`` 的 -> 通用段内通配
    """
    if pattern == "*":
        return True
    if "*" not in pattern and "?" not in pattern:
        return pattern == text
    if pattern.endswith("*") and "*" not in pattern[:-1]:
        return text.startswith(pattern[:-1])
    if pattern.startswith("*") and "*" not in pattern[1:]:
        return text.endswith(pattern[1:])
    if pattern.startswith("*") and pattern.endswith("*") and len(pattern) >= 2 \
            and "*" not in pattern[1:-1]:
        return pattern[1:-1] in text
    return _seg_inner(pattern, text)
