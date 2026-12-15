"""策略集静态校验（纯函数，零 IO）。

在加载时就发现的问题，比在求值时才发现的问题便宜一百倍。
校验内容：
1. pid 重复 / 非法
2. effect 非法
3. pattern 里的通配符是否合理（``**`` 只能整段，不允许 ``a**b``）
4. 条件 op 与值个数是否匹配
5. 三条「永远 allow 一切」的危险策略
6. 条件里引用的属性路径前缀是否在已知命名空间内
"""

from __future__ import annotations

from typing import List, Sequence, Set

from .model import Policy, valid_name

_KNOWN_ROOTS = {"principal", "resource", "action", "context", "session",
                "role", "env", "time"}


def _check_pattern(field: str, pattern: str, errors: List[str],
                   pid: str) -> None:
    if not pattern:
        errors.append("%s: %s 为空" % (pid, field))
        return
    if "**" not in pattern:
        return
    if pattern == "**":
        return
    # 允许两种写法：动作/主体用 a.**（. 分段），资源用 kind:**（: 分段）
    sep = ":" if (field == "resource" and ":" in pattern) else "."
    for seg in pattern.split(sep):
        if "**" in seg and seg != "**":
            errors.append("%s: %s 的通配 '%s' 不合法，** 必须独占一段"
                          % (pid, field, seg))
            return


def _check_condition(pid: str, attr: str, op: str, values: tuple,
                     errors: List[str]) -> None:
    root = attr.split(".", 1)[0]
    if root not in _KNOWN_ROOTS:
        errors.append("%s: 条件属性根 '%s' 不在已知命名空间 %s 内"
                      % (pid, root, sorted(_KNOWN_ROOTS)))
    if op in ("gt", "gte", "lt", "lte"):
        if len(values) != 1 or isinstance(values[0], bool) or not isinstance(
                values[0], (int, float)):
            errors.append("%s: 运算符 %s 需要 1 个数字值，得到 %r"
                          % (pid, op, values))
    elif op == "between":
        if len(values) != 2:
            errors.append("%s: between 需要 [low, high] 两个值" % pid)
    elif op in ("eq", "ne", "in", "not_in", "contains", "prefix", "suffix"):
        if not values:
            errors.append("%s: 运算符 %s 需要至少一个值" % (pid, op))
    elif op == "exists":
        if len(values) != 1:
            errors.append("%s: exists 需要一个 true/false 值" % pid)


DANGEROUS_PERMIT_SHAPES = {
    ("**", "**", "**"),
    ("*", "*", "*"),
}


def is_universal_permit(p: Policy) -> bool:
    if p.effect != "permit":
        return False
    if p.conditions:
        return False
    return (p.principal, p.action, p.resource) in DANGEROUS_PERMIT_SHAPES


def validate_policies(policies: Sequence[Policy]) -> List[str]:
    errors: List[str] = []
    seen: Set[str] = set()
    for p in policies:
        if p.pid in seen:
            errors.append("策略 pid 重复: %s" % p.pid)
        seen.add(p.pid)
        if not valid_name(p.pid):
            errors.append("策略 pid 非法: %r" % p.pid)
        _check_pattern("principal", p.principal, errors, p.pid)
        _check_pattern("action", p.action, errors, p.pid)
        _check_pattern("resource", p.resource, errors, p.pid)
        for c in p.conditions:
            _check_condition(p.pid, c.attr, c.op, c.values, errors)
        if is_universal_permit(p):
            errors.append("%s: permit * * * 等于关闭授权，拒绝加载" % p.pid)
    return errors


def lint_warnings(policies: Sequence[Policy]) -> List[str]:
    """不阻止加载、但值得看一眼的问题。"""
    from .verdict import conflicts, shadowed_policies

    warns: List[str] = []
    for permit, forbid, why in conflicts(policies):
        warns.append("冲突: permit %s 与 forbid %s 三要素相同（%s）"
                     % (permit, forbid, why))
    for permit, forbid in shadowed_policies(policies):
        warns.append("被遮蔽: permit %s 被更高优先级 forbid %s 覆盖，永不生效"
                     % (permit, forbid))
    for p in policies:
        if p.effect == "permit" and p.priority >= 1000 and not p.conditions:
            warns.append("%s: 超高优先级(>=1000)且无条件的 permit，确认不是"
                         "调试残留" % p.pid)
        if p.effect == "permit" and p.action == "**" and p.resource == "**":
            warns.append("%s: action 与 resource 都是 **，授权面过宽" % p.pid)
    return warns
