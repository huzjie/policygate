"""策略匹配：主体/动作/资源三段通配 + 条件全合取。

匹配是纯函数（输入 Policy + Request + env），所以可以拿来做静态分析：
「给定这次调用，哪些规则会命中」不用真去跑整个引擎。
"""

from __future__ import annotations

from typing import Dict, List, Sequence, Tuple

from ..contract.glob_match import match as glob_match
from ..contract.model import Condition, Policy, Request
from .context import get_attr
from .ops import evaluate_op


class MatchDetail:
    """命中详情（含条件逐条结果），用于 explain 输出。"""

    __slots__ = ("policy", "principal_ok", "action_ok", "resource_ok",
                 "condition_results", "matched")

    def __init__(self, policy: Policy) -> None:
        self.policy = policy
        self.principal_ok = False
        self.action_ok = False
        self.resource_ok = False
        self.condition_results: List[Tuple[Condition, bool, str]] = []
        self.matched = False

    def to_dict(self) -> Dict[str, object]:
        return {
            "pid": self.policy.pid,
            "effect": self.policy.effect,
            "matched": self.matched,
            "principal_ok": self.principal_ok,
            "action_ok": self.action_ok,
            "resource_ok": self.resource_ok,
            "conditions": [
                {"attr": c.attr, "op": c.op, "values": list(c.values),
                 "ok": ok, "detail": detail}
                for c, ok, detail in self.condition_results
            ],
        }


def _principal_patterns(principal) -> Sequence[str]:
    """主体能被匹配到的名字：进程名 pid，以及它的全部有效角色。
    ``principal.admin`` 命中任何具有 admin（含继承）角色的主体。"""
    return (principal.pid,) + tuple(sorted(principal.roles))


def match_principal(pattern: str, request: Request,
                    ctx_roles=()) -> bool:
    if glob_match(pattern, request.principal.pid):
        return True
    roles = set(request.principal.roles) | set(ctx_roles)
    return any(glob_match(pattern, "role:" + r) or glob_match(pattern, "role." + r)
               for r in roles)


def _match_action(pattern: str, request: Request) -> bool:
    """动作匹配语义（精确到段，不做前缀放宽）：
    - ``git.push.force``  只命中子动作 force
    - ``git.push``        只命中 git.push，不命中 git.push.force
    - ``git.**``          整个命名空间（含子动作）
    - ``**``              任意动作

    第一版曾让 ``git.push`` 顺带命中 ``git.push.force``（「同一族」近似），
    结果自检里 viewer 的 ``git.*`` 意外放行了一次 force push ——
    **任何『约等于同一族』的便利语义在授权里都是权限放大**，已全部去掉。"""
    from ..contract.glob_match import seg_match
    pat = tuple(pattern.split("."))
    parts = request.action.parts
    if pattern == "**" or pattern == "*":
        return True
    return seg_match(pat, parts)


def _match_resource(pattern: str, request: Request) -> bool:
    """资源匹配语义（与动作一样按段，分隔符是冒号 ``kind:rid``）：
    - ``repo:acme/*``    某类资源下某一组 id
    - ``repo:acme/api``  特定资源
    - ``repo:**``        整个 kind
    - ``repo``           整个 kind（省略冒号）
    - ``**``             任意资源
    """
    res = request.resource
    txt = res.kind + ":" + res.rid
    if pattern in ("*", "**"):
        return True
    if ":" not in pattern:
        return res.kind == pattern or glob_match(pattern, res.kind)
    from ..contract.glob_match import seg_match
    return seg_match(tuple(pattern.split(":")), tuple(txt.split(":")))


def evaluate_conditions(conditions: Sequence[Condition],
                        env: Dict[str, List]) -> Tuple[bool, List[Tuple[Condition, bool, str]]]:
    """全合取：任一条件不成立即整条不命中。"""
    results: List[Tuple[Condition, bool, str]] = []
    all_ok = True
    for cond in conditions:
        candidates = get_attr(env, cond.attr)
        if candidates is None:
            # 属性根本不存在：exists(false) 这类才算成立，其余运算符
            # 按空候选求值（肯定运算符 → False，否定运算符 → True）。
            ok = evaluate_op(cond.op, [], cond.values)
            detail = "属性不存在"
        else:
            ok = evaluate_op(cond.op, candidates, cond.values)
            detail = "%s %s %s" % (candidates[:4], cond.op, list(cond.values))
        results.append((cond, ok, detail))
        if not ok:
            all_ok = False
    return all_ok, results


def match_policy(policy: Policy, request: Request, env: Dict[str, List],
                 roles=()) -> MatchDetail:
    detail = MatchDetail(policy)
    detail.principal_ok = match_principal(policy.principal, request, roles)
    detail.action_ok = _match_action(policy.action, request)
    detail.resource_ok = _match_resource(policy.resource, request)
    if not (detail.principal_ok and detail.action_ok and detail.resource_ok):
        return detail
    ok, results = evaluate_conditions(policy.conditions, env)
    detail.condition_results = results
    detail.matched = ok
    return detail


def find_matches(policies: Sequence[Policy], request: Request,
                 env: Dict[str, List], roles=()) -> List[Policy]:
    return [p for p in policies
            if match_policy(p, request, env, roles).matched]


def explain_matches(policies: Sequence[Policy], request: Request,
                    env: Dict[str, List], roles=()) -> List[MatchDetail]:
    return [match_policy(p, request, env, roles) for p in policies]
