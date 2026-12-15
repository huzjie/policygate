"""授权决策的四值语义与合并规则（纯函数）。

组合规则（Cedar 风格，工程上已验证的最小完备集）:

    forbid 命中            -> DENY      （显式禁止永远赢）
    否则 ask 命中          -> ASK       （需要人工审批）
    否则 permit 命中       -> ALLOW
    什么都没有             -> DENY      （默认拒绝）

「默认拒绝」不是可选项：忘了给一条 permit，后果应该是「这个调用没被授权」，
而不是「这个调用被放行了」。未知行为必须走安全的那一侧。
"""

from __future__ import annotations

from typing import Iterable, List, Optional, Sequence, Tuple

from .model import (ALLOW, ASK, DENY, Decision, ERROR, Policy, Request,
                    stable_hash_uint32)

# ---------------------------------------------------------------------------
# 策略优先级与冲突解析
# ---------------------------------------------------------------------------

#: 同一请求可能命中多条策略时的排序键：
#: 高优先级先算；同优先级 forbid > ask > permit；
#: 再同则按 pid 字典序，保证决策完全确定（重放一致）。
_EFFECT_ORDER = {"forbid": 0, "ask": 1, "permit": 2}


def policy_sort_key(p: Policy) -> Tuple[int, int, str]:
    return (-p.priority, _EFFECT_ORDER[p.effect], p.pid)


def sort_policies(policies: Iterable[Policy]) -> List[Policy]:
    return sorted(policies, key=policy_sort_key)


def conflicts(policies: Sequence[Policy]) -> List[Tuple[str, str, str]]:
    """静态冲突检查：同 (principal, action, resource) 上同时存在 permit 和
    forbid。不一定是 bug（forbid 优先级更高），但通常是写错了 pattern，
    应该在 `policygate lint` 里提示。返回 [(permit_pid, forbid_pid, reason)]。
    """
    out: List[Tuple[str, str, str]] = []
    for a in policies:
        for b in policies:
            if a.pid == b.pid:
                continue
            if a.effect == "permit" and b.effect == "forbid":
                if (a.principal == b.principal and a.action == b.action
                        and a.resource == b.resource):
                    out.append((a.pid, b.pid,
                                "同样的主体/动作/资源上同时存在 permit 与 forbid，"
                                "forbid 永远胜出，permit 是死规则"))
    return out


def shadowed_policies(policies: Sequence[Policy]) -> List[Tuple[str, str]]:
    """找出「永远不可能生效」的策略：一个更高优先级的 forbid 覆盖了它。

    只在三要素全等时才报，宁可漏报也不误报——误报会毁掉所有警告。
    """
    out: List[Tuple[str, str]] = []
    for p in policies:
        if p.effect != "permit":
            continue
        for f in policies:
            if f.effect != "forbid":
                continue
            if (f.priority >= p.priority and f.principal == p.principal
                    and f.action == p.action and f.resource == p.resource):
                out.append((p.pid, f.pid))
    return out


# ---------------------------------------------------------------------------
# 合并
# ---------------------------------------------------------------------------

def combine(request_id: str, matches: Sequence[Policy],
            policy_version: str = "") -> Decision:
    """把命中列表合并成一个决策。

    关键细节：即使最终是 ALLOW，也把命中的 forbid/ask 列出来（当然此时
    不会有），以及命中的全部 permit pid——审计时「为什么放行」必须能
    回答到具体规则。
    """
    forbids = [p.pid for p in matches if p.effect == "forbid"]
    asks = [p.pid for p in matches if p.effect == "ask"]
    permits = [p.pid for p in matches if p.effect == "permit"]

    if forbids:
        return Decision(effect=DENY, request_id=request_id,
                        matched_forbid=tuple(sorted(forbids)),
                        matched_permit=tuple(sorted(permits)),
                        matched_ask=tuple(sorted(asks)),
                        reasons=tuple("forbid %s" % x
                                      for x in sorted(forbids)),
                        policy_version=policy_version)
    if asks:
        return Decision(effect=ASK, request_id=request_id,
                        matched_forbid=(),
                        matched_permit=tuple(sorted(permits)),
                        matched_ask=tuple(sorted(asks)),
                        reasons=tuple("ask %s" % x for x in sorted(asks)),
                        policy_version=policy_version)
    if permits:
        return Decision(effect=ALLOW, request_id=request_id,
                        matched_permit=tuple(sorted(permits)),
                        reasons=tuple("permit %s" % x
                                      for x in sorted(permits)),
                        policy_version=policy_version)

    return Decision(effect=DENY, request_id=request_id,
                    matched_forbid=(), matched_permit=(),
                    matched_ask=(),
                    reasons=("默认拒绝：没有任何 permit 命中",),
                    policy_version=policy_version)


def coerce_fail_closed(err: Exception, request_id: str) -> Decision:
    """求值器自身出错时的决策。永远 fail-closed。

    策略引擎抛异常说明「我不知道该不该放行」——这种时候放行等于把
    未定义行为当成授权。fallback 决策标 fail_closed=True 方便告警区分。
    """
    return Decision(effect=ERROR, request_id=request_id,
                    reasons=("策略求值异常，按失败关闭处理: %s"
                             % type(err).__name__,),
                    fail_closed=True)


def effect_of(decision: Decision, on_error: str = DENY) -> str:
    """把 ERROR 映射成调用方策略要求的最终效果（默认当作 DENY）。"""
    if decision.effect == ERROR:
        return on_error
    return decision.effect


# ---------------------------------------------------------------------------
# 确定性「决策指纹」：同一请求 + 同一策略集 = 同一个指纹
# ---------------------------------------------------------------------------

def decision_fingerprint(request: Request, decision: Decision,
                         policy_ids: Sequence[str]) -> int:
    payload = "|".join((request.digest(), decision.effect,
                        ",".join(sorted(policy_ids))))
    return stable_hash_uint32(payload)


def is_deny(effect: str) -> bool:
    return effect in (DENY, ERROR)


def describe(decision: Decision) -> str:
    """一行可读摘要，CLI 和日志用。"""
    parts = [decision.effect]
    if decision.matched_forbid:
        parts.append("by " + ",".join(decision.matched_forbid))
    elif decision.matched_permit:
        parts.append("by " + ",".join(decision.matched_permit[:3]))
    if decision.fail_closed:
        parts.append("[fail-closed]")
    return " ".join(parts)


def allow_all_placeholder() -> Optional[Policy]:
    """故意不提供 allow-all。留个函数说明「不要写 * * * permit」的坑。"""
    return None
