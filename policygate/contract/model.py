"""核心数据模型：一次工具调用的授权请求、策略、决策。

这一层零 IO、零依赖、全是不可变数据结构 + 纯函数。
所有语义都在这里定义清楚，别的地方只负责搬运和持久化。
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, Optional, Tuple

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

#: 决策四值。为什么不是布尔：拒绝本身要区分「策略说不」和「我不确定」。
#: - ALLOW：有 permit 命中且无 forbid 命中
#: - DENY ：有 forbid 命中，或默认拒绝
#: - ASK  ：没有决定性结论，但需要人工审批（approval gate）
#: - ERROR：策略/输入有问题，fail-closed 时等同 DENY，但能单独告警
ALLOW = "ALLOW"
DENY = "DENY"
ASK = "ASK"
ERROR = "ERROR"

DECISIONS = (ALLOW, DENY, ASK, ERROR)

#: 风险等级，数字越大越危险。策略可以用 max_risk 卡死。
RISK_NONE = 0
RISK_READ = 1
RISK_WRITE = 2
RISK_MONEY = 3
RISK_DESTRUCTIVE = 4

RISK_NAMES = {
    RISK_NONE: "none",
    RISK_READ: "read",
    RISK_WRITE: "write",
    RISK_MONEY: "money",
    RISK_DESTRUCTIVE: "destructive",
}

#: 实体与动作的命名规则：小写字母数字 + 点/下划线/短横线。
#: 刻意不允许冒号：作用域分隔符用 \x1f，冒号留给「命名空间:名字」容易撞。
_NAME_RE = re.compile(r"^[a-z][a-z0-9_.\-]{0,63}$")

#: 字段分隔符。用 ASCII Unit Separator，正常文本里不出现，
#: 避免 "a:b" + "c" == "a" + "b:c" 这类拼接碰撞导致的越权。
US = "\x1f"


def stable_hash_uint32(text: str) -> int:
    """跨进程稳定的 32 位无符号哈希。

    不能用内置 hash()：它每个进程随机化，重放时指纹对不上，
    「同一条决策」会被记成两条不同的记录。
    """
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    return int.from_bytes(digest[:4], "big")


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json(obj: Any) -> str:
    """键排序、紧凑、非 ASCII 原样输出——同一逻辑对象永远同一字符串。"""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"))


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_iso(ts: str) -> datetime:
    """解析 ISO 8601（容忍结尾 Z 与无时区），统一成带时区的 UTC。"""
    if not ts:
        raise ValueError("空时间戳")
    t = ts.strip()
    if t.endswith("Z"):
        t = t[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(t)
    except ValueError as exc:
        raise ValueError("无法解析时间戳: %r" % ts) from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def valid_name(value: str) -> bool:
    return bool(value) and bool(_NAME_RE.match(value))


def norm_name(value: str) -> str:
    """归一化：去空白、转小写、下划线转点。非法字符保留，后续校验会拒绝。"""
    return value.strip().lower().replace("_", ".")


def check_bag(values: Dict[str, Any], field_name: str) -> Dict[str, Any]:
    """校验属性包：键必须是合法名，值只允许标量或字符串列表。"""
    out: Dict[str, Any] = {}
    for k, v in (values or {}).items():
        if not isinstance(k, str) or not valid_name(k):
            raise ValueError("%s 中的属性名非法: %r" % (field_name, k))
        if isinstance(v, bool) or isinstance(v, (int, float)):
            out[k] = v
        elif isinstance(v, str):
            out[k] = v if len(v) <= 512 else v[:512]
        elif isinstance(v, (list, tuple)):
            out[k] = [x for x in v if isinstance(x, str)][:64]
        else:
            raise ValueError("%s.%s 的值类型不支持: %s"
                             % (field_name, k, type(v).__name__))
    return out


# ---------------------------------------------------------------------------
# 请求
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Action:
    """「要做什么」：主命名空间 + 动作 + 可选子动作。

    Action("git", "push") 与 Action("git", "push", "force") 是不同的动作，
    只有其中一个会被 forbid 命中时，后者不能因为前缀相同被连带拒绝。
    """

    ns: str
    verb: str
    sub: str = ""

    def __post_init__(self) -> None:
        for label, value in (("ns", self.ns), ("verb", self.verb)):
            if not valid_name(value):
                raise ValueError("Action.%s 非法: %r" % (label, value))
        if self.sub and not valid_name(self.sub):
            raise ValueError("Action.sub 非法: %r" % self.sub)

    @property
    def parts(self) -> Tuple[str, ...]:
        return (self.ns, self.verb) + ((self.sub,) if self.sub else ())

    @property
    def canonical(self) -> str:
        return ".".join(self.parts)

    def key(self) -> str:
        return US.join(("action",) + self.parts)

    @classmethod
    def parse(cls, text: str) -> "Action":
        """解析 "ns.verb[.sub]"；只接受 2 或 3 段。"""
        if not isinstance(text, str) or not text.strip():
            raise ValueError("空动作")
        parts = text.strip().split(".")
        if len(parts) == 2:
            return cls(parts[0], parts[1])
        if len(parts) == 3:
            return cls(parts[0], parts[1], parts[2])
        raise ValueError("动作必须是 ns.verb 或 ns.verb.sub: %r" % text)

    def to_dict(self) -> Dict[str, str]:
        return {"ns": self.ns, "verb": self.verb, "sub": self.sub}

    @classmethod
    def from_dict(cls, data: Dict[str, str]) -> "Action":
        return cls(data["ns"], data["verb"], data.get("sub", ""))


@dataclass(frozen=True)
class Resource:
    """「对什么对象」：类型 + 标识 + 属性（租户、敏感级别、金额…）。"""

    kind: str
    rid: str
    attrs: Dict[str, Any] = field(default_factory=dict)
    owner: str = ""
    tags: FrozenSet[str] = frozenset()

    def __post_init__(self) -> None:
        if not valid_name(self.kind):
            raise ValueError("Resource.kind 非法: %r" % self.kind)
        if not isinstance(self.rid, str) or not self.rid:
            raise ValueError("Resource.rid 不能为空")
        object.__setattr__(self, "attrs", check_bag(self.attrs, "resource.attrs"))
        if not isinstance(self.tags, frozenset):
            object.__setattr__(
                self, "tags", frozenset(str(t).lower() for t in self.tags))

    def key(self) -> str:
        # rid 里允许任意非控制字符，所以只能把它放在最后一段，
        # 前面的固定标识位用 US 隔开，避免 kind 和 rid 边界可移动。
        return US.join(("resource", self.kind, self.owner, self.rid))

    def to_dict(self) -> Dict[str, Any]:
        return {"kind": self.kind, "rid": self.rid, "attrs": dict(self.attrs),
                "owner": self.owner, "tags": sorted(self.tags)}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Resource":
        return cls(kind=data["kind"], rid=data["rid"],
                   attrs=dict(data.get("attrs") or {}),
                   owner=data.get("owner", ""),
                   tags=frozenset(data.get("tags") or []))


@dataclass(frozen=True)
class Principal:
    """「谁在调」：主体（agent/用户）与代理链。

    chain 是自外向内：第一个是最初发起者（人），最后一个是实际调用者。
    链上任意一环被标记为不可信，所有 permit 都失效——这是「委托降权」原则：
    代别人做事不可能比本人权限更大。
    """

    pid: str
    roles: FrozenSet[str] = frozenset()
    attrs: Dict[str, Any] = field(default_factory=dict)
    chain: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not valid_name(self.pid):
            raise ValueError("Principal.pid 非法: %r" % self.pid)
        object.__setattr__(
            self, "roles",
            frozenset(norm_name(r) for r in self.roles if str(r).strip()))
        object.__setattr__(self, "attrs", check_bag(self.attrs, "principal.attrs"))
        chain = tuple(str(c) for c in self.chain)
        for c in chain:
            if not valid_name(c):
                raise ValueError("Principal.chain 环节点非法: %r" % c)
        object.__setattr__(self, "chain", chain)

    def key(self) -> str:
        return US.join(("principal", self.pid))

    @property
    def is_untrusted(self) -> bool:
        return bool(self.attrs.get("untrusted"))

    @property
    def delegator(self) -> str:
        return self.chain[0] if len(self.chain) > 1 else ""

    def to_dict(self) -> Dict[str, Any]:
        return {"pid": self.pid, "roles": sorted(self.roles),
                "attrs": dict(self.attrs), "chain": list(self.chain)}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Principal":
        return cls(pid=data["pid"], roles=frozenset(data.get("roles") or []),
                   attrs=dict(data.get("attrs") or {}),
                   chain=tuple(data.get("chain") or []))


@dataclass(frozen=True)
class Request:
    """一次待授权的工具调用。

    设计要点：
    - request_id 不传就按内容生成：同内容同 id，天然幂等。
    - 时间字段只有一个 now（UTC），其余时间窗口都由它推出，便于重放。
    - 没带 session 的请求视为「会话外调用」，会话级策略不会作用于它。
    """

    action: Action
    resource: Resource
    principal: Principal
    context: Dict[str, Any] = field(default_factory=dict)
    session: str = ""
    request_id: str = ""
    now: str = ""
    attempt: int = 1

    def __post_init__(self) -> None:
        object.__setattr__(self, "context",
                           check_bag(self.context, "context"))
        if self.session and not valid_name(self.session):
            raise ValueError("Request.session 非法: %r" % self.session)
        if self.now:
            parse_iso(self.now)  # 提前校验，别等求值到一半才炸
        if self.attempt < 0:
            raise ValueError("Request.attempt 不能为负")
        if not self.request_id:
            object.__setattr__(self, "request_id", "req_" + self.digest()[:16])

    def digest(self) -> str:
        """请求内容的指纹。不含 request_id / attempt / now——
        它们不是「请求是什么」，只是「这一次」的元数据。"""
        payload = {
            "action": self.action.to_dict(),
            "resource": self.resource.to_dict(),
            "principal": self.principal.to_dict(),
            "context": self.context,
            "session": self.session,
        }
        return sha256_hex(canonical_json(payload))

    def with_now(self, now_iso: str) -> "Request":
        return Request(self.action, self.resource, self.principal,
                       self.context, self.session, self.request_id, now_iso,
                       self.attempt)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "request_id": self.request_id,
            "action": self.action.to_dict(),
            "resource": self.resource.to_dict(),
            "principal": self.principal.to_dict(),
            "context": dict(self.context),
            "session": self.session,
            "now": self.now,
            "attempt": self.attempt,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Request":
        return cls(
            action=Action.from_dict(data["action"]),
            resource=Resource.from_dict(data["resource"]),
            principal=Principal.from_dict(data["principal"]),
            context=dict(data.get("context") or {}),
            session=data.get("session", ""),
            request_id=data.get("request_id", ""),
            now=data.get("now", ""),
            attempt=int(data.get("attempt", 1)),
        )


# ---------------------------------------------------------------------------
# 策略元素
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Condition:
    """单个条件原子：attr op values。

    attr 用点路径访问： ``principal.role`` / ``resource.attrs.amount`` /
    ``context.ticket`` / ``action.verb`` / ``resource.tags``。
    列表类属性（roles/tags）的语义是「任一元素满足」。
    """

    attr: str
    op: str
    values: Tuple[Any, ...]

    def __post_init__(self) -> None:
        if "." not in self.attr:
            raise ValueError("条件属性必须是点路径: %r" % self.attr)
        if self.op not in OPS:
            raise ValueError("未知条件运算符: %r" % self.op)
        object.__setattr__(self, "values", tuple(self.values))

    def to_dict(self) -> Dict[str, Any]:
        return {"attr": self.attr, "op": self.op,
                "values": list(self.values)}


#: 运算符表。``exists`` 只有一个占位值，``in`` 要求 values 为集合。
OPS = ("eq", "ne", "in", "not_in", "gt", "gte", "lt", "lte",
       "contains", "prefix", "suffix", "exists", "between")


@dataclass(frozen=True)
class Policy:
    """一条策略语句。

    effect 三选：permit / forbid / ask。
    priority 越大越先算；同优先级里 forbid 先于 permit（显式禁止永远赢）。
    原理：默认拒绝 + 显式允许 + 禁止覆盖，这是可审计授权系统的最小完备集。
    """

    pid: str
    effect: str
    principal: str
    action: str
    resource: str
    conditions: Tuple[Condition, ...] = ()
    priority: int = 0
    description: str = ""
    tags: FrozenSet[str] = frozenset()

    def __post_init__(self) -> None:
        if not valid_name(self.pid):
            raise ValueError("Policy.pid 非法: %r" % self.pid)
        if self.effect not in ("permit", "forbid", "ask"):
            raise ValueError("Policy.effect 非法: %r" % self.effect)
        for label, pat in (("principal", self.principal),
                           ("action", self.action),
                           ("resource", self.resource)):
            if not isinstance(pat, str) or not pat:
                raise ValueError("Policy.%s 不能为空" % label)
        object.__setattr__(self, "conditions", tuple(self.conditions))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pid": self.pid, "effect": self.effect,
            "principal": self.principal, "action": self.action,
            "resource": self.resource,
            "conditions": [c.to_dict() for c in self.conditions],
            "priority": self.priority, "description": self.description,
            "tags": sorted(self.tags),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Policy":
        conds = tuple(Condition(c["attr"], c["op"], tuple(c["values"]))
                      for c in data.get("conditions") or [])
        return cls(pid=data["pid"], effect=data["effect"],
                   principal=data["principal"], action=data["action"],
                   resource=data["resource"], conditions=conds,
                   priority=int(data.get("priority", 0)),
                   description=data.get("description", ""),
                   tags=frozenset(data.get("tags") or []))


@dataclass(frozen=True)
class Decision:
    """决策结果。structured verdict，不是给人看的字符串。"""

    effect: str
    request_id: str
    matched_forbid: Tuple[str, ...] = ()
    matched_permit: Tuple[str, ...] = ()
    matched_ask: Tuple[str, ...] = ()
    reasons: Tuple[str, ...] = ()
    latency_ms: float = 0.0
    policy_version: str = ""
    fail_closed: bool = False

    def __post_init__(self) -> None:
        if self.effect not in DECISIONS:
            raise ValueError("非法决策: %r" % self.effect)

    @property
    def allowed(self) -> bool:
        return self.effect == ALLOW

    @property
    def must_ask(self) -> bool:
        return self.effect == ASK

    def explanation(self) -> str:
        if self.reasons:
            return "; ".join(self.reasons)
        return "默认拒绝：没有任何 permit 命中"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "effect": self.effect, "request_id": self.request_id,
            "matched_forbid": list(self.matched_forbid),
            "matched_permit": list(self.matched_permit),
            "matched_ask": list(self.matched_ask),
            "reasons": list(self.reasons),
            "latency_ms": self.latency_ms,
            "policy_version": self.policy_version,
            "fail_closed": self.fail_closed,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Decision":
        return cls(effect=data["effect"], request_id=data["request_id"],
                   matched_forbid=tuple(data.get("matched_forbid") or []),
                   matched_permit=tuple(data.get("matched_permit") or []),
                   matched_ask=tuple(data.get("matched_ask") or []),
                   reasons=tuple(data.get("reasons") or []),
                   latency_ms=float(data.get("latency_ms", 0.0)),
                   policy_version=data.get("policy_version", ""),
                   fail_closed=bool(data.get("fail_closed", False)))


def error_decision(request_id: str, reason: str) -> Decision:
    return Decision(effect=ERROR, request_id=request_id,
                    reasons=(reason,), fail_closed=True)


# ---------------------------------------------------------------------------
# 文本归一化
# ---------------------------------------------------------------------------

def normalize_text(value: str) -> str:
    """折叠空白、去首尾、全角转半角（仅 ASCII 可见区）。

    工具参数经常来自模型生成，前后空白与全角字符是最常见的「绕过」：
    ``" rm -rf "`` 和 ``"rm -rf"`` 是同一条命令，策略必须看到同一个字符串。
    """
    if not isinstance(value, str):
        return ""
    out = []
    for ch in value.strip():
        code = ord(ch)
        if 0xFF01 <= code <= 0xFF5E:
            out.append(chr(code - 0xFEE0))
        elif code == 0x3000:
            out.append(" ")
        else:
            out.append(ch)
    return " ".join("".join(out).split())
