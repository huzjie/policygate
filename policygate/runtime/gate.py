"""PolicyGate：把评估、预算、会话、审批、审计串成一道门。

一次 check 的完整顺序（固定，不可换）：

    1. 请求合法化（时间注入、风险归一化）
    2. 策略求值             → ALLOW / DENY / ASK
    3. 会话检查（若带 session 且启用了 enforce_session）
       - 会话不存在/过期/吊销/次数超限 → DENY（reason 标明）
    4. 预算检查（enforce_budget）
       - 主体当日调用次数超限 → DENY
    5. ASK 处理：
       - 已有 APPROVED 且 digest 匹配的审批单 → 消费它并放行
       - 否则创建/复用待批单，返回 ASK + approval_id
    6. 审计落库（无论结果是什么都记）
    7. 若最终 ALLOW，记账（会话次数 +1、预算 +1）

顺序里最重要的规则：**审计必须发生在返回之前，哪怕决策是 ERROR**。
「出事那天没日志」比没有日志更糟。
"""

from __future__ import annotations

import sqlite3
import time
from typing import Any, Callable, Dict, List, Optional, Sequence

from ..contract.model import (ALLOW, ASK, DENY, ERROR, Action, Decision, Policy,
                              Principal, Request, Resource, canonical_json,
                              utc_now_iso)
from ..engine.evaluator import Evaluator
from ..engine.risk import classify, clamp_risk, set_overrides as set_risk_ov
from ..store.approvals import ApprovalStore
from ..store.audit import AuditLog
from ..store.budgets import CounterStore
from ..store.db import connect, get_meta, set_meta
from ..store.policies import (activate, active_policies, active_version,
                              create_version)
from ..store.sessions import SessionStore
from .config import RuntimeConfig


# ---------------------------------------------------------------------------
# 运行时约束钩子：不必改 gate 就能加「会话语义/预算语义」
# ---------------------------------------------------------------------------

class GateHook:
    def before(self, request: Request) -> Optional[Decision]:
        return None

    def after(self, request: Request, decision: Decision) -> Decision:
        return decision


class SessionHook(GateHook):
    def __init__(self, store: SessionStore) -> None:
        self.store = store

    def before(self, request: Request) -> Optional[Decision]:
        if not request.session:
            return None
        state = self.store.state(request.session)
        if state["ok"]:
            return None
        return Decision(effect=DENY, request_id=request.request_id,
                        reasons=("会话约束: %s" % state["reason"],))


class BudgetHook(GateHook):
    def __init__(self, counters: CounterStore,
                 limit: int = 1000) -> None:
        self.counters = counters
        self.limit = limit

    def before(self, request: Request) -> Optional[Decision]:
        if self.limit <= 0:
            return None
        key = "%s:%s" % (request.principal.pid, request.action.canonical)
        used = self.counters.get("call", key)
        if used >= self.limit:
            return Decision(
                effect=DENY, request_id=request.request_id,
                reasons=("预算约束: 主体 %s 对 %s 当日调用已达上限 %d"
                         % (request.principal.pid, request.action.canonical,
                            self.limit),))
        return None

    def after(self, request: Request, decision: Decision) -> Decision:
        if decision.effect == ALLOW:
            key = "%s:%s" % (request.principal.pid, request.action.canonical)
            self.counters.incr("call", key, 1)
        return decision


class RiskBudgetHook(GateHook):
    """累计风险预算：destructive 调用最贵。"""

    def __init__(self, counters: CounterStore, daily_limit: int = 0) -> None:
        self.counters = counters
        self.daily_limit = daily_limit

    def before(self, request: Request) -> Optional[Decision]:
        if self.daily_limit <= 0:
            return None
        risk = clamp_risk(request.context.get("risk", 1))
        used = self.counters.get("risk", request.principal.pid)
        if used + risk > self.daily_limit:
            return Decision(
                effect=DENY, request_id=request.request_id,
                reasons=("风险预算: 主体 %s 当日累计风险 %d + 本次 %d 超过上限 %d"
                         % (request.principal.pid, used, risk,
                            self.daily_limit),))
        return None

    def after(self, request: Request, decision: Decision) -> Decision:
        if decision.effect == ALLOW:
            risk = clamp_risk(request.context.get("risk", 1))
            self.counters.incr("risk", request.principal.pid, risk)
        return decision


class GateStore:
    """把与 SQLite 相关的读写括起来，gate 本身只依赖这个门面。"""

    def __init__(self, conn: sqlite3.Connection, cfg: RuntimeConfig) -> None:
        self.conn = conn
        self.cfg = cfg
        self.audit = AuditLog(conn, cfg.audit_jsonl)
        self.sessions = SessionStore(conn)
        self.approvals = ApprovalStore(conn)
        self.counters = CounterStore(conn)


class PolicyGate:
    """主门面。线程安全约定：每个线程用独立实例或外部加锁（SQLite 并发由 WAL 兜底）。"""

    def __init__(self, cfg: RuntimeConfig,
                 conn: Optional[sqlite3.Connection] = None,
                 evaluator: Optional[Evaluator] = None) -> None:
        self.cfg = cfg
        self.conn = conn or connect(cfg.db_path)
        self.store = GateStore(self.conn, cfg)
        self._evaluator = evaluator
        self.role_graph: Dict[str, frozenset] = {}
        self.hooks: List[GateHook] = []
        if cfg.enforce_session:
            self.hooks.append(SessionHook(self.store.sessions))
        if cfg.enforce_budget:
            self.hooks.append(BudgetHook(self.store.counters))
        if cfg.tool_risk_overrides:
            set_risk_ov(cfg.tool_risk_overrides)

    # ---- 策略加载 ----
    def load_policy_file(self, path: str, activate_now: bool = True,
                         note: str = "") -> int:
        from ..store.jsonfmt import PolicyFileError, load_bundle
        try:
            bundle = load_bundle(path)
        except PolicyFileError as exc:
            raise ConfigurationError(str(exc)) from exc
        if bundle["errors"]:
            raise ValueError("策略校验未通过: " + "; ".join(bundle["errors"]))
        version = create_version(self.conn, bundle["name"], bundle["policies"],
                                 source=path, note=note or bundle["description"])
        if activate_now:
            activate(self.conn, version)
            self._evaluator = None  # 让下次评估重新加载
        return version

    def load_policy_dict(self, data: Dict[str, Any],
                         activate_now: bool = True) -> int:
        from ..store.jsonfmt import parse_bundle
        name, desc, roles, policies = parse_bundle(data)
        from ..contract.validate import validate_policies
        errs = validate_policies(policies)
        if errs:
            raise ValueError("策略校验未通过: " + "; ".join(errs))
        version = create_version(self.conn, name, policies, source="<inline>",
                                 note=desc)
        if activate_now:
            activate(self.conn, version)
            self._evaluator = None
        if roles:
            self.role_graph = roles
        self._evaluator = None
        return version

    def _get_evaluator(self) -> Evaluator:
        version, policies, checksum = active_policies(self.conn)
        # 缓存键 = 版本号 + 内容 checksum：同版本号内容变了也要重建
        cache_key = "%s:%s" % (version, checksum)
        if self._evaluator is not None and getattr(self, "_eval_key", "") == cache_key:
            return self._evaluator
        role_graph = self.role_graph or self._role_graph_from_latest(version)
        ev = Evaluator(policies, role_graph, env_vars=self.cfg.env_vars,
                       version=str(version))
        self._evaluator = ev
        self._eval_key = cache_key
        return ev

    def _role_graph_from_latest(self, version: int) -> Dict[str, frozenset]:
        row = self.conn.execute(
            "SELECT source FROM policy_sets WHERE version = ?",
            (version,)).fetchone()
        if row is None:
            return {}
        src = row["source"]
        if src and src.endswith(".json"):
            try:
                from ..store.jsonfmt import load_bundle
                b = load_bundle(src)
                return b["roles"]
            except Exception:  # noqa: BLE001 —— 角色表读不到就空表，不阻断评估
                return {}
        return {}

    # ---- 请求构造辅助 ----
    def build_request(self, principal: Principal, action: Action,
                      resource: Resource, context: Optional[Dict[str, Any]] = None,
                      session: str = "", params: Any = None,
                      now: Optional[str] = None) -> Request:
        ctx = dict(context or {})
        if "risk" not in ctx:
            ctx["risk"] = classify(action, params,
                                   self.cfg.tool_risk_overrides)
        else:
            ctx["risk"] = clamp_risk(ctx["risk"])
        ctx.setdefault("env", self.cfg.env)
        return Request(action=action, resource=resource, principal=principal,
                       context=ctx, session=session, now=now or utc_now_iso())

    # ---- 核心：检查 ----
    def check(self, request: Request, record: bool = True) -> Decision:
        started = time.perf_counter()
        if not request.now:
            request = request.with_now(utc_now_iso())
        evaluator = self._get_evaluator()
        effect_decision = evaluator.evaluate(request)

        # 先算策略决策，再叠运行时约束
        constraint: Optional[Decision] = None
        if effect_decision.effect == ALLOW:
            for hook in self.hooks:
                d = hook.before(request)
                if d is not None:
                    constraint = d
                    break

        if constraint is not None:
            decision = constraint
        else:
            decision = effect_decision

        # ASK 升级与审批消费
        approval_id = ""
        if decision.effect == ASK and not self.cfg.enforce_approval:
            decision = Decision(
                effect=DENY, request_id=request.request_id,
                matched_ask=decision.matched_ask,
                reasons=decision.reasons + ("审批层已关闭，按拒绝处理",),
                policy_version=decision.policy_version)
        if decision.effect == ASK and self.cfg.enforce_approval:
            digest = request.digest()
            existing = self.store.approvals.find_valid_for(digest)
            if existing is not None:
                if self.store.approvals.consume(existing["approval_id"], digest):
                    decision = Decision(
                        effect=ALLOW, request_id=request.request_id,
                        matched_permit=decision.matched_permit,
                        matched_ask=decision.matched_ask,
                        reasons=decision.reasons
                        + ("已获人工审批并消费: %s" % existing["approval_id"],),
                        policy_version=decision.policy_version)
                    approval_id = existing["approval_id"]
                else:
                    decision = Decision(
                        effect=ASK, request_id=request.request_id,
                        matched_ask=decision.matched_ask,
                        reasons=decision.reasons + ("审批单消费失败，需重新审批",),
                        policy_version=decision.policy_version)
            if decision.effect == ASK:
                approval_id = self.store.approvals.create(
                    request.request_id, digest,
                    ttl_seconds=self.cfg.approval_ttl_seconds)
                decision = Decision(
                    effect=ASK, request_id=request.request_id,
                    matched_forbid=decision.matched_forbid,
                    matched_permit=decision.matched_permit,
                    matched_ask=decision.matched_ask,
                    reasons=decision.reasons
                    + ("待审批单: %s" % approval_id,),
                    policy_version=decision.policy_version)

        # after 钩子只在 ALLOW 时记账
        if decision.effect == ALLOW:
            for hook in self.hooks:
                decision = hook.after(request, decision)
            if request.session and self.cfg.enforce_session:
                try:
                    self.store.sessions.charge(request.session)
                except sqlite3.Error:
                    pass

        latency = round((time.perf_counter() - started) * 1000, 3)
        reasons = decision.reasons
        if approval_id:
            reasons = reasons + ("approval_id=%s" % approval_id,)
        final = Decision(
            effect=decision.effect, request_id=decision.request_id,
            matched_forbid=decision.matched_forbid,
            matched_permit=decision.matched_permit,
            matched_ask=decision.matched_ask,
            reasons=reasons,
            latency_ms=latency, policy_version=decision.policy_version,
            fail_closed=decision.fail_closed)

        if record:
            self.store.audit.record_request(request)
            self.store.audit.record_decision(request, final)
        return final

    # ---- execute：check + 回调 + 异常封口 ----
    def execute(self, request: Request, fn: Callable[[], Any],
                on_ask: str = "raise") -> Any:
        decision = self.check(request)
        if decision.effect == ALLOW:
            return fn()
        if decision.effect == ASK:
            approval_id = ""
            for r in decision.reasons:
                if r.startswith("approval_id="):
                    approval_id = r.split("=", 1)[1]
            from .errors import ApprovalRequiredError, ToolDeniedError
            if on_ask == "return_decision":
                return decision
            raise ApprovalRequiredError(approval_id, decision)
        from .errors import ToolDeniedError
        raise ToolDeniedError(decision, request.action.canonical)

    # ---- 策略热更新 ----
    def reload(self) -> None:
        self._evaluator = None

    def activate_version(self, version: int) -> None:
        activate(self.conn, version)
        self._evaluator = None

    def current_version(self) -> int:
        return active_version(self.conn)

    def stats(self) -> Dict[str, Any]:
        return self.store.audit.stats()

    def close(self) -> None:
        try:
            self.conn.close()
        except sqlite3.Error:
            pass

    def __enter__(self) -> "PolicyGate":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


# ---------------------------------------------------------------------------
# 上下文管理器（with 语法）
# ---------------------------------------------------------------------------

class GateContext:
    def __init__(self, cfg: RuntimeConfig) -> None:
        self.cfg = cfg
        self.gate: Optional[PolicyGate] = None

    def __enter__(self) -> PolicyGate:
        self.gate = PolicyGate(self.cfg)
        return self.gate

    def __exit__(self, exc_type, exc, tb) -> None:
        if self.gate is not None:
            self.gate.close()
