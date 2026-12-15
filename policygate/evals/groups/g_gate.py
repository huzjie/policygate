"""自检组：PolicyGate 端到端（真实落库、真实审批、真实会话）。"""

from __future__ import annotations

import tempfile
import os
from typing import List, Tuple

from ...contract.model import Action, Principal, Resource
from ...runtime.config import RuntimeConfig
from ...runtime.gate import PolicyGate
from ...store.audit import verify_chain
from ._reg import reg

NOW = "2026-12-15T10:00:00Z"


def _bundle():
    return {
        "name": "selftest",
        "roles": {"ops": ["admin"], "admin": [], "viewer": []},
        "policies": [
            {"pid": "p-read", "effect": "permit", "principal": "role:viewer",
             "action": "git.*", "resource": "repo:*"},
            {"pid": "p-push", "effect": "permit", "principal": "role:ops",
             "action": "git.push", "resource": "repo:acme/*"},
            {"pid": "f-force", "effect": "forbid", "principal": "role:ops",
             "action": "git.push.force", "resource": "repo:acme/*",
             "priority": 10},
            {"pid": "a-del", "effect": "ask", "principal": "role:ops",
             "action": "repo.delete", "resource": "repo:acme/*"},
            {"pid": "p-deploy", "effect": "permit", "principal": "role:ops",
             "action": "deploy.*", "resource": "env:*",
             "conditions": [
                 {"attr": "context.risk", "op": "lte", "values": [2]},
                 {"attr": "context.ticket", "op": "prefix", "values": ["CHG-"]}]},
        ],
    }


def _mk():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    cfg = RuntimeConfig(db_path=path, audit_jsonl=path + ".jsonl")
    gate = PolicyGate(cfg)
    gate.load_policy_dict(_bundle())
    return gate, path


def _cleanup(gate, path):
    gate.close()
    for p in (path, path + ".jsonl", path + "-wal", path + "-shm"):
        try:
            os.unlink(p)
        except OSError:
            pass


@reg("组: gate")
def run() -> List[Tuple[str, bool, str]]:
    out: List[Tuple[str, bool, str]] = []
    gate, path = _mk()
    try:
        ops = Principal("codex", frozenset({"ops"}))
        viewer = Principal("bot", frozenset({"viewer"}))

        # 1) ALLOW 落库
        r = gate.build_request(viewer, Action.parse("git.read"),
                               Resource("repo", "acme/api"), now=NOW)
        d = gate.check(r)
        out.append(("ALLOW", d.effect == "ALLOW" and d.allowed, d.effect))
        out.append(("ALLOW 被记账", gate.store.audit.stats()["total"] == 1,
                    str(gate.store.audit.stats()["total"])))

        # 2) DENY（forbid）
        r2 = gate.build_request(ops, Action.parse("git.push.force"),
                                Resource("repo", "acme/api"), now=NOW)
        d2 = gate.check(r2)
        out.append(("forbid DENY", d2.effect == "DENY"
                    and "f-force" in d2.matched_forbid, d2.effect))

        # 3) ASK 创建审批单
        r3 = gate.build_request(ops, Action.parse("repo.delete"),
                                Resource("repo", "acme/api"), now=NOW)
        d3 = gate.check(r3)
        apr = [x.split("=", 1)[1] for x in d3.reasons
               if x.startswith("approval_id=")]
        out.append(("ASK 建审批单", d3.effect == "ASK" and bool(apr),
                    apr[0] if apr else "无"))
        if apr:
            gate.store.approvals.decide(apr[0], True, "alice", "ok")
            # 重新走一遍同样的请求（同一 digest）
            d4 = gate.check(r3)
            out.append(("审批后放行", d4.effect == "ALLOW", d4.effect))
            # 审批单只能消费一次
            d5 = gate.check(r3)
            out.append(("审批单一次性", d5.effect == "ASK", d5.effect))

        # 4) 条件 permit
        r5 = gate.build_request(ops, Action.parse("deploy.prod"),
                                Resource("env", "prod"),
                                context={"ticket": "CHG-1"}, now=NOW)
        d6 = gate.check(r5)
        out.append(("条件 permit", d6.effect == "ALLOW", d6.effect))
        r6 = gate.build_request(ops, Action.parse("deploy.prod"),
                                Resource("env", "prod"),
                                context={"ticket": "INC-1"}, now=NOW)
        out.append(("条件不满足 DENY",
                    gate.check(r6).effect == "DENY", "INC-1"))

        # 5) 会话：吊销后拒绝
        gate.store.sessions.open("sess-1", "codex", 1800,
                                 {"max_calls": 3, "max_risk_sum": 0,
                                  "max_deny": 0})
        r7 = gate.build_request(ops, Action.parse("git.push"),
                                Resource("repo", "acme/api"),
                                session="sess-1", now=NOW)
        out.append(("会话内放行", gate.check(r7).effect == "ALLOW",
                    "sess-1"))
        gate.store.sessions.revoke("sess-1")
        out.append(("吊销后拒绝",
                    gate.check(r7).effect == "DENY", "revoked"))
        # 预算耗尽
        gate.store.sessions.open("sess-2", "codex", 1800,
                                 {"max_calls": 2, "max_risk_sum": 0,
                                  "max_deny": 0})
        r8 = gate.build_request(ops, Action.parse("git.push"),
                                Resource("repo", "acme/api"),
                                session="sess-2", now=NOW)
        gate.check(r8)
        gate.check(r8)
        out.append(("会话次数预算耗尽",
                    gate.check(r8).effect == "DENY", "max_calls=2"))

        # 6) 解释可输出
        ex = gate._get_evaluator().explain(r2)
        out.append(("explain 有规则列表",
                    len(ex.get("rules", [])) >= 4, str(len(ex.get("rules", [])))))

        # 7) 账本文件校验
        ok, probs = verify_chain(path + ".jsonl")
        out.append(("审计 JSONL 链完好", ok, probs[0][:30] if probs else "ok"))

        # 8) 版本回滚
        v_before = gate.current_version()
        v_new = gate.load_policy_dict({
            "name": "looser",
            "policies": _bundle()["policies"] + [
                {"pid": "p-extra", "effect": "permit", "principal": "**",
                 "action": "repo.delete", "resource": "env:*"}]})
        out.append(("策略新版本", v_new == v_before + 1, "%s->%s" % (v_before, v_new)))
        gate.activate_version(v_before)
        out.append(("回滚旧版本", gate.current_version() == v_before, str(v_before)))
    finally:
        _cleanup(gate, path)
    return out
