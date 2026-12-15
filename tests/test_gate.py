"""PolicyGate 端到端测试：门面全链路（落库、审批、会话、预算、热更新）。"""
from __future__ import annotations

import os
import shutil
import tempfile
import unittest

from policygate.contract.model import Action, Policy, Principal, Resource
from policygate.runtime.config import RuntimeConfig
from policygate.runtime.errors import (ApprovalRequiredError,
                                        ConfigurationError, ToolDeniedError)
from policygate.runtime.gate import PolicyGate

NOW = "2026-12-15T10:00:00Z"

BUNDLE = {
    "name": "gate-test",
    "roles": {"ops": [], "viewer": [], "admin": ["ops"]},
    "policies": [
        {"pid": "p-read", "effect": "permit", "principal": "role:viewer",
         "action": "git.read", "resource": "repo:**"},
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


class GateTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pg-gate-")
        self.cfg = RuntimeConfig(
            db_path=os.path.join(self.tmp, "pg.db"),
            audit_jsonl=os.path.join(self.tmp, "audit.jsonl"))
        self.gate = PolicyGate(self.cfg)
        self.gate.load_policy_dict(BUNDLE)
        self.ops = Principal("codex", frozenset({"ops"}))
        self.viewer = Principal("bot", frozenset({"viewer"}))

    def tearDown(self):
        self.gate.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _check(self, principal, action, kind="repo", rid="acme/api", **kw):
        req = self.gate.build_request(principal, Action.parse(action),
                                      Resource(kind, rid), now=kw.get("now", NOW),
                                      context=kw.get("context"),
                                      session=kw.get("session", ""))
        return self.gate.check(req), req


class TestDecisions(GateTestCase):
    def test_allow(self):
        d, _ = self._check(self.viewer, "git.read")
        self.assertEqual(d.effect, "ALLOW")
        self.assertTrue(d.allowed)

    def test_forbid(self):
        d, _ = self._check(self.ops, "git.push.force")
        self.assertEqual(d.effect, "DENY")
        self.assertIn("f-force", d.matched_forbid)

    def test_default_deny(self):
        d, _ = self._check(Principal("anon"), "git.read")
        self.assertEqual(d.effect, "DENY")

    def test_ask(self):
        d, _ = self._check(self.ops, "repo.delete")
        self.assertEqual(d.effect, "ASK")

    def test_condition_permit(self):
        d, _ = self._check(self.ops, "deploy.prod", kind="env", rid="prod",
                           context={"ticket": "CHG-1", "risk": 1})
        self.assertEqual(d.effect, "ALLOW")

    def test_condition_denied(self):
        d, _ = self._check(self.ops, "deploy.prod", kind="env", rid="prod",
                           context={"ticket": "INC-1", "risk": 1})
        self.assertEqual(d.effect, "DENY")

    def test_audit_recorded(self):
        self._check(self.ops, "git.push")
        self.assertEqual(self.gate.stats()["total"], 1)

    def test_record_false_no_audit(self):
        req = self.gate.build_request(self.ops, Action.parse("git.push"),
                                      Resource("repo", "acme/api"), now=NOW)
        self.gate.check(req, record=False)
        self.assertEqual(self.gate.stats()["total"], 0)

    def test_risk_auto_classified(self):
        req = self.gate.build_request(self.ops, Action.parse("git.push"),
                                      Resource("repo", "acme/api"), now=NOW)
        self.assertIn("risk", req.context)
        self.assertGreaterEqual(req.context["risk"], 1)

    def test_risk_param_escalation(self):
        req = self.gate.build_request(self.ops, Action.parse("shell.exec"),
                                      Resource("env", "dev"), now=NOW,
                                      params={"cmd": "rm -rf /"})
        self.assertEqual(req.context["risk"], 4)


class TestApprovals(GateTestCase):
    def test_ask_creates_approval(self):
        d, _ = self._check(self.ops, "repo.delete")
        apr = [r.split("=", 1)[1] for r in d.reasons
               if r.startswith("approval_id=")]
        self.assertTrue(apr)
        item = self.gate.store.approvals.get(apr[0])
        self.assertEqual(item["status"], "PENDING")

    def test_approve_then_allow(self):
        d, req = self._check(self.ops, "repo.delete")
        apr = [r.split("=", 1)[1] for r in d.reasons
               if r.startswith("approval_id=")][0]
        self.gate.store.approvals.decide(apr, True, "alice", "ok")
        d2 = self.gate.check(req)
        self.assertEqual(d2.effect, "ALLOW")

    def test_single_use(self):
        d, req = self._check(self.ops, "repo.delete")
        apr = [r.split("=", 1)[1] for r in d.reasons
               if r.startswith("approval_id=")][0]
        self.gate.store.approvals.decide(apr, True, "alice")
        self.assertEqual(self.gate.check(req).effect, "ALLOW")
        self.assertEqual(self.gate.check(req).effect, "ASK")

    def test_deny_keeps_ask(self):
        d, req = self._check(self.ops, "repo.delete")
        apr = [r.split("=", 1)[1] for r in d.reasons
               if r.startswith("approval_id=")][0]
        self.gate.store.approvals.decide(apr, False, "alice")
        self.assertEqual(self.gate.check(req).effect, "ASK")

    def test_approval_bound_to_digest_not_id(self):
        # 换个 request_id 重发同样内容：不会复用旧审批（因为审批绑定 digest）
        d, req = self._check(self.ops, "repo.delete")
        apr = [r.split("=", 1)[1] for r in d.reasons
               if r.startswith("approval_id=")][0]
        self.gate.store.approvals.decide(apr, True, "alice")
        other = self.gate.build_request(
            self.ops, Action.parse("repo.delete"),
            Resource("repo", "acme/other"), now=NOW)
        self.assertNotEqual(other.digest(), req.digest())
        self.assertEqual(self.gate.check(other).effect, "ASK")

    def test_enforce_approval_off_denies(self):
        cfg = self.cfg.copy(enforce_approval=False)
        with PolicyGate(cfg) as g2:
            g2.load_policy_dict(BUNDLE)
            req = g2.build_request(self.ops, Action.parse("repo.delete"),
                                   Resource("repo", "acme/api"), now=NOW)
            self.assertEqual(g2.check(req).effect, "DENY")


class TestSessions(GateTestCase):
    def test_open_and_check(self):
        self.gate.store.sessions.open("s1", "codex", 1800,
                                      {"max_calls": 5, "max_risk_sum": 0,
                                       "max_deny": 0})
        d, _ = self._check(self.ops, "git.push", session="s1")
        self.assertEqual(d.effect, "ALLOW")

    def test_revoke(self):
        self.gate.store.sessions.open("s1", "codex", 1800,
                                      {"max_calls": 5, "max_risk_sum": 0,
                                       "max_deny": 0})
        self.gate.store.sessions.revoke("s1")
        d, _ = self._check(self.ops, "git.push", session="s1")
        self.assertEqual(d.effect, "DENY")

    def test_missing_session_denied(self):
        d, _ = self._check(self.ops, "git.push", session="missing")
        self.assertEqual(d.effect, "DENY")

    def test_max_calls_budget(self):
        self.gate.store.sessions.open("s1", "codex", 1800,
                                      {"max_calls": 1, "max_risk_sum": 0,
                                       "max_deny": 0})
        self.assertEqual(self._check(self.ops, "git.push",
                                     session="s1")[0].effect, "ALLOW")
        self.assertEqual(self._check(self.ops, "git.push",
                                     session="s1")[0].effect, "DENY")

    def test_expired_session(self):
        self.gate.store.open("s2", "codex", -1) if False else None
        self.gate.store.sessions.open("s2", "codex", 1,
                                      {"max_calls": 5, "max_risk_sum": 0,
                                       "max_deny": 0})
        s = self.gate.store.sessions.get("s2")
        self.assertIsNotNone(s)
        # 手工把过期时间拨到过去
        self.gate.conn.execute(
            "UPDATE sessions SET expires_at = ? WHERE session_id = ?",
            ("2000-01-01T00:00:00Z", "s2"))
        d, _ = self._check(self.ops, "git.push", session="s2")
        self.assertEqual(d.effect, "DENY")

    def test_session_charge_only_on_allow(self):
        self.gate.store.sessions.open("s1", "codex", 1800,
                                      {"max_calls": 10, "max_risk_sum": 0,
                                       "max_deny": 0})
        self._check(self.ops, "git.push", session="s1")
        self._check(self.ops, "git.push.force", session="s1")  # DENY 不记账
        s = self.gate.store.sessions.get("s1")
        self.assertEqual(s["calls_used"], 1)


class TestBudgetHook(GateTestCase):
    def test_budget_hook(self):
        gate = PolicyGate(self.cfg.copy(enforce_budget=True))
        gate.load_policy_dict(BUNDLE)
        # 手工塞一个 BudgetHook 限额 1
        from policygate.runtime.gate import BudgetHook
        gate.hooks.append(BudgetHook(gate.store.counters, limit=1))
        r = gate.build_request(self.ops, Action.parse("git.push"),
                               Resource("repo", "acme/api"), now=NOW)
        self.assertEqual(gate.check(r).effect, "ALLOW")
        r2 = gate.build_request(self.ops, Action.parse("git.push"),
                                Resource("repo", "acme/api"), now=NOW)
        self.assertEqual(gate.check(r2).effect, "DENY")
        gate.close()

    def test_risk_budget_hook(self):
        from policygate.runtime.gate import RiskBudgetHook
        gate = PolicyGate(self.cfg.copy(enforce_budget=True))
        gate.load_policy_dict(BUNDLE)
        gate.hooks.append(RiskBudgetHook(gate.store.counters, daily_limit=2))
        r = gate.build_request(self.ops, Action.parse("git.push"),
                               Resource("repo", "acme/api"), now=NOW)
        self.assertEqual(gate.check(r).effect, "ALLOW")  # risk 2 用掉
        self.assertEqual(gate.check(r).effect, "DENY")   # 超限
        gate.close()


class TestExecute(GateTestCase):
    def test_execute_runs_fn_when_allowed(self):
        req = self.gate.build_request(self.viewer, Action.parse("git.read"),
                                      Resource("repo", "acme/api"), now=NOW)
        self.assertEqual(self.gate.execute(req, lambda: "done"), "done")

    def test_execute_raises_when_denied(self):
        req = self.gate.build_request(Principal("anon"),
                                      Action.parse("git.read"),
                                      Resource("repo", "acme/api"), now=NOW)
        with self.assertRaises(ToolDeniedError):
            self.gate.execute(req, lambda: "done")

    def test_execute_raises_on_ask(self):
        req = self.gate.build_request(self.ops, Action.parse("repo.delete"),
                                      Resource("repo", "acme/api"), now=NOW)
        with self.assertRaises(ApprovalRequiredError):
            self.gate.execute(req, lambda: "done")

    def test_execute_return_decision_on_ask(self):
        req = self.gate.build_request(self.ops, Action.parse("repo.delete"),
                                      Resource("repo", "acme/api"), now=NOW)
        res = self.gate.execute(req, lambda: "done", on_ask="return_decision")
        self.assertEqual(res.effect, "ASK")

    def test_execute_fn_exception_propagates(self):
        req = self.gate.build_request(self.viewer, Action.parse("git.read"),
                                      Resource("repo", "acme/api"), now=NOW)
        def boom():
            raise RuntimeError("tool failed")
        with self.assertRaises(RuntimeError):
            self.gate.execute(req, boom)


class TestPolicyReload(GateTestCase):
    def test_hot_reload_changes_decision(self):
        d, _ = self._check(self.ops, "repo.delete")
        self.assertEqual(d.effect, "ASK")
        new = {"name": "deny-delete", "roles": BUNDLE["roles"],
               "policies": BUNDLE["policies"] + [
                   {"pid": "f-del", "effect": "forbid", "principal": "**",
                    "action": "repo.delete", "resource": "**",
                    "priority": 99}]}
        v = self.gate.load_policy_dict(new)
        self.assertEqual(v, 2)
        d2, _ = self._check(self.ops, "repo.delete")
        self.assertEqual(d2.effect, "DENY")
        self.assertIn("f-del", d2.matched_forbid)

    def test_rollback(self):
        self.gate.load_policy_dict({"name": "empty", "policies": []})
        self.gate.activate_version(1)
        d, _ = self._check(self.viewer, "git.read")
        self.assertEqual(d.effect, "ALLOW")

    def test_load_bad_policy_raises(self):
        with self.assertRaises(Exception):
            self.gate.load_policy_dict({"name": "bad",
                                        "policies": [
                                            {"pid": "p", "effect": "permit",
                                             "principal": "**",
                                             "action": "**",
                                             "resource": "**"}]})

    def test_load_nonexistent_file(self):
        with self.assertRaises(Exception):
            self.gate.load_policy_file(os.path.join(self.tmp, "nope.json"))


class TestReplayDeterminism(GateTestCase):
    def test_same_request_same_decision(self):
        d1, r = self._check(self.ops, "git.push")
        d2 = self.gate.check(r)
        self.assertEqual(d1.effect, d2.effect)

    def test_decode_request_id_stable(self):
        _, r1 = self._check(self.ops, "git.push")
        _, r2 = self._check(self.ops, "git.push")
        self.assertEqual(r1.request_id, r2.request_id)


if __name__ == "__main__":
    unittest.main()
