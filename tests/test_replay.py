"""回放与配置测试：确定性重放、策略变更影响、配置字段必须真的生效。"""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest

from policygate.contract.model import Action, Principal, Resource
from policygate.runtime.config import (ConfigError, RuntimeConfig, load_config,
                                        save_config, default_config_dict)
from policygate.runtime.gate import PolicyGate
from policygate.runtime.replay import (diff_under_new_policy, load_decision,
                                        load_request, replay_batch, replay_one)

NOW = "2026-12-15T10:00:00Z"

BUNDLE = {
    "name": "replay-test",
    "roles": {"ops": [], "viewer": []},
    "policies": [
        {"pid": "p-read", "effect": "permit", "principal": "role:viewer",
         "action": "git.read", "resource": "repo:**"},
        {"pid": "p-push", "effect": "permit", "principal": "role:ops",
         "action": "git.push", "resource": "repo:acme/*"},
    ],
}


class ReplayCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pg-replay-")
        self.gate = PolicyGate(RuntimeConfig(
            db_path=os.path.join(self.tmp, "pg.db")))
        self.gate.load_policy_dict(BUNDLE)
        self.ops = Principal("codex", frozenset({"ops"}))
        self.viewer = Principal("bot", frozenset({"viewer"}))

    def tearDown(self):
        self.gate.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, principal, action, rid="acme/api", **kw):
        req = self.gate.build_request(principal, Action.parse(action),
                                      Resource("repo", rid), now=NOW)
        return self.gate.check(req), req

    def test_load_request(self):
        d, req = self._run(self.ops, "git.push")
        loaded = load_request(self.gate.conn, req.request_id)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.digest(), req.digest())

    def test_load_decision(self):
        d, req = self._run(self.ops, "git.push")
        loaded = load_decision(self.gate.conn, req.request_id)
        self.assertEqual(loaded.effect, d.effect)

    def test_replay_consistent(self):
        d, req = self._run(self.ops, "git.push")
        res = replay_one(self.gate.conn, req.request_id)
        self.assertTrue(res["consistent"])

    def test_replay_unknown(self):
        res = replay_one(self.gate.conn, "req_doesnotexist")
        self.assertFalse(res["found"])

    def test_replay_under_new_version_detects_change(self):
        d, req = self._run(self.ops, "git.push")
        self.gate.load_policy_dict({"name": "v2", "roles": BUNDLE["roles"],
                                    "policies": []})
        res = replay_one(self.gate.conn, req.request_id)
        self.assertFalse(res["consistent"])
        self.assertEqual(res["replayed"]["effect"], "DENY")

    def test_replay_same_version_explicit(self):
        d, req = self._run(self.ops, "git.push")
        res = replay_one(self.gate.conn, req.request_id, version=1)
        self.assertTrue(res["consistent"])

    def test_replay_batch(self):
        for i in range(4):
            self._run(self.ops, "git.push", rid="acme/r%d" % i)
        res = replay_batch(self.gate.conn)
        self.assertEqual(res["total"], 4)
        self.assertEqual(res["mismatch"], 0)
        self.assertTrue(res["consistent"])

    def test_diff_under_new_policy(self):
        self._run(self.ops, "git.push")
        self._run(self.viewer, "git.read")
        self.gate.load_policy_dict({"name": "v2", "roles": BUNDLE["roles"],
                                    "policies": []})
        d = diff_under_new_policy(self.gate.conn, 1, 2)
        self.assertEqual(d["changed_count"], 2)

    def test_diff_no_change(self):
        self._run(self.ops, "git.push")
        self.gate.load_policy_dict(dict(BUNDLE, name="same"))
        d = diff_under_new_policy(self.gate.conn, 1, 2)
        self.assertEqual(d["changed_count"], 0)


class TestConfig(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pg-cfg-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_defaults(self):
        cfg = RuntimeConfig()
        self.assertTrue(cfg.fail_closed)
        self.assertEqual(cfg.on_error, "DENY")

    def test_load_none_returns_default(self):
        self.assertEqual(load_config(None), RuntimeConfig())

    def test_load_missing_raises(self):
        with self.assertRaises(ConfigError):
            load_config(os.path.join(self.tmp, "nope.json"))

    def test_roundtrip_file(self):
        cfg = RuntimeConfig(db_path="x.db", env="staging")
        path = os.path.join(self.tmp, "cfg.json")
        save_config(cfg, path)
        self.assertEqual(load_config(path), cfg)

    def test_unknown_field_raises(self):
        path = os.path.join(self.tmp, "bad.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"bogus": 1}, fh)
        with self.assertRaises(ConfigError):
            load_config(path)

    def test_bool_field_validated(self):
        with self.assertRaises(ConfigError):
            RuntimeConfig.from_dict({"fail_closed": "yes"})

    def test_int_field_validated(self):
        with self.assertRaises(ConfigError):
            RuntimeConfig.from_dict({"approval_ttl_seconds": "abc"})

    def test_negative_ttl_rejected(self):
        with self.assertRaises(ConfigError):
            RuntimeConfig.from_dict({"session_ttl_seconds": -1})

    def test_on_error_validated(self):
        with self.assertRaises(ConfigError):
            RuntimeConfig.from_dict({"on_error": "MAYBE"})

    def test_log_level_validated(self):
        with self.assertRaises(ConfigError):
            RuntimeConfig.from_dict({"log_level": "TRACE"})

    def test_risk_override_range(self):
        with self.assertRaises(ConfigError):
            RuntimeConfig.from_dict({"tool_risk_overrides": {"x": 9}})

    def test_copy_with_change(self):
        cfg = RuntimeConfig()
        cfg2 = cfg.copy(env="staging")
        self.assertEqual(cfg.env, "prod")
        self.assertEqual(cfg2.env, "staging")

    def test_bad_json_raises(self):
        path = os.path.join(self.tmp, "bad.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("{oops")
        with self.assertRaises(ConfigError):
            load_config(path)

    def test_top_level_not_object(self):
        path = os.path.join(self.tmp, "bad.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump([1, 2], fh)
        with self.assertRaises(ConfigError):
            load_config(path)

    def test_default_config_dict(self):
        self.assertIn("db_path", default_config_dict())
        self.assertIn("notes", default_config_dict())

    def test_notes_is_data(self):
        cfg = RuntimeConfig.from_dict({"notes": ["为什么要这个配置"]})
        self.assertEqual(cfg.notes, ["为什么要这个配置"])


class TestDecayStyleWiring(unittest.TestCase):
    """回归钉：配置字段改了必须真的改变行为（「字段加了不读」是最阴的 bug）。

    这里对 risk_overrides 与 approval_ttl_seconds 做端到端验证。
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pg-wire-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_risk_override_changes_context_risk(self):
        from policygate.engine.risk import classify
        from policygate.contract.model import Action as A
        base = classify(A.parse("shell.exec"), {})
        cfg = RuntimeConfig(db_path=":memory:",
                            tool_risk_overrides={"exec": 4})
        gate = PolicyGate(cfg)
        req = gate.build_request(Principal("codex"), Action.parse("shell.exec"),
                                 Resource("env", "dev"), now=NOW)
        self.assertGreater(req.context["risk"], base)
        gate.close()

    def test_approval_ttl_config_affects_expires_at(self):
        cfg = RuntimeConfig(db_path=":memory:", approval_ttl_seconds=60)
        gate = PolicyGate(cfg)
        gate.load_policy_dict({
            "name": "t", "roles": {},
            "policies": [{"pid": "a", "effect": "ask", "principal": "**",
                          "action": "x.y", "resource": "**"}]})
        req = gate.build_request(Principal("c"), Action.parse("x.y"),
                                 Resource("k", "r"), now=NOW)
        d = gate.check(req)
        self.assertEqual(d.effect, "ASK")
        aid = [r.split("=", 1)[1] for r in d.reasons
               if r.startswith("approval_id=")][0]
        item = gate.store.approvals.get(aid)
        # 60 秒 TTL：expires_at 与 created_at 相差不能超过 ~120s（时区/精度余量）
        from policygate.contract.model import parse_iso
        delta = (parse_iso(item["expires_at"])
                 - parse_iso(item["created_at"])).total_seconds()
        self.assertLessEqual(delta, 120)
        self.assertGreater(delta, 0)
        gate.close()


if __name__ == "__main__":
    unittest.main()
