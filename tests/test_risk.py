"""风险分级与引擎边界测试。"""
from __future__ import annotations

import unittest

from policygate.contract.model import Action
from policygate.engine.risk import (DEFAULT_ACTION_RISK, DESTRUCTIVE_FLAGS,
                                     clamp_risk, classify, describe_risk,
                                     risk_of_action, set_overrides)


class TestRisk(unittest.TestCase):
    def setUp(self):
        set_overrides(None)

    def tearDown(self):
        set_overrides(None)

    def test_read_verbs(self):
        for v in ("read", "get", "list", "search", "query"):
            self.assertEqual(risk_of_action(Action.parse("x." + v)), 1, v)

    def test_write_verbs(self):
        for v in ("create", "write", "update", "put", "patch"):
            self.assertEqual(risk_of_action(Action.parse("x." + v)), 2, v)

    def test_money_verbs(self):
        for v in ("pay", "transfer", "charge", "refund"):
            self.assertEqual(risk_of_action(Action.parse("x." + v)), 3, v)

    def test_destructive_verbs(self):
        for v in ("delete", "drop", "destroy", "purge"):
            self.assertEqual(risk_of_action(Action.parse("x." + v)), 4, v)

    def test_sub_action_takes_priority(self):
        # git.push.force -> sub=force -> 查表没有 force，回落到 verb push=2
        self.assertEqual(risk_of_action(Action.parse("git.push.force")), 2)

    def test_unknown_verb_defaults_to_write(self):
        self.assertEqual(risk_of_action(Action.parse("x.frobnicate")), 2)

    def test_escalate_by_params_force(self):
        self.assertEqual(classify(Action.parse("git.push"),
                                  {"flags": "--force"}), 4)

    def test_escalate_nested_params(self):
        self.assertEqual(classify(Action.parse("git.push"),
                                  {"opts": ["--hard"]}), 4)

    def test_escalate_rm_rf(self):
        self.assertEqual(classify(Action.parse("shell.exec"),
                                  {"cmd": "rm -rf /tmp/x"}), 4)

    def test_no_escalation_normal(self):
        self.assertEqual(classify(Action.parse("git.push"),
                                  {"branch": "feature/x"}), 2)

    def test_clamp(self):
        self.assertEqual(clamp_risk(9), 4)
        self.assertEqual(clamp_risk(-1), 0)
        self.assertEqual(clamp_risk("x"), 0)

    def test_describe(self):
        self.assertEqual(describe_risk(1), "read")
        self.assertEqual(describe_risk(4), "destructive")

    def test_set_overrides_effective(self):
        set_overrides({"exec": 4})
        self.assertEqual(risk_of_action(Action.parse("shell.exec")), 4)
        set_overrides(None)
        self.assertEqual(risk_of_action(Action.parse("shell.exec")), 2)

    def test_destructive_flags_nonempty(self):
        self.assertTrue(DESTRUCTIVE_FLAGS)
        self.assertIn("--force", DESTRUCTIVE_FLAGS)


if __name__ == "__main__":
    unittest.main()
