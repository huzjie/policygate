"""决策合并与冲突检测测试。"""
from __future__ import annotations

import unittest

from policygate.contract.model import Condition, Policy, Request, Action, \
    Resource, Principal
from policygate.contract.verdict import (coerce_fail_closed, combine, conflicts,
                                         decision_fingerprint, describe,
                                         effect_of, is_deny,
                                         shadowed_policies, sort_policies)


def P(pid, effect, **kw):
    return Policy(pid, effect, kw.get("principal", "**"),
                  kw.get("action", "**"), kw.get("resource", "**"),
                  priority=kw.get("priority", 0),
                  conditions=kw.get("conditions", ()))


class TestCombine(unittest.TestCase):
    def test_empty_is_deny(self):
        d = combine("r", [])
        self.assertEqual(d.effect, "DENY")
        self.assertIn("默认拒绝", d.explanation())

    def test_single_permit(self):
        d = combine("r", [P("p1", "permit")])
        self.assertEqual(d.effect, "ALLOW")
        self.assertEqual(d.matched_permit, ("p1",))

    def test_forbid_wins(self):
        d = combine("r", [P("p1", "permit"), P("f1", "forbid", priority=99)])
        self.assertEqual(d.effect, "DENY")
        self.assertEqual(d.matched_forbid, ("f1",))

    def test_forbid_wins_even_low_priority(self):
        # 合并规则里 forbid 永远赢，与 priority 无关（priority 只影响排序）
        d = combine("r", [P("p1", "permit", priority=100),
                          P("f1", "forbid", priority=1)])
        self.assertEqual(d.effect, "DENY")

    def test_ask_wins_over_permit(self):
        d = combine("r", [P("p1", "permit"), P("a1", "ask")])
        self.assertEqual(d.effect, "ASK")
        self.assertEqual(d.matched_ask, ("a1",))
        self.assertIn("p1", d.matched_permit)

    def test_forbid_wins_over_ask(self):
        d = combine("r", [P("a1", "ask"), P("f1", "forbid")])
        self.assertEqual(d.effect, "DENY")

    def test_matched_pids_sorted(self):
        d = combine("r", [P("p2", "permit"), P("p1", "permit")])
        self.assertEqual(d.matched_permit, ("p1", "p2"))

    def test_allows_lists_permits_even_when_deny(self):
        d = combine("r", [P("p1", "permit"), P("f1", "forbid")])
        self.assertIn("p1", d.matched_permit)

    def test_policy_version_carried(self):
        d = combine("r", [P("p1", "permit")], policy_version="7")
        self.assertEqual(d.policy_version, "7")

    def test_reasons_list_forbid_pids(self):
        d = combine("r", [P("f1", "forbid")])
        self.assertTrue(any("f1" in r for r in d.reasons))


class TestFailClosed(unittest.TestCase):
    def test_coerce_on_exception(self):
        d = coerce_fail_closed(RuntimeError("boom"), "req_1")
        self.assertEqual(d.effect, "ERROR")
        self.assertTrue(d.fail_closed)

    def test_effect_of_default_deny(self):
        d = coerce_fail_closed(RuntimeError("x"), "r")
        self.assertEqual(effect_of(d), "DENY")

    def test_effect_of_custom(self):
        d = coerce_fail_closed(RuntimeError("x"), "r")
        self.assertEqual(effect_of(d, on_error="ASK"), "ASK")

    def test_is_deny(self):
        self.assertTrue(is_deny("DENY"))
        self.assertTrue(is_deny("ERROR"))
        self.assertFalse(is_deny("ALLOW"))
        self.assertFalse(is_deny("ASK"))


class TestConflicts(unittest.TestCase):
    def test_identical_three_elements_reported(self):
        ps = [P("p1", "permit", principal="role:ops", action="git.push",
                resource="repo:*"),
              P("f1", "forbid", principal="role:ops", action="git.push",
                resource="repo:*", priority=5)]
        c = conflicts(ps)
        self.assertEqual(len(c), 1)
        self.assertEqual(c[0][0], "p1")
        self.assertEqual(c[0][1], "f1")

    def test_different_resource_not_conflict(self):
        ps = [P("p1", "permit", principal="role:ops", action="git.push",
                resource="repo:*"),
              P("f1", "forbid", principal="role:ops", action="git.push",
                resource="repo:other")]
        self.assertEqual(conflicts(ps), [])

    def test_shadowed_permit(self):
        ps = [P("p1", "permit", principal="role:ops", action="git.push",
                resource="repo:*"),
              P("f1", "forbid", principal="role:ops", action="git.push",
                resource="repo:*", priority=10)]
        sh = shadowed_policies(ps)
        self.assertIn(("p1", "f1"), sh)


class TestSorting(unittest.TestCase):
    def test_priority_higher_first(self):
        ps = sort_policies([P("a", "permit", priority=1),
                            P("b", "permit", priority=10)])
        self.assertEqual(ps[0].pid, "b")

    def test_forbid_first_on_tie(self):
        ps = sort_policies([P("p", "permit"), P("f", "forbid"),
                            P("a", "ask")])
        self.assertEqual([x.pid for x in ps], ["f", "a", "p"])

    def test_pid_tie_break_deterministic(self):
        ps = sort_policies([P("b", "permit"), P("a", "permit")])
        self.assertEqual([x.pid for x in ps], ["a", "b"])


class TestFingerprint(unittest.TestCase):
    def test_fingerprint_stable(self):
        r = Request(Action.parse("git.push"), Resource("repo", "a/b"),
                    Principal("p"))
        d = combine(r.request_id, [P("p1", "permit")])
        f1 = decision_fingerprint(r, d, ["p1"])
        f2 = decision_fingerprint(r, d, ["p1"])
        self.assertEqual(f1, f2)

    def test_fingerprint_order_independent(self):
        r = Request(Action.parse("git.push"), Resource("repo", "a/b"),
                    Principal("p"))
        d = combine(r.request_id, [P("p1", "permit"), P("p2", "permit")])
        self.assertEqual(decision_fingerprint(r, d, ["p1", "p2"]),
                         decision_fingerprint(r, d, ["p2", "p1"]))

    def test_describe(self):
        d = combine("r", [P("p1", "permit")])
        self.assertIn("ALLOW", describe(d))

    def test_describe_fail_closed(self):
        d = coerce_fail_closed(RuntimeError("x"), "r")
        self.assertIn("fail-closed", describe(d))


if __name__ == "__main__":
    unittest.main()
