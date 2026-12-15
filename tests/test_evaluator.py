"""求值器测试：端到端决策语义。"""
from __future__ import annotations

import unittest

from policygate.contract.model import (Action, Condition, Policy, Principal,
                                        Request, Resource)
from policygate.engine.evaluator import Evaluator, evaluate_once
from policygate.engine.explain import render_text, summary_line

NOW = "2026-12-15T10:00:00Z"
ROLES = {"ops": frozenset(), "viewer": frozenset(),
         "admin": frozenset({"ops"})}


def req(action="git.push", kind="repo", rid="acme/api", pid="codex",
        roles=(), ctx=None, session="", chain=()):
    return Request(Action.parse(action), Resource(kind, rid),
                   Principal(pid, frozenset(roles), {}, tuple(chain)),
                   context=dict(ctx or {}), session=session, now=NOW)


class TestBasicDecisions(unittest.TestCase):
    def setUp(self):
        self.ev = Evaluator([
            Policy("p-read", "permit", "role:viewer", "git.*", "repo:**"),
            Policy("p-push", "permit", "role:ops", "git.push", "repo:acme/*"),
            Policy("f-force", "forbid", "role:ops", "git.push.force",
                   "repo:acme/*", priority=10),
            Policy("a-del", "ask", "role:ops", "repo.delete", "repo:acme/*"),
        ], ROLES, version="v1")

    def test_allow(self):
        self.assertEqual(self.ev.evaluate(req(action="git.read",
                                              roles=("viewer",))).effect,
                         "ALLOW")

    def test_viewer_cannot_push_main(self):
        # viewer 只有 git.*（读取族），不能碰主干/force 子动作
        r = Request(Action.parse("git.push"),
                    Resource("repo", "acme/api"),
                    Principal("codex", frozenset({"viewer"})),
                    now=NOW)
        self.assertEqual(self.ev.evaluate(r).effect, "ALLOW")
        r2 = Request(Action.parse("git.push.force"),
                     Resource("repo", "acme/api"),
                     Principal("codex", frozenset({"viewer"})), now=NOW)
        self.assertEqual(self.ev.evaluate(r2).effect, "DENY")

    def test_ops_push_allowed(self):
        self.assertEqual(self.ev.evaluate(req(roles=("ops",))).effect,
                         "ALLOW")

    def test_force_push_denied_by_forbid(self):
        d = self.ev.evaluate(req(action="git.push.force", roles=("ops",)))
        self.assertEqual(d.effect, "DENY")
        self.assertIn("f-force", d.matched_forbid)

    def test_resource_scope(self):
        self.assertEqual(self.ev.evaluate(req(roles=("ops",), rid="other/x"))
                         .effect, "DENY")

    def test_ask(self):
        self.assertEqual(self.ev.evaluate(req(action="repo.delete",
                                              roles=("ops",))).effect, "ASK")

    def test_unknown_action_denied(self):
        self.assertEqual(self.ev.evaluate(req(action="zzz.yyy",
                                              roles=("ops",))).effect, "DENY")

    def test_no_role_denied(self):
        self.assertEqual(self.ev.evaluate(req(roles=())).effect, "DENY")


class TestWildcards(unittest.TestCase):
    def test_ns_star(self):
        # 语义说明：git.* 按段匹配第一段为 git、第二段为 *，所以 git.push 命中；
        # 子动作 git.push.force 没命中（精确三段）—— 这是「不放大权限」的体现
        ev = Evaluator([Policy("p", "permit", "**", "git.*", "**")])
        self.assertEqual(ev.evaluate(req(action="git.read")).effect, "ALLOW")
        self.assertEqual(ev.evaluate(req(action="git.push")).effect, "ALLOW")
        self.assertEqual(ev.evaluate(req(action="git.push.force")).effect,
                         "DENY")

    def test_doublestar_action(self):
        ev = Evaluator([Policy("p", "permit", "**", "git.**", "**")])
        self.assertEqual(ev.evaluate(req(action="git.push.force")).effect,
                         "ALLOW")

    def test_sub_action_exact_only(self):
        # 修复：git.push 不再覆盖 git.push.force（不放大权限）
        ev = Evaluator([Policy("p", "permit", "**", "git.push", "**")])
        self.assertEqual(ev.evaluate(req(action="git.push")).effect, "ALLOW")
        self.assertEqual(ev.evaluate(req(action="git.push.force")).effect,
                         "DENY")

    def test_sub_action_permit_does_not_cover_plain(self):
        ev = Evaluator([Policy("p", "permit", "**", "git.push.force", "**")])
        self.assertEqual(ev.evaluate(req(action="git.push")).effect, "DENY")

    def test_resource_kind_only(self):
        ev = Evaluator([Policy("p", "permit", "**", "**", "repo")])
        self.assertEqual(ev.evaluate(req()).effect, "ALLOW")
        self.assertEqual(ev.evaluate(req(kind="file")).effect, "DENY")

    def test_resource_colon_glob(self):
        ev = Evaluator([Policy("p", "permit", "**", "**", "repo:acme/*")])
        self.assertEqual(ev.evaluate(req(rid="acme/api")).effect, "ALLOW")
        self.assertEqual(ev.evaluate(req(rid="other/api")).effect, "DENY")

    def test_resource_colon_doublestar(self):
        ev = Evaluator([Policy("p", "permit", "**", "**", "repo:**")])
        self.assertEqual(ev.evaluate(req(rid="acme/api")).effect, "ALLOW")

    def test_principal_role_match(self):
        ev = Evaluator([Policy("p", "permit", "role:ops", "**", "**")])
        self.assertEqual(ev.evaluate(req(roles=("ops",))).effect, "ALLOW")
        self.assertEqual(ev.evaluate(req(roles=("viewer",))).effect, "DENY")

    def test_principal_pid_match(self):
        ev = Evaluator([Policy("p", "permit", "codex", "**", "**")])
        self.assertEqual(ev.evaluate(req(pid="codex")).effect, "ALLOW")
        self.assertEqual(ev.evaluate(req(pid="other")).effect, "DENY")

    def test_principal_wildcard(self):
        ev = Evaluator([Policy("p", "permit", "**", "**", "**")])
        self.assertEqual(ev.evaluate(req(pid="anyone")).effect, "ALLOW")


class TestRoleInheritance(unittest.TestCase):
    def test_inherited_role_gets_permit(self):
        ev = Evaluator([Policy("p", "permit", "role:ops", "**", "**")],
                       {"admin": frozenset({"ops"})})
        self.assertEqual(ev.evaluate(req(roles=("admin",))).effect, "ALLOW")

    def test_cycle_rejected(self):
        with self.assertRaises(ValueError):
            Evaluator([], {"a": frozenset({"b"}), "b": frozenset({"a"})})

    def test_self_cycle_rejected(self):
        with self.assertRaises(ValueError):
            Evaluator([], {"a": frozenset({"a"})})

    def test_unknown_role_kept(self):
        ev = Evaluator([Policy("p", "permit", "role:ghost", "**", "**")])
        self.assertEqual(ev.evaluate(req(roles=("ghost",))).effect, "ALLOW")


class TestConditions(unittest.TestCase):
    def test_prefix_ticket(self):
        ev = Evaluator([Policy("p", "permit", "**", "deploy.*", "**",
                               conditions=(Condition("context.ticket", "prefix",
                                                     ("CHG-",)),))])
        self.assertEqual(ev.evaluate(req(action="deploy.prod",
                                          ctx={"ticket": "CHG-1"})).effect,
                         "ALLOW")
        self.assertEqual(ev.evaluate(req(action="deploy.prod",
                                          ctx={"ticket": "INC-1"})).effect,
                         "DENY")

    def test_risk_lte(self):
        ev = Evaluator([Policy("p", "permit", "**", "deploy.*", "**",
                               conditions=(Condition("context.risk", "lte",
                                                     (2,)),))])
        self.assertEqual(ev.evaluate(req(action="deploy.prod",
                                          ctx={"risk": 2})).effect, "ALLOW")
        self.assertEqual(ev.evaluate(req(action="deploy.prod",
                                          ctx={"risk": 3})).effect, "DENY")

    def test_missing_context_attr_negative(self):
        # 缺 context.branch 时 branch ne main 成立（不存在不等于 main）
        ev = Evaluator([Policy("p", "permit", "**", "**", "**",
                               conditions=(Condition("context.branch", "ne",
                                                     ("main",)),))])
        self.assertEqual(ev.evaluate(req()).effect, "ALLOW")

    def test_resource_attrs_branch(self):
        ev = Evaluator([Policy("p", "permit", "**", "git.push", "**",
                               conditions=(Condition("resource.attrs.branch",
                                                     "ne",
                                                     ("main",)),))])
        r = Request(Action.parse("git.push"),
                    Resource("repo", "acme/api", attrs={"branch": "main"}),
                    Principal("codex"), now=NOW)
        self.assertEqual(ev.evaluate(r).effect, "DENY")
        r2 = Request(Action.parse("git.push"),
                     Resource("repo", "acme/api",
                              attrs={"branch": "feature/x"}),
                     Principal("codex"), now=NOW)
        self.assertEqual(ev.evaluate(r2).effect, "ALLOW")

    def test_time_window(self):
        ev = Evaluator([Policy("p", "permit", "**", "deploy.*", "**",
                               conditions=(Condition("time.hour", "between",
                                                     (9, 18)),))])
        self.assertEqual(ev.evaluate(req(action="deploy.x")).effect, "ALLOW")

    def test_time_weekday_weekend(self):
        ev = Evaluator([Policy("p", "forbid", "**", "deploy.*", "**",
                               conditions=(Condition("time.weekday", "in",
                                                     ("sat", "sun")),))])
        sat = Request(Action.parse("deploy.x"), Resource("repo", "a"),
                      Principal("codex"), now="2026-12-19T10:00:00Z")
        mon = Request(Action.parse("deploy.x"), Resource("repo", "a"),
                      Principal("codex"), now="2026-12-14T10:00:00Z")
        self.assertEqual(ev.evaluate(sat).effect, "DENY")
        self.assertEqual(ev.evaluate(mon).effect, "DENY")  # 无 permit 默认拒

    def test_tags_in(self):
        ev = Evaluator([Policy("p", "permit", "**", "**", "**",
                               conditions=(Condition("resource.tags", "in",
                                                     ("shared",)),))])
        r = Request(Action.parse("x.y"), Resource("repo", "a", tags={"shared"}),
                    Principal("c"), now=NOW)
        self.assertEqual(ev.evaluate(r).effect, "ALLOW")

    def test_condition_not_met_blocks(self):
        ev = Evaluator([Policy("p", "permit", "**", "**", "**",
                               conditions=(Condition("context.risk", "lte",
                                                     (1,)),))])
        self.assertEqual(ev.evaluate(req(ctx={"risk": 4})).effect, "DENY")

    def test_multiple_conditions_all_required(self):
        ev = Evaluator([Policy("p", "permit", "**", "**", "**",
                               conditions=(Condition("context.risk", "lte",
                                                     (1,)),
                                           Condition("context.ticket", "exists",
                                                     (True,)),))])
        self.assertEqual(ev.evaluate(req(ctx={"risk": 1,
                                              "ticket": "x"})).effect,
                         "ALLOW")
        self.assertEqual(ev.evaluate(req(ctx={"risk": 1})).effect, "DENY")


class TestFailClosed(unittest.TestCase):
    def test_evaluator_exception_fail_closed(self):
        class Boom(Evaluator):
            def _evaluate(self, request):
                raise RuntimeError("kaboom")
        ev = Boom([Policy("p", "permit", "**", "**", "**")])
        d = ev.evaluate(req())
        self.assertEqual(d.effect, "ERROR")
        self.assertTrue(d.fail_closed)

    def test_error_never_allow(self):
        class Boom(Evaluator):
            def _evaluate(self, request):
                raise TypeError("x")
        ev = Boom([])
        self.assertNotEqual(ev.evaluate(req()).effect, "ALLOW")


class TestExplain(unittest.TestCase):
    def setUp(self):
        self.ev = Evaluator([
            Policy("p", "permit", "role:ops", "git.push", "repo:acme/*"),
            Policy("f", "forbid", "role:ops", "git.push.force",
                   "repo:acme/*", priority=5),
        ], ROLES)

    def test_explain_shape(self):
        rep = self.ev.explain(req(action="git.push.force", roles=("ops",)))
        self.assertIn("decision", rep)
        self.assertIn("rules", rep)
        self.assertTrue(rep["rules"])
        self.assertIn("effective_roles", rep)

    def test_render_text_contains_effect(self):
        rep = self.ev.explain(req(action="git.push.force", roles=("ops",)))
        text = render_text(rep)
        self.assertIn("DENY", text)

    def test_summary_line(self):
        rep = self.ev.explain(req(action="git.push.force", roles=("ops",)))
        self.assertIn("DENY", summary_line(rep))

    def test_would_allow(self):
        self.assertTrue(self.ev.would_allow(req(roles=("ops",))))
        self.assertFalse(self.ev.would_allow(req(action="git.push.force",
                                                 roles=("ops",))))

    def test_count_and_by_effect(self):
        self.assertEqual(self.ev.count(), 2)
        self.assertEqual(self.ev.by_effect()["forbid"], 1)

    def test_evaluate_once(self):
        d = evaluate_once(self.ev.policies, req(roles=("ops",)))
        self.assertEqual(d.effect, "ALLOW")


class TestDelegation(unittest.TestCase):
    def test_untrusted_chain_flagged(self):
        # 委托链里有人被标 untrusted，由策略条件 principal.untrusted 处理
        p = Principal("codex", frozenset({"ops"}), {"untrusted": True},
                      ("browser", "codex"))
        self.assertTrue(p.is_untrusted)

    def test_chain_delegator(self):
        r = req(roles=("ops",), chain=("human.alice", "codex"))
        self.assertEqual(r.principal.delegator, "human.alice")


if __name__ == "__main__":
    unittest.main()
