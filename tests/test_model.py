"""contract 模型测试：数据对象构造校验、规范化、序列化往返。"""
from __future__ import annotations

import unittest

from policygate.contract.model import (Action, Condition, Decision, Policy,
                                        Principal, Request, Resource,
                                        canonical_json, normalize_text,
                                        parse_iso, stable_hash_uint32,
                                        utc_now_iso)


class TestAction(unittest.TestCase):
    def test_parse_two_parts(self):
        a = Action.parse("git.push")
        self.assertEqual(a.parts, ("git", "push"))
        self.assertEqual(a.canonical, "git.push")

    def test_parse_three_parts(self):
        a = Action.parse("git.push.force")
        self.assertEqual(a.sub, "force")
        self.assertEqual(a.canonical, "git.push.force")

    def test_parse_rejects_empty(self):
        with self.assertRaises(ValueError):
            Action.parse("")

    def test_parse_rejects_four_parts(self):
        with self.assertRaises(ValueError):
            Action.parse("a.b.c.d")

    def test_parse_rejects_single_part(self):
        with self.assertRaises(ValueError):
            Action.parse("git")

    def test_invalid_ns_rejected(self):
        with self.assertRaises(ValueError):
            Action("Git", "push")

    def test_uppercase_rejected(self):
        with self.assertRaises(ValueError):
            Action("git", "Push")

    def test_key_uses_unit_separator(self):
        a = Action("git", "push")
        self.assertIn("\x1f", a.key())
        self.assertTrue(a.key().startswith("action\x1f"))

    def test_key_no_collision_across_part_boundaries(self):
        a = Action("a", "b.c")
        b = Action("a.b", "c")
        self.assertNotEqual(a.key(), b.key())

    def test_roundtrip(self):
        a = Action("git", "push", "force")
        self.assertEqual(Action.from_dict(a.to_dict()), a)

    def test_sub_optional(self):
        self.assertEqual(Action.parse("x.y").sub, "")


class TestResource(unittest.TestCase):
    def test_basic(self):
        r = Resource("repo", "acme/api")
        self.assertEqual(r.kind, "repo")

    def test_attrs_validated(self):
        with self.assertRaises(ValueError):
            Resource("repo", "x", attrs={"bad key!": 1})

    def test_tags_normalized_lowercase(self):
        r = Resource("repo", "x", tags={"Shared", "SYSTEM"})
        self.assertEqual(r.tags, frozenset({"shared", "system"}))

    def test_owner_and_attrs_roundtrip(self):
        r = Resource("repo", "acme/api", attrs={"branch": "main"}, owner="u1",
                     tags={"shared"})
        r2 = Resource.from_dict(r.to_dict())
        self.assertEqual(r, r2)

    def test_empty_rid_rejected(self):
        with self.assertRaises(ValueError):
            Resource("repo", "")

    def test_kind_invalid(self):
        with self.assertRaises(ValueError):
            Resource("Repo-1", "x")

    def test_key_contains_kind_and_rid(self):
        r = Resource("repo", "acme/api")
        self.assertIn("repo", r.key())
        self.assertIn("acme/api", r.key())


class TestPrincipal(unittest.TestCase):
    def test_roles_normalized(self):
        p = Principal("codex", roles={"Ops", "admin_role"})
        self.assertIn("ops", p.roles)
        self.assertIn("admin.role", p.roles)

    def test_untrusted_flag(self):
        self.assertTrue(Principal("x", attrs={"untrusted": True}).is_untrusted)
        self.assertFalse(Principal("x").is_untrusted)

    def test_delegator_first_in_chain(self):
        p = Principal("codex", chain=("human.alice", "codex"))
        self.assertEqual(p.delegator, "human.alice")

    def test_chain_invalid_node(self):
        with self.assertRaises(ValueError):
            Principal("codex", chain=("human:alice",))

    def test_roundtrip(self):
        p = Principal("codex", roles={"ops"}, attrs={"tier": 1},
                      chain=("human.alice", "codex"))
        self.assertEqual(Principal.from_dict(p.to_dict()), p)


class TestRequest(unittest.TestCase):
    def _req(self, **kw):
        return Request(Action.parse("git.push"), Resource("repo", "acme/api"),
                       Principal("codex", {"ops"}), **kw)

    def test_request_id_deterministic(self):
        self.assertEqual(self._req().request_id, self._req().request_id)

    def test_different_content_different_id(self):
        a = self._req()
        b = Request(Action.parse("git.read"), Resource("repo", "acme/api"),
                    Principal("codex", {"ops"}))
        self.assertNotEqual(a.request_id, b.request_id)

    def test_now_excluded_from_digest(self):
        # 「什么时候」不是「请求是什么」，重放时 now 会变，digest 不能变
        a = self._req(now="2026-12-15T00:00:00Z")
        b = self._req(now="2026-12-16T00:00:00Z")
        self.assertEqual(a.digest(), b.digest())

    def test_attempt_excluded_from_digest(self):
        a = self._req(attempt=1)
        b = self._req(attempt=3)
        self.assertEqual(a.digest(), b.digest())

    def test_invalid_now_rejected(self):
        with self.assertRaises(ValueError):
            self._req(now="not-a-time")

    def test_negative_attempt_rejected(self):
        with self.assertRaises(ValueError):
            self._req(attempt=-1)

    def test_roundtrip(self):
        r = self._req(context={"risk": 1}, session="s1",
                      now="2026-12-15T00:00:00Z", attempt=2)
        self.assertEqual(Request.from_dict(r.to_dict()), r)

    def test_roundtrip_preserves_digest(self):
        r = self._req(context={"risk": 1})
        r2 = Request.from_dict(r.to_dict())
        self.assertEqual(r.digest(), r2.digest())

    def test_with_now_keeps_id(self):
        r = self._req()
        r2 = r.with_now("2026-12-15T01:00:00Z")
        self.assertEqual(r.request_id, r2.request_id)

    def test_session_invalid_rejected(self):
        with self.assertRaises(ValueError):
            self._req(session="Bad Session!")


class TestPolicy(unittest.TestCase):
    def test_effect_validated(self):
        with self.assertRaises(ValueError):
            Policy("p", "allow", "**", "**", "**")

    def test_pid_validated(self):
        with self.assertRaises(ValueError):
            Policy("Bad PID", "permit", "**", "**", "**")

    def test_empty_pattern_rejected(self):
        with self.assertRaises(ValueError):
            Policy("p", "permit", "", "**", "**")

    def test_roundtrip_with_conditions(self):
        p = Policy("p1", "permit", "role:ops", "git.*", "repo:**",
                   conditions=(Condition("context.risk", "lte", (2,)),),
                   priority=5, description="d", tags=frozenset({"x"}))
        self.assertEqual(Policy.from_dict(p.to_dict()), p)

    def test_condition_bad_op(self):
        with self.assertRaises(ValueError):
            Condition("context.x", "regexx", (1,))

    def test_condition_requires_dotted_attr(self):
        with self.assertRaises(ValueError):
            Condition("risk", "eq", (1,))


class TestHelpers(unittest.TestCase):
    def test_stable_hash_is_stable_across_strings(self):
        # 同一字符串两次调用一致；不同字符串不同
        self.assertEqual(stable_hash_uint32("abc"), stable_hash_uint32("abc"))
        self.assertNotEqual(stable_hash_uint32("abc"),
                            stable_hash_uint32("abd"))

    def test_canonical_json_key_order_independent(self):
        self.assertEqual(canonical_json({"b": 1, "a": 2}),
                         canonical_json({"a": 2, "b": 1}))

    def test_parse_iso_z_suffix(self):
        dt = parse_iso("2026-12-15T10:00:00Z")
        self.assertEqual(dt.hour, 10)
        self.assertIsNotNone(dt.tzinfo)

    def test_parse_iso_bad(self):
        with self.assertRaises(ValueError):
            parse_iso("")

    def test_utc_now_iso_parsable(self):
        parse_iso(utc_now_iso())

    def test_normalize_text_fullwidth(self):
        self.assertEqual(normalize_text("  ｒｍ　-ｒｆ  "), "rm -rf")

    def test_normalize_text_collapses_whitespace(self):
        self.assertEqual(normalize_text("a   b\t\tc"), "a b c")

    def test_decision_roundtrip(self):
        d = Decision("DENY", "req_1", matched_forbid=("f1",),
                     reasons=("forbid f1",), policy_version="3")
        self.assertEqual(Decision.from_dict(d.to_dict()), d)

    def test_decision_invalid_effect(self):
        with self.assertRaises(ValueError):
            Decision("MAYBE", "req_1")

    def test_allowed_and_must_ask(self):
        self.assertTrue(Decision("ALLOW", "r").allowed)
        self.assertTrue(Decision("ASK", "r").must_ask)
        self.assertFalse(Decision("DENY", "r").allowed)


if __name__ == "__main__":
    unittest.main()
