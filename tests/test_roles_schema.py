"""角色层级与上下文 schema 测试。"""
from __future__ import annotations

import unittest

from policygate.contract.roles import (expand, find_cycles, parse_roles,
                                        subset, validate)
from policygate.contract.schema import (ContextSchema, FieldSpec,
                                         default_agent_schema,
                                         validate_request_context)
from policygate.contract.model import Action, Principal, Request, Resource


class TestRoles(unittest.TestCase):
    def test_parse(self):
        g = parse_roles({"admin": ["ops"], "ops": []})
        self.assertEqual(g["admin"], frozenset({"ops"}))

    def test_expand_transitive(self):
        g = parse_roles({"super": ["admin"], "admin": ["ops"], "ops": []})
        self.assertEqual(expand(g, ["super"]), frozenset({"super", "admin", "ops"}))

    def test_expand_unknown_kept(self):
        self.assertEqual(expand({}, ["ghost"]), frozenset({"ghost"}))

    def test_expand_no_cycle_infinite(self):
        g = parse_roles({"a": ["b"], "b": ["a"]})
        self.assertEqual(expand(g, ["a"]), frozenset({"a", "b"}))

    def test_find_cycles(self):
        g = parse_roles({"a": ["b"], "b": ["a"], "c": []})
        cyc = find_cycles(g)
        self.assertEqual(len(cyc), 1)
        self.assertIn("a", cyc[0])

    def test_self_cycle(self):
        g = parse_roles({"a": ["a"]})
        self.assertTrue(find_cycles(g))

    def test_validate_reports(self):
        g = parse_roles({"a": ["b"], "b": ["a"]})
        self.assertTrue(validate(g))

    def test_validate_ok(self):
        g = parse_roles({"admin": ["ops"], "ops": []})
        self.assertEqual(validate(g), [])

    def test_subset(self):
        self.assertTrue(subset(["a"], ["a", "b"]))
        self.assertFalse(subset(["a", "c"], ["a", "b"]))


class TestSchema(unittest.TestCase):
    def test_field_check_string_ok(self):
        f = FieldSpec("ticket", "string")
        self.assertIsNone(f.check("CHG-1"))

    def test_field_check_wrong_type(self):
        f = FieldSpec("ticket", "string")
        self.assertIsNotNone(f.check(123))

    def test_field_enum(self):
        f = FieldSpec("env", "string", enum=("dev", "prod"))
        self.assertIsNone(f.check("dev"))
        self.assertIsNotNone(f.check("qa"))

    def test_int_rejects_bool(self):
        f = FieldSpec("risk", "int")
        self.assertIsNotNone(f.check(True))

    def test_int_rejects_float(self):
        f = FieldSpec("risk", "int")
        self.assertIsNotNone(f.check(1.5))

    def test_float_accepts_int(self):
        f = FieldSpec("amount", "float")
        self.assertIsNone(f.check(10))

    def test_schema_required(self):
        s = ContextSchema("t", fields=(FieldSpec("ticket", "string",
                                                  required=True),))
        errs = s.validate({})
        self.assertTrue(errs)
        self.assertIn("ticket", errs[0])

    def test_schema_optional_missing_ok(self):
        s = ContextSchema("t", fields=(FieldSpec("ticket", "string"),))
        self.assertEqual(s.validate({}), [])

    def test_schema_allow_extra_false(self):
        s = ContextSchema("t", fields=(FieldSpec("a", "string"),),
                          allow_extra=False)
        self.assertTrue(s.validate({"a": "x", "b": "y"}))

    def test_default_schema_accepts_risk(self):
        s = default_agent_schema()
        self.assertEqual(s.validate({"risk": 2, "ticket": "CHG-1"}), [])

    def test_default_schema_risk_bad_range(self):
        s = default_agent_schema()
        self.assertTrue(s.validate({"risk": 9}))

    def test_validate_request_context(self):
        req = Request(Action.parse("git.push"), Resource("repo", "a/b"),
                      Principal("c"), context={"risk": 2})
        self.assertEqual(validate_request_context(req, default_agent_schema()),
                         [])

    def test_validate_request_context_bad_risk(self):
        req = Request(Action.parse("git.push"), Resource("repo", "a/b"),
                      Principal("c"), context={"risk": "high"})
        self.assertTrue(validate_request_context(req, default_agent_schema()))

    def test_validate_request_context_none_schema(self):
        req = Request(Action.parse("git.push"), Resource("repo", "a/b"),
                      Principal("c"))
        self.assertEqual(validate_request_context(req, None), [])


if __name__ == "__main__":
    unittest.main()
