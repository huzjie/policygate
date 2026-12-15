"""策略 JSON 文件格式与静态校验测试。"""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from policygate.contract.model import Policy
from policygate.contract.validate import lint_warnings, validate_policies
from policygate.store.jsonfmt import (PolicyFileError, dump_bundle, load_bundle,
                                      parse_bundle, read_raw)


def _write(tmp, obj):
    path = os.path.join(tmp, "p.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, ensure_ascii=False)
    return path


class TestParseBundle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pg-json-")

    def test_minimal_list_form(self):
        name, desc, roles, policies = parse_bundle([
            {"pid": "p1", "effect": "permit", "principal": "**",
             "action": "a.b", "resource": "**"}])
        self.assertEqual(name, "unnamed")
        self.assertEqual(len(policies), 1)

    def test_object_form(self):
        name, desc, roles, policies = parse_bundle({
            "name": "x", "description": "d", "roles": {"ops": ["admin"]},
            "policies": [{"pid": "p1", "effect": "permit",
                          "principal": "**", "action": "a.b",
                          "resource": "**"}]})
        self.assertEqual(name, "x")
        self.assertEqual(roles["ops"], frozenset({"admin"}))

    def test_missing_field_raises(self):
        with self.assertRaises(PolicyFileError):
            parse_bundle([{"pid": "p1", "effect": "permit"}])

    def test_bad_top_level(self):
        with self.assertRaises(PolicyFileError):
            parse_bundle("string")

    def test_policies_not_array(self):
        with self.assertRaises(PolicyFileError):
            parse_bundle({"name": "x", "policies": "no"})

    def test_non_object_item(self):
        with self.assertRaises(PolicyFileError):
            parse_bundle(["not a dict"])

    def test_bad_effect_raises(self):
        with self.assertRaises(PolicyFileError):
            parse_bundle([{"pid": "p1", "effect": "maybe",
                           "principal": "**", "action": "a.b",
                           "resource": "**"}])

    def test_role_cycle_raises(self):
        with self.assertRaises(PolicyFileError):
            parse_bundle({"policies": [], "roles": {"a": ["b"], "b": ["a"]}})

    def test_missing_file(self):
        with self.assertRaises(PolicyFileError):
            read_raw(os.path.join(self.tmp, "nope.json"))

    def test_empty_file(self):
        path = os.path.join(self.tmp, "empty.json")
        open(path, "w").close()
        with self.assertRaises(PolicyFileError):
            read_raw(path)

    def test_bad_json(self):
        path = os.path.join(self.tmp, "bad.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("{oops")
        with self.assertRaises(PolicyFileError):
            read_raw(path)

    def test_load_bundle_ok(self):
        path = _write(self.tmp, {
            "name": "x", "policies": [
                {"pid": "p1", "effect": "permit", "principal": "role:ops",
                 "action": "git.*", "resource": "repo:**"}]})
        b = load_bundle(path)
        self.assertEqual(b["errors"], [])

    def test_load_bundle_reports_errors(self):
        path = _write(self.tmp, {
            "name": "x", "policies": [
                {"pid": "p1", "effect": "permit", "principal": "**",
                 "action": "**", "resource": "**"}]})
        b = load_bundle(path)
        self.assertTrue(b["errors"])

    def test_dump_roundtrip(self):
        p = Policy("p1", "permit", "role:ops", "git.*", "repo:**")
        text = dump_bundle("n", "d", {"ops": frozenset()}, [p])
        data = json.loads(text)
        self.assertEqual(data["name"], "n")
        self.assertEqual(len(data["policies"]), 1)


class TestValidatePolicies(unittest.TestCase):
    def test_universal_permit_rejected(self):
        errs = validate_policies([Policy("p1", "permit", "**", "**", "**")])
        self.assertTrue(any("permit * * *" in e for e in errs))

    def test_conditional_universal_permit_ok(self):
        from policygate.contract.model import Condition
        p = Policy("p1", "permit", "**", "**", "**",
                   conditions=(Condition("context.x", "eq", (1,)),))
        self.assertEqual(validate_policies([p]), [])

    def test_duplicate_pid(self):
        ps = [Policy("p1", "permit", "role:a", "x.y", "**"),
              Policy("p1", "permit", "role:b", "x.z", "**")]
        self.assertTrue(any("重复" in e for e in validate_policies(ps)))

    def test_bad_condition_root(self):
        from policygate.contract.model import Condition
        p = Policy("p1", "permit", "**", "x.y", "**",
                   conditions=(Condition("bogus.x", "eq", (1,)),))
        self.assertTrue(any("命名空间" in e for e in validate_policies([p])))

    def test_bad_doublestar_segment(self):
        p = Policy("p1", "permit", "**", "git.**x", "**")
        self.assertTrue(any("必须独占一段" in e for e in validate_policies([p])))

    def test_resource_kind_doublestar_ok(self):
        p = Policy("p1", "permit", "**", "git.*", "repo:**")
        self.assertEqual(validate_policies([p]), [])

    def test_gt_requires_numeric(self):
        from policygate.contract.model import Condition
        p = Policy("p1", "permit", "**", "x.y", "**",
                   conditions=(Condition("context.n", "gt", ("abc",)),))
        self.assertTrue(any("需要 1 个数字" in e for e in validate_policies([p])))

    def test_between_requires_two(self):
        from policygate.contract.model import Condition
        p = Policy("p1", "permit", "**", "x.y", "**",
                   conditions=(Condition("context.n", "between", (1,)),))
        self.assertTrue(any("between" in e for e in validate_policies([p])))


class TestLintWarnings(unittest.TestCase):
    def test_conflict_warning(self):
        ps = [Policy("p", "permit", "role:ops", "git.push", "repo:**"),
              Policy("f", "forbid", "role:ops", "git.push", "repo:**",
                     priority=5)]
        warns = lint_warnings(ps)
        self.assertTrue(any("冲突" in w for w in warns))

    def test_shadowed_warning(self):
        ps = [Policy("p", "permit", "role:ops", "git.push", "repo:**"),
              Policy("f", "forbid", "role:ops", "git.push", "repo:**",
                     priority=5)]
        warns = lint_warnings(ps)
        self.assertTrue(any("被遮蔽" in w for w in warns))

    def test_broad_action_resource_warning(self):
        ps = [Policy("p", "permit", "role:ops", "**", "**")]
        self.assertTrue(any("过宽" in w for w in lint_warnings(ps)))

    def test_clean_policy_no_warnings(self):
        ps = [Policy("p", "permit", "role:ops", "git.push", "repo:acme/*")]
        self.assertEqual(lint_warnings(ps), [])


if __name__ == "__main__":
    unittest.main()
