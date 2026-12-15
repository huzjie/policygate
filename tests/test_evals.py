"""自检框架与评测用例执行器测试。"""
from __future__ import annotations

import json
import os
import unittest

from policygate.evals import doctor
from policygate.evals.registry import (DOCTOR_REGISTRY, clear, register,
                                       run_all)
from policygate.evals.cases import run_cases_data


class TestRegistry(unittest.TestCase):
    def test_register_and_run(self):
        snapshot = dict(DOCTOR_REGISTRY)
        try:
            clear()
            register("g1")(lambda: [("a", True, "ok"), ("b", False, "bad")])
            total, passed, rows = run_all()
            self.assertEqual(total, 2)
            self.assertEqual(passed, 1)
        finally:
            DOCTOR_REGISTRY.clear()
            DOCTOR_REGISTRY.update(snapshot)

    def test_empty_registry_raises(self):
        snapshot = dict(DOCTOR_REGISTRY)
        try:
            clear()
            with self.assertRaises(RuntimeError):
                run_all()
        finally:
            DOCTOR_REGISTRY.clear()
            DOCTOR_REGISTRY.update(snapshot)

    def test_register_returns_fn(self):
        snapshot = dict(DOCTOR_REGISTRY)
        try:
            def fn():
                return []
            out = register("g2")(fn)
            self.assertIs(out, fn)
        finally:
            DOCTOR_REGISTRY.clear()
            DOCTOR_REGISTRY.update(snapshot)


class TestDoctorReport(unittest.TestCase):
    def test_doctor_all_pass(self):
        rep = doctor()
        self.assertTrue(rep.ok, [r for r in rep.rows if not r[2]])
        self.assertGreater(rep.total, 40)

    def test_render_contains_summary(self):
        rep = doctor()
        text = rep.render()
        self.assertIn("自检", text)
        self.assertIn("通过", text)

    def test_failures_empty_when_ok(self):
        rep = doctor()
        self.assertEqual(rep.failures(), [])

    def test_rows_have_four_fields(self):
        rep = doctor()
        for row in rep.rows:
            self.assertEqual(len(row), 4)


class TestCases(unittest.TestCase):
    def _data(self):
        return {
            "name": "t",
            "roles": {"ops": []},
            "policies": [
                {"pid": "p", "effect": "permit", "principal": "role:ops",
                 "action": "git.push", "resource": "repo:acme/*"},
                {"pid": "f", "effect": "forbid", "principal": "role:ops",
                 "action": "git.push.force", "resource": "repo:acme/*",
                 "priority": 5}],
            "cases": [
                {"name": "allow", "principal": {"pid": "c", "roles": ["ops"]},
                 "action": "git.push",
                 "resource": {"kind": "repo", "rid": "acme/api"},
                 "expect": "ALLOW"},
                {"name": "deny", "principal": {"pid": "c", "roles": ["ops"]},
                 "action": "git.push.force",
                 "resource": {"kind": "repo", "rid": "acme/api"},
                 "expect": "DENY", "expect_forbid": "f"},
            ],
        }

    def test_all_pass(self):
        res = run_cases_data(self._data())
        self.assertTrue(res["ok"])
        self.assertEqual(res["passed"], 2)

    def test_expect_mismatch(self):
        data = self._data()
        data["cases"][0]["expect"] = "DENY"
        res = run_cases_data(data)
        self.assertFalse(res["ok"])

    def test_expect_forbid_pid(self):
        data = self._data()
        data["cases"][1]["expect_forbid"] = "wrong-pid"
        res = run_cases_data(data)
        self.assertFalse(res["ok"])

    def test_bad_case_reported_not_raised(self):
        data = self._data()
        data["cases"].append({"name": "broken", "principal": "x",
                              "action": "git.push",
                              "resource": "repo:acme/api", "expect": "ALLOW"})
        res = run_cases_data(data)
        self.assertFalse(res["ok"])
        self.assertFalse(res["details"][-1]["ok"])

    def test_resource_string_form(self):
        data = self._data()
        data["cases"][0]["resource"] = "repo:acme/api"
        res = run_cases_data(data)
        self.assertTrue(res["ok"])

    def test_ask_with_expect_permit_in_ask(self):
        data = {
            "name": "t", "roles": {},
            "policies": [{"pid": "a", "effect": "ask", "principal": "**",
                          "action": "repo.delete", "resource": "**"}],
            "cases": [{"name": "ask", "principal": {"pid": "c"},
                       "action": "repo.delete", "resource": "repo:acme/api",
                       "expect": "ASK", "expect_permit": "a"}],
        }
        res = run_cases_data(data)
        self.assertTrue(res["ok"])


if __name__ == "__main__":
    unittest.main()
