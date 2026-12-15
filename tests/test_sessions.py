"""会话存储测试。"""
from __future__ import annotations

import unittest

from policygate.store import connect
from policygate.store.sessions import SessionStore


class TestSessions(unittest.TestCase):
    def setUp(self):
        self.conn = connect(":memory:")
        self.store = SessionStore(self.conn)

    def tearDown(self):
        self.conn.close()

    def test_open(self):
        s = self.store.open("s1", "codex", 1800,
                            {"max_calls": 3, "max_risk_sum": 0, "max_deny": 0})
        self.assertEqual(s["session_id"], "s1")
        self.assertEqual(s["budget"]["max_calls"], 3)

    def test_duplicate_open_rejected(self):
        self.store.open("s1", "codex")
        with self.assertRaises(ValueError):
            self.store.open("s1", "codex")

    def test_unknown_budget_field(self):
        with self.assertRaises(ValueError):
            self.store.open("s1", "codex", budget={"max_calls": 1, "bogus": 2})

    def test_default_budget(self):
        self.store.open("s1", "codex")
        s = self.store.get("s1")
        self.assertEqual(s["budget"]["max_calls"], 0)

    def test_state_ok(self):
        self.store.open("s1", "codex")
        st = self.store.state("s1")
        self.assertTrue(st["ok"])

    def test_state_missing(self):
        st = self.store.state("nope")
        self.assertFalse(st["ok"])
        self.assertIn("不存在", st["reason"])

    def test_state_revoked(self):
        self.store.open("s1", "codex")
        self.store.revoke("s1")
        st = self.store.state("s1")
        self.assertFalse(st["ok"])
        self.assertIn("吊销", st["reason"])

    def test_state_expired(self):
        self.store.open("s1", "codex")
        self.conn.execute(
            "UPDATE sessions SET expires_at = ? WHERE session_id = ?",
            ("2000-01-01T00:00:00Z", "s1"))
        st = self.store.state("s1")
        self.assertFalse(st["ok"])
        self.assertIn("过期", st["reason"])

    def test_state_max_calls(self):
        self.store.open("s1", "codex", budget={"max_calls": 1})
        self.store.charge("s1")
        st = self.store.state("s1")
        self.assertFalse(st["ok"])
        self.assertIn("预算", st["reason"])

    def test_charge(self):
        self.store.open("s1", "codex")
        self.store.charge("s1")
        self.store.charge("s1")
        self.assertEqual(self.store.get("s1")["calls_used"], 2)

    def test_close(self):
        self.store.open("s1", "codex")
        self.assertTrue(self.store.close("s1"))
        self.assertIsNone(self.store.get("s1"))

    def test_close_missing(self):
        self.assertFalse(self.store.close("nope"))

    def test_list_all(self):
        self.store.open("s1", "codex")
        self.store.open("s2", "bot")
        self.assertEqual(len(self.store.list_all()), 2)

    def test_revoke_missing(self):
        self.assertFalse(self.store.revoke("nope"))

    def test_invalid_session_id(self):
        with self.assertRaises(ValueError):
            self.store.open("bad id!", "codex")


if __name__ == "__main__":
    unittest.main()
