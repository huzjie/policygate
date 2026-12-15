"""审批存储测试：状态机、绑定 digest、一次性消费、过期。"""
from __future__ import annotations

import sqlite3
import unittest

from policygate.store import connect
from policygate.store.approvals import ApprovalStore


class TestApprovals(unittest.TestCase):
    def setUp(self):
        self.conn = connect(":memory:")
        self.store = ApprovalStore(self.conn)

    def tearDown(self):
        self.conn.close()

    def test_create_pending(self):
        aid = self.store.create("req_1", "digestA")
        item = self.store.get(aid)
        self.assertEqual(item["status"], "PENDING")

    def test_create_idempotent_for_same_digest(self):
        a = self.store.create("req_1", "digestA")
        b = self.store.create("req_1", "digestA")
        self.assertEqual(a, b)

    def test_different_digest_different_id(self):
        a = self.store.create("req_1", "digestA")
        b = self.store.create("req_2", "digestB")
        self.assertNotEqual(a, b)

    def test_approve(self):
        aid = self.store.create("req_1", "digestA")
        item = self.store.decide(aid, True, "alice", "looks good")
        self.assertEqual(item["status"], "APPROVED")
        self.assertEqual(item["approver"], "alice")

    def test_deny(self):
        aid = self.store.create("req_1", "digestA")
        item = self.store.decide(aid, False, "alice")
        self.assertEqual(item["status"], "DENIED")

    def test_approver_required(self):
        aid = self.store.create("req_1", "digestA")
        with self.assertRaises(ValueError):
            self.store.decide(aid, True, "  ")

    def test_unknown_approval(self):
        with self.assertRaises(KeyError):
            self.store.decide("nope", True, "alice")

    def test_cannot_decide_twice(self):
        aid = self.store.create("req_1", "digestA")
        self.store.decide(aid, True, "alice")
        with self.assertRaises(ValueError):
            self.store.decide(aid, False, "bob")

    def test_consume_success(self):
        aid = self.store.create("req_1", "digestA")
        self.store.decide(aid, True, "alice")
        self.assertTrue(self.store.consume(aid, "digestA"))
        self.assertEqual(self.store.get(aid)["status"], "CONSUMED")

    def test_consume_wrong_digest(self):
        aid = self.store.create("req_1", "digestA")
        self.store.decide(aid, True, "alice")
        self.assertFalse(self.store.consume(aid, "digestB"))

    def test_consume_pending_fails(self):
        aid = self.store.create("req_1", "digestA")
        self.assertFalse(self.store.consume(aid, "digestA"))

    def test_consume_twice_second_false(self):
        aid = self.store.create("req_1", "digestA")
        self.store.decide(aid, True, "alice")
        self.assertTrue(self.store.consume(aid, "digestA"))
        self.assertFalse(self.store.consume(aid, "digestA"))

    def test_find_valid_for(self):
        aid = self.store.create("req_1", "digestA")
        self.assertIsNone(self.store.find_valid_for("digestA"))
        self.store.decide(aid, True, "alice")
        found = self.store.find_valid_for("digestA")
        self.assertEqual(found["approval_id"], aid)

    def test_list_pending(self):
        self.store.create("req_1", "digestA")
        self.store.create("req_2", "digestB")
        self.assertEqual(len(self.store.list_pending()), 2)

    def test_list_pending_excludes_decided(self):
        aid = self.store.create("req_1", "digestA")
        self.store.decide(aid, True, "alice")
        self.assertEqual(self.store.list_pending(), [])

    def test_expired_becomes_expired(self):
        aid = self.store.create("req_1", "digestA", ttl_seconds=1)
        self.conn.execute(
            "UPDATE approvals SET expires_at = ? WHERE approval_id = ?",
            ("2000-01-01T00:00:00Z", aid))
        item = self.store.get(aid)
        self.assertEqual(item["status"], "EXPIRED")

    def test_expired_cannot_approve(self):
        aid = self.store.create("req_1", "digestA", ttl_seconds=1)
        self.conn.execute(
            "UPDATE approvals SET expires_at = ? WHERE approval_id = ?",
            ("2000-01-01T00:00:00Z", aid))
        with self.assertRaises(ValueError):
            self.store.decide(aid, True, "alice")

    def test_expired_not_found_as_valid(self):
        aid = self.store.create("req_1", "digestA", ttl_seconds=1)
        self.store.decide(aid, True, "alice")
        self.conn.execute(
            "UPDATE approvals SET expires_at = ? WHERE approval_id = ?",
            ("2000-01-01T00:00:00Z", aid))
        self.assertIsNone(self.store.find_valid_for("digestA"))


if __name__ == "__main__":
    unittest.main()
