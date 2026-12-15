"""存储层测试：schema、迁移、策略版本、审计链。"""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest

from policygate.contract.model import (Action, Decision, Policy, Principal,
                                        Request, Resource)
from policygate.store import (AuditLog, connect, create_version, activate,
                              active_version, get_version, list_versions,
                              diff_versions, content_checksum,
                              verify_chain, tail_digest, GENESIS)
from policygate.store.schema import SCHEMA_VERSION, all_columns
from policygate.store.db import current_version, get_meta, set_meta


def rq(action="git.push", rid="acme/api", pid="codex"):
    return Request(Action.parse(action), Resource("repo", rid),
                   Principal(pid), now="2026-12-15T00:00:00Z")


class TestSchema(unittest.TestCase):
    def test_tables(self):
        conn = connect(":memory:")
        names = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        for t in all_columns():
            self.assertIn(t, names)

    def test_version(self):
        conn = connect(":memory:")
        self.assertEqual(current_version(conn), SCHEMA_VERSION)

    def test_columns_exist(self):
        conn = connect(":memory:")
        for table, cols in all_columns().items():
            have = {r[1] for r in conn.execute("PRAGMA table_info(%s)" % table)}
            for c in cols:
                self.assertIn(c, have, "%s.%s 缺失" % (table, c))

    def test_meta_roundtrip(self):
        conn = connect(":memory:")
        set_meta(conn, "k", "v")
        self.assertEqual(get_meta(conn, "k"), "v")
        self.assertIsNone(get_meta(conn, "missing"))

    def test_wal_mode(self):
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            conn = connect(path)
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            self.assertEqual(mode.lower(), "wal")
            conn.close()
        finally:
            for p in (path, path + "-wal", path + "-shm"):
                try:
                    os.unlink(p)
                except OSError:
                    pass

    def test_migration_from_old_version(self):
        """旧库（version=1）升级：补列不报错。"""
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE decisions (seq INTEGER PRIMARY KEY, "
                     "request_id TEXT, effect TEXT, policy_version INTEGER, "
                     "decision_json TEXT, request_json TEXT, created_at TEXT)")
        conn.execute("CREATE TABLE approvals (approval_id TEXT PRIMARY KEY, "
                     "request_id TEXT, status TEXT, approver TEXT, "
                     "comment TEXT, created_at TEXT, expires_at TEXT, "
                     "decided_at TEXT)")
        conn.execute("CREATE TABLE sessions (session_id TEXT PRIMARY KEY, "
                     "principal TEXT, created_at TEXT, expires_at TEXT, "
                     "revoked INTEGER)")
        conn.execute("PRAGMA user_version=1")
        conn.isolation_level = None
        from policygate.store.db import migrate
        migrate(conn)
        self.assertEqual(current_version(conn), SCHEMA_VERSION)
        cols = {r[1] for r in conn.execute("PRAGMA table_info(decisions)")}
        self.assertIn("fingerprint", cols)


class TestPolicyVersions(unittest.TestCase):
    def test_checksum_order_independent(self):
        a = [Policy("p1", "permit", "**", "a.b", "**"),
             Policy("p2", "permit", "**", "c.d", "**")]
        b = list(reversed(a))
        self.assertEqual(content_checksum(a), content_checksum(b))

    def test_checksum_changes_with_content(self):
        a = [Policy("p1", "permit", "**", "a.b", "**")]
        b = [Policy("p1", "permit", "**", "a.c", "**")]
        self.assertNotEqual(content_checksum(a), content_checksum(b))

    def test_create_activate_get(self):
        conn = connect(":memory:")
        v = create_version(conn, "n", [Policy("p1", "permit", "**", "a.b",
                                              "**")])
        self.assertEqual(v, 1)
        activate(conn, v)
        self.assertEqual(active_version(conn), 1)
        pols, meta = get_version(conn, v)
        self.assertEqual(len(pols), 1)
        self.assertEqual(meta["policy_count"], 1)

    def test_activate_missing_raises(self):
        conn = connect(":memory:")
        with self.assertRaises(KeyError):
            activate(conn, 99)

    def test_get_missing_raises(self):
        conn = connect(":memory:")
        with self.assertRaises(KeyError):
            get_version(conn, 99)

    def test_list_orders_desc(self):
        conn = connect(":memory:")
        create_version(conn, "a", [Policy("p", "permit", "**", "a.b", "**")])
        create_version(conn, "b", [Policy("p", "permit", "**", "c.d", "**")])
        rows = list_versions(conn)
        self.assertEqual([r["version"] for r in rows], [2, 1])

    def test_diff(self):
        conn = connect(":memory:")
        a = create_version(conn, "a", [Policy("p1", "permit", "**", "a.b", "**"),
                                       Policy("p2", "permit", "**", "c.d", "**")])
        b = create_version(conn, "b", [Policy("p1", "permit", "**", "a.b", "**"),
                                       Policy("p3", "permit", "**", "e.f", "**")])
        d = diff_versions(conn, a, b)
        self.assertEqual(d["added"], ["p3"])
        self.assertEqual(d["removed"], ["p2"])
        self.assertEqual(d["same"], ["p1"])

    def test_diff_changed(self):
        conn = connect(":memory:")
        a = create_version(conn, "a", [Policy("p1", "permit", "**", "a.b", "**")])
        b = create_version(conn, "b", [Policy("p1", "permit", "**", "a.c", "**")])
        d = diff_versions(conn, a, b)
        self.assertEqual(d["changed"], ["p1"])


class TestAuditChain(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pg-audit-")
        self.path = os.path.join(self.tmp, "a.jsonl")
        self.conn = connect(":memory:")
        self.log = AuditLog(self.conn, self.path)

    def tearDown(self):
        self.conn.close()
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write(self, n=3):
        req = rq()
        for i in range(n):
            self.log.record_request(req)
            self.log.record_decision(
                req, Decision(effect=["ALLOW", "DENY", "ASK"][i % 3],
                              request_id=req.request_id))

    def test_chain_valid(self):
        self._write()
        ok, probs = verify_chain(self.path)
        self.assertTrue(ok, probs)

    def test_chain_detects_deletion(self):
        self._write()
        with open(self.path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines[:1] + lines[2:]) + "\n")
        ok, probs = verify_chain(self.path)
        self.assertFalse(ok)
        self.assertTrue(any("跳号" in p or "prev" in p for p in probs))

    def test_chain_detects_content_tamper(self):
        self._write()
        with open(self.path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        obj = json.loads(lines[1])
        obj["payload"]["effect"] = "ALLOW"
        lines[1] = json.dumps(obj, ensure_ascii=False)
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        ok, probs = verify_chain(self.path)
        self.assertFalse(ok)
        self.assertTrue(any("digest" in p for p in probs))

    def test_chain_detects_truncated_line(self):
        self._write()
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write("{not json}\n")
        ok, probs = verify_chain(self.path)
        self.assertFalse(ok)

    def test_empty_file_is_false(self):
        ok, probs = verify_chain(self.path)
        self.assertFalse(ok)

    def test_missing_file_is_false(self):
        ok, probs = verify_chain(os.path.join(self.tmp, "nope.jsonl"))
        self.assertFalse(ok)

    def test_tail_digest(self):
        self._write()
        self.assertNotEqual(tail_digest(self.path), GENESIS)
        self.assertEqual(tail_digest(os.path.join(self.tmp, "none")), GENESIS)

    def test_request_attempt_increments(self):
        req = rq()
        self.assertEqual(self.log.record_request(req), 1)
        self.assertEqual(self.log.record_request(req), 2)
        self.assertEqual(self.log.record_request(req), 3)

    def test_history(self):
        self._write()
        rows = self.log.history(rq().request_id)
        self.assertEqual(len(rows), 3)
        self.assertIn("decision", rows[0])

    def test_recent(self):
        self._write()
        self.assertEqual(len(self.log.recent(2)), 2)

    def test_recent_by_effect(self):
        self._write()
        rows = self.log.recent(10, effect="DENY")
        self.assertTrue(all(r["effect"] == "DENY" for r in rows))
        self.assertTrue(rows)

    def test_stats(self):
        self._write()
        st = self.log.stats()
        self.assertEqual(st["total"], 3)
        self.assertIn("ALLOW", st["by_effect"])

    def test_stats_top_forbid(self):
        self.log.record_request(rq())
        self.log.record_decision(
            rq(), Decision("DENY", rq().request_id, matched_forbid=("f1",)))
        st = self.log.stats()
        self.assertEqual(st["top_forbid"][0][0], "f1")


if __name__ == "__main__":
    unittest.main()
