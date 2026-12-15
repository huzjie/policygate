"""策略集仓库：版本快照、激活指针、回滚。

为什么快照而不是就地更新：
- 决策日志记录 policy_version，事后回放某一时刻的决策必须能取到当时的规则；
- 求值时读的是快照对象，热更新只改 active 指针（一个整数），
  不会出现「算完一半策略集换了」的撕裂读；
- 回滚 = 把 active 指针移回旧版本，零风险。
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

from ..contract.model import Policy, canonical_json, sha256_hex, utc_now_iso
from .db import get_meta, set_meta


def content_checksum(policies: List[Policy]) -> str:
    """策略内容指纹：与顺序无关（先排序再哈希），
    否则只是重新排了下顺序也会产生「新版本」。"""
    ordered = sorted(policies, key=lambda p: p.pid)
    return sha256_hex(canonical_json([p.to_dict() for p in ordered]))


def create_version(conn: sqlite3.Connection, name: str, policies: List[Policy],
                   source: str = "", note: str = "") -> int:
    checksum = content_checksum(policies)
    now = utc_now_iso()
    cur = conn.execute(
        "INSERT INTO policy_sets(name, source, checksum, policy_count, "
        "policies_json, created_at, note) VALUES(?,?,?,?,?,?,?)",
        (name, source, checksum, len(policies),
         canonical_json([p.to_dict() for p in policies]), now, note))
    return int(cur.lastrowid)


def latest_version(conn: sqlite3.Connection) -> int:
    row = conn.execute(
        "SELECT version FROM policy_sets ORDER BY version DESC LIMIT 1"
    ).fetchone()
    return int(row[0]) if row else 0


def get_version(conn: sqlite3.Connection, version: int) -> Tuple[List[Policy],
                                                              Dict[str, Any]]:
    row = conn.execute(
        "SELECT version, name, source, checksum, policy_count, policies_json, "
        "created_at, note FROM policy_sets WHERE version = ?",
        (version,)).fetchone()
    if row is None:
        raise KeyError("策略版本不存在: %s" % version)
    raw = json.loads(row["policies_json"])
    policies = [Policy.from_dict(p) for p in raw]
    meta = {k: row[k] for k in row.keys() if k != "policies_json"}
    return policies, meta


def activate(conn: sqlite3.Connection, version: int) -> None:
    exists = conn.execute("SELECT 1 FROM policy_sets WHERE version = ?",
                          (version,)).fetchone()
    if not exists:
        raise KeyError("策略版本不存在: %s" % version)
    conn.execute(
        "INSERT INTO active_policy(id, version) VALUES(1, ?) "
        "ON CONFLICT(id) DO UPDATE SET version = excluded.version",
        (version,))


def active_version(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT version FROM active_policy WHERE id = 1"
                       ).fetchone()
    return int(row[0]) if row else 0


def active_policies(conn: sqlite3.Connection
                    ) -> Tuple[int, List[Policy], str]:
    """返回 (version, policies, checksum)。没有激活版本时返回 (0, [], "")。"""
    ver = active_version(conn)
    if ver == 0:
        return 0, [], ""
    policies, meta = get_version(conn, ver)
    return ver, policies, meta.get("checksum", "")


def list_versions(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT version, name, source, checksum, policy_count, created_at, note "
        "FROM policy_sets ORDER BY version DESC").fetchall()
    return [dict(r) for r in rows]


def diff_versions(conn: sqlite3.Connection, a: int, b: int) -> Dict[str, Any]:
    pa, _ = get_version(conn, a)
    pb, _ = get_version(conn, b)
    ma = {p.pid: canonical_json(p.to_dict()) for p in pa}
    mb = {p.pid: canonical_json(p.to_dict()) for p in pb}
    return {
        "added": sorted(k for k in mb if k not in ma),
        "removed": sorted(k for k in ma if k not in mb),
        "changed": sorted(k for k in ma if k in mb and ma[k] != mb[k]),
        "same": sorted(k for k in ma if k in mb and ma[k] == mb[k]),
    }
