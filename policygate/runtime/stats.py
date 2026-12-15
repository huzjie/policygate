"""统计汇总：给 CLI `stats` 与监控打点用。"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from ..store.audit import AuditLog


def effect_breakdown(conn) -> Dict[str, int]:
    rows = conn.execute(
        "SELECT effect, COUNT(*) AS n FROM decisions GROUP BY effect"
    ).fetchall()
    return {r["effect"]: int(r["n"]) for r in rows}


def top_forbids(conn, limit: int = 10) -> List[Dict[str, Any]]:
    counts: Dict[str, int] = {}
    rows = conn.execute(
        "SELECT decision_json FROM decisions WHERE effect = 'DENY'").fetchall()
    for r in rows:
        d = json.loads(r["decision_json"])
        for pid in d.get("matched_forbid") or []:
            counts[pid] = counts.get(pid, 0) + 1
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
    return [{"pid": k, "hits": v} for k, v in ranked]


def top_principals(conn, limit: int = 10) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT principal, COUNT(*) AS n FROM requests "
        "GROUP BY principal ORDER BY n DESC LIMIT ?", (limit,)).fetchall()
    return [{"principal": r["principal"], "requests": int(r["n"])}
            for r in rows]


def decision_timeline(conn, limit: int = 50) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT seq, request_id, effect, created_at FROM decisions "
        "ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def summary(conn, log: AuditLog) -> Dict[str, Any]:
    stats = log.stats()
    stats["top_principals"] = top_principals(conn)
    stats["policy_versions"] = conn.execute(
        "SELECT COUNT(*) FROM policy_sets").fetchone()[0]
    stats["pending_approvals"] = conn.execute(
        "SELECT COUNT(*) FROM approvals WHERE status = 'PENDING'"
    ).fetchone()[0]
    stats["active_sessions"] = conn.execute(
        "SELECT COUNT(*) FROM sessions WHERE revoked = 0").fetchone()[0]
    return stats
