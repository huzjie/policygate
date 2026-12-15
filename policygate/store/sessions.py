"""会话：把多个工具调用放进一个有时限、有预算、可吊销的容器。

为什么需要会话：
- 「这个 agent 这 30 分钟最多调 200 次工具」——计数必须有地方放
- 「任务完成后自动失权」——expires_at 到点全部失效，不用等 token 过期
- 「发现异常立即停权」——revoked 标志一置，所有请求拒绝

预算格式（budget_json）::

    {"max_calls": 200, "max_risk_sum": 50, "max_deny": 5}
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from ..contract.model import parse_iso, utc_now_iso

DEFAULT_BUDGET = {"max_calls": 0, "max_risk_sum": 0, "max_deny": 0}


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class SessionStore:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def open(self, session_id: str, principal: str, ttl_seconds: int = 1800,
             budget: Optional[Dict[str, int]] = None) -> Dict[str, Any]:
        from ..contract.model import valid_name
        if not valid_name(session_id):
            raise ValueError("会话 id 非法: %r" % session_id)
        row = self.conn.execute(
            "SELECT session_id FROM sessions WHERE session_id = ?",
            (session_id,)).fetchone()
        if row is not None:
            raise ValueError("会话已存在: %s" % session_id)
        now = datetime.now(timezone.utc)
        merged = dict(DEFAULT_BUDGET)
        for k, v in (budget or {}).items():
            if k not in merged:
                raise ValueError("未知预算字段: %s" % k)
            merged[k] = int(v)
        self.conn.execute(
            "INSERT INTO sessions(session_id, principal, created_at, "
            "expires_at, revoked, calls_used, budget_json) "
            "VALUES(?,?,?,?,0,0,?)",
            (session_id, principal, _iso(now),
             _iso(now + timedelta(seconds=int(ttl_seconds))),
             json.dumps(merged, sort_keys=True)))
        return self.get(session_id) or {}

    def get(self, session_id: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute(
            "SELECT * FROM sessions WHERE session_id = ?",
            (session_id,)).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["budget"] = json.loads(d.pop("budget_json"))
        d["revoked"] = bool(d["revoked"])
        return d

    def close(self, session_id: str) -> bool:
        cur = self.conn.execute(
            "DELETE FROM sessions WHERE session_id = ?", (session_id,))
        return cur.rowcount > 0

    def list_all(self) -> list:
        rows = self.conn.execute(
            "SELECT session_id, principal, created_at, expires_at, revoked, "
            "calls_used FROM sessions ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]

    def revoke(self, session_id: str, reason: str = "") -> bool:
        cur = self.conn.execute(
            "UPDATE sessions SET revoked = 1 WHERE session_id = ?",
            (session_id,))
        return cur.rowcount > 0

    def state(self, session_id: str) -> Dict[str, Any]:
        """评估会话是否有效，返回 {'ok': bool, 'reason': str, 'session': ...}。"""
        s = self.get(session_id)
        if s is None:
            return {"ok": False, "reason": "会话不存在"}
        if s["revoked"]:
            return {"ok": False, "reason": "会话已吊销", "session": s}
        if parse_iso(s["expires_at"]) < parse_iso(utc_now_iso()):
            return {"ok": False, "reason": "会话已过期", "session": s}
        budget = s["budget"]
        if budget.get("max_calls", 0) > 0 and s["calls_used"] >= budget["max_calls"]:
            return {"ok": False, "reason": "会话调用次数预算耗尽", "session": s}
        return {"ok": True, "reason": "", "session": s}

    def charge(self, session_id: str) -> None:
        self.conn.execute(
            "UPDATE sessions SET calls_used = calls_used + 1 "
            "WHERE session_id = ?", (session_id,))
