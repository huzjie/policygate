"""按主体/会话计数的预算：工具调用频率上限、总风险花费。

与 sessions.calls_used 的区别：会话预算随会话消亡，这里是长期计数，
用于「这个 agent 每天最多调 1000 次」「每天最多花 10 点风险值」这类规则。
桶键 = scope + key + 日期窗口。"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Dict, Optional

from ..contract.model import utc_now_iso


class CounterStore:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def _key(self, scope: str, key: str) -> str:
        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        return "%s@%s" % (key, day)

    def get(self, scope: str, key: str) -> int:
        row = self.conn.execute(
            "SELECT value FROM counters WHERE scope = ? AND key = ?",
            (scope, self._key(scope, key))).fetchone()
        return int(row[0]) if row else 0

    def incr(self, scope: str, key: str, delta: int = 1) -> int:
        k = self._key(scope, key)
        self.conn.execute(
            "INSERT INTO counters(scope, key, value, updated_at) "
            "VALUES(?,?,?,?) ON CONFLICT(scope, key) DO UPDATE SET "
            "value = value + excluded.value, updated_at = excluded.updated_at",
            (scope, k, delta, utc_now_iso()))
        return self.get(scope, key)

    def snapshot(self, scope: str) -> Dict[str, int]:
        rows = self.conn.execute(
            "SELECT key, value FROM counters WHERE scope = ?", (scope,)
        ).fetchall()
        return {r["key"]: int(r["value"]) for r in rows}

    def reset(self, scope: str = "") -> int:
        if scope:
            cur = self.conn.execute(
                "DELETE FROM counters WHERE scope = ?", (scope,))
        else:
            cur = self.conn.execute("DELETE FROM counters")
        return cur.rowcount
