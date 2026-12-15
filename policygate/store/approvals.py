"""人机协同审批（ASK 决策的后续）。

ASK 不是终点：它是「挂起等人批」。状态机::

    PENDING → APPROVED → （消费）→ CONSUMED
    PENDING → DENIED
    PENDING → EXPIRED

两条铁律：
1. 审批绑定 request_digest，不绑定 request_id。换个 request_id 重发同一个
   调用必须重新审批——否则只要改下 id 就能绕过人工。
2. 审批只能用一次。APPROVED 被消费后立即变 CONSUMED，重放无效。
"""

from __future__ import annotations

import sqlite3
from typing import Any, Dict, List, Optional

from ..contract.model import parse_iso, sha256_hex, utc_now_iso
from datetime import datetime, timedelta, timezone

DEFAULT_TTL_SECONDS = 3600


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class ApprovalStore:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def create(self, request_id: str, request_digest: str,
               ttl_seconds: int = DEFAULT_TTL_SECONDS) -> str:
        # approval_id 由 request_digest 导出：同一个请求重复进 ASK
        # 得到同一个待批单，不会刷出一堆重复条目。
        approval_id = "apr_" + sha256_hex(request_digest)[:20]
        row = self.conn.execute(
            "SELECT status FROM approvals WHERE approval_id = ?",
            (approval_id,)).fetchone()
        if row is not None:
            return approval_id
        now = datetime.now(timezone.utc)
        self.conn.execute(
            "INSERT INTO approvals(approval_id, request_id, request_digest, "
            "status, created_at, expires_at) VALUES(?,?,?,?,?,?)",
            (approval_id, request_id, request_digest, "PENDING",
             _iso(now), _iso(now + timedelta(seconds=ttl_seconds))))
        return approval_id

    def _expire_if_needed(self, row: sqlite3.Row) -> str:
        if row["status"] != "PENDING":
            return row["status"]
        try:
            if parse_iso(row["expires_at"]) < parse_iso(utc_now_iso()):
                self.conn.execute(
                    "UPDATE approvals SET status = 'EXPIRED' "
                    "WHERE approval_id = ?", (row["approval_id"],))
                return "EXPIRED"
        except ValueError:
            pass
        return row["status"]

    def get(self, approval_id: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute(
            "SELECT * FROM approvals WHERE approval_id = ?",
            (approval_id,)).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["status"] = self._expire_if_needed(row)
        return d

    def list_pending(self, limit: int = 50) -> List[Dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT approval_id, request_id, request_digest, status, "
            "created_at, expires_at FROM approvals WHERE status = 'PENDING' "
            "ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            if self._expire_if_needed(r) == "PENDING":
                out.append(dict(r))
        return out

    def decide(self, approval_id: str, approve: bool, approver: str,
               comment: str = "") -> Dict[str, Any]:
        row = self.conn.execute(
            "SELECT * FROM approvals WHERE approval_id = ?",
            (approval_id,)).fetchone()
        if row is None:
            raise KeyError("审批单不存在: %s" % approval_id)
        status = self._expire_if_needed(row)
        if status != "PENDING":
            raise ValueError("审批单当前状态为 %s，不可再决定" % status)
        if not approver.strip():
            raise ValueError("审批人不能为空")
        new_status = "APPROVED" if approve else "DENIED"
        self.conn.execute(
            "UPDATE approvals SET status = ?, approver = ?, comment = ?, "
            "decided_at = ? WHERE approval_id = ?",
            (new_status, approver.strip(), comment[:512], utc_now_iso(),
             approval_id))
        return self.get(approval_id) or {}

    def consume(self, approval_id: str, request_digest: str) -> bool:
        """消费一个已批准的单子。digest 不匹配 / 状态不对都返回 False。"""
        row = self.conn.execute(
            "SELECT * FROM approvals WHERE approval_id = ?",
            (approval_id,)).fetchone()
        if row is None:
            return False
        status = self._expire_if_needed(row)
        if status != "APPROVED":
            return False
        if row["request_digest"] != request_digest:
            return False
        self.conn.execute(
            "UPDATE approvals SET status = 'CONSUMED' WHERE approval_id = ?",
            (approval_id,))
        return True

    def find_valid_for(self, request_digest: str) -> Optional[Dict[str, Any]]:
        """找这个请求是否有「已批准且未消费且未过期」的单子。

        注意：批准之后单子仍可能在审批有效期内过期（expires_at）。
        过期的 APPROVED 单必须失效 —— 审批不是永久通行证。"""
        rows = self.conn.execute(
            "SELECT * FROM approvals WHERE request_digest = ? AND "
            "status = 'APPROVED' ORDER BY decided_at DESC",
            (request_digest,)).fetchall()
        now = parse_iso(utc_now_iso())
        for r in rows:
            try:
                if parse_iso(r["expires_at"]) < now:
                    self.conn.execute(
                        "UPDATE approvals SET status = 'EXPIRED' "
                        "WHERE approval_id = ?", (r["approval_id"],))
                    continue
            except ValueError:
                pass
            if self._expire_if_needed(r) == "APPROVED":
                return dict(r)
        return None
