"""审批的运行时操作：列出待批、批准/拒绝、查询状态。"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..store.approvals import ApprovalStore


class ApprovalManager:
    def __init__(self, store: ApprovalStore) -> None:
        self.store = store

    def pending(self, limit: int = 50) -> List[Dict[str, Any]]:
        return self.store.list_pending(limit)

    def approve(self, approval_id: str, approver: str,
                comment: str = "") -> Dict[str, Any]:
        return self.store.decide(approval_id, True, approver, comment)

    def deny(self, approval_id: str, approver: str,
             comment: str = "") -> Dict[str, Any]:
        return self.store.decide(approval_id, False, approver, comment)

    def get(self, approval_id: str) -> Optional[Dict[str, Any]]:
        return self.store.get(approval_id)
