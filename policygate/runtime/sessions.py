"""会话的运行时操作：开会话、吊销、查看。

把 store.sessions 包上一层错误类型与默认 TTL，并记录「谁开的、预算多少」。
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..store.sessions import SessionStore
from .config import RuntimeConfig


class SessionManager:
    def __init__(self, store: SessionStore, cfg: RuntimeConfig) -> None:
        self.store = store
        self.cfg = cfg

    def open(self, session_id: str, principal: str,
             ttl_seconds: Optional[int] = None,
             budget: Optional[Dict[str, int]] = None) -> Dict[str, Any]:
        return self.store.open(session_id, principal,
                               ttl_seconds or self.cfg.session_ttl_seconds,
                               budget)

    def revoke(self, session_id: str) -> bool:
        return self.store.revoke(session_id)

    def close(self, session_id: str) -> bool:
        return self.store.close(session_id)

    def get(self, session_id: str) -> Optional[Dict[str, Any]]:
        return self.store.get(session_id)

    def list(self) -> List[Dict[str, Any]]:
        return self.store.list_all()

    def state(self, session_id: str) -> Dict[str, Any]:
        return self.store.state(session_id)
