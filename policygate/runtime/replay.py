"""决策回放：从审计日志里取回一次请求，在「当前策略」或「当时策略」下重算。

两个问题回放能回答：
1. **确定性**：同一请求 + 同一策略版本，重算结果必须与当时一致——
   不一致说明求值里有隐藏状态（随机数、当前时间、全局变量）。
2. **策略变更影响**：旧请求在新策略下会变 ALLOW 还是 DENY——
   上线前评估「这个改动会不会误伤」。

注意：回放**不产生新审计**。它只是计算。
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from ..contract.model import Decision, Request
from ..engine.evaluator import Evaluator
from ..store.policies import get_version, active_version
from .gate import PolicyGate


def load_request(conn, request_id: str) -> Optional[Request]:
    row = conn.execute(
        "SELECT request_json FROM decisions WHERE request_id = ? "
        "ORDER BY seq DESC LIMIT 1", (request_id,)).fetchone()
    if row is None:
        return None
    return Request.from_dict(json.loads(row["request_json"]))


def load_decision(conn, request_id: str) -> Optional[Decision]:
    row = conn.execute(
        "SELECT decision_json FROM decisions WHERE request_id = ? "
        "ORDER BY seq DESC LIMIT 1", (request_id,)).fetchone()
    if row is None:
        return None
    return Decision.from_dict(json.loads(row["decision_json"]))


def replay_one(conn, request_id: str,
               version: Optional[int] = None) -> Dict[str, Any]:
    """重算一条旧请求。

    ``version`` 的含义：
    - 显式给定：在该版本下重放（「这个改动会不会误伤」）
    - 未给定（None）：用**当前激活版本**重放 —— 这才是常用的那个问题：
      「这个策略改动到底改了什么行为」。要验证确定性一致性，
      显式传当时的版本号（决策里记录着）。
    """
    request = load_request(conn, request_id)
    if request is None:
        return {"found": False, "request_id": request_id}
    original = load_decision(conn, request_id)
    row = conn.execute(
        "SELECT policy_version FROM decisions WHERE request_id = ? "
        "ORDER BY seq DESC LIMIT 1", (request_id,)).fetchone()
    used_version = version if version is not None else active_version(conn)
    policies, meta = get_version(conn, used_version) if used_version else ([], {})
    ev = Evaluator(policies, version=str(used_version) if used_version else "")
    fresh = ev.evaluate(request)
    return {
        "found": True,
        "request_id": request_id,
        "version": used_version,
        "original": original.to_dict() if original else None,
        "replayed": fresh.to_dict(),
        "consistent": bool(original and original.effect == fresh.effect),
    }


def replay_batch(conn, version: Optional[int] = None,
                 limit: int = 200) -> Dict[str, Any]:
    """批量重放最近 N 条决策（同一版本）。"""
    rows = conn.execute(
        "SELECT DISTINCT request_id FROM decisions "
        "ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
    results = []
    mismatch = 0
    for r in rows:
        res = replay_one(conn, r["request_id"], version=version)
        if res.get("found") and not res.get("consistent"):
            mismatch += 1
        results.append(res)
    return {"total": len(results), "mismatch": mismatch,
            "consistent": mismatch == 0, "results": results}


def diff_under_new_policy(conn, version_a: int, version_b: int,
                          limit: int = 200) -> Dict[str, Any]:
    """把最近请求分别在两个版本下重算，列出效果变化。"""
    rows = conn.execute(
        "SELECT DISTINCT request_id FROM decisions ORDER BY seq DESC LIMIT ?",
        (limit,)).fetchall()
    pa, _ = get_version(conn, version_a)
    pb, _ = get_version(conn, version_b)
    ea = Evaluator(pa, version=str(version_a))
    eb = Evaluator(pb, version=str(version_b))
    changed: List[Dict[str, Any]] = []
    for r in rows:
        req = load_request(conn, r["request_id"])
        if req is None:
            continue
        da = ea.evaluate(req).effect
        db = eb.evaluate(req).effect
        if da != db:
            changed.append({"request_id": r["request_id"],
                            "from": da, "to": db})
    return {"version_a": version_a, "version_b": version_b,
            "checked": len(rows), "changed": changed,
            "changed_count": len(changed)}
