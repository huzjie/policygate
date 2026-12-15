"""决策审计：append-only 的链式哈希日志（SQLite 表 + JSONL 导出）。

为什么不只写 SQLite：异地取证/合规归档需要一份「能独立校验」的文件。
JSONL 每行一个事件，``prev`` 串前一条的 digest，任何删改都会断链。
digest 覆盖了前驱摘要 + 本条内容（含时间戳），所以：
- 改一条内容 → 这条 digest 变 → 下一条 prev 对不上
- 删中间一条 → 下一条的 prev 指向前前条 → find_gaps 能抓出
- 重放一条旧事件 → 同 seq 重复
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

from ..contract.model import (Decision, Request, canonical_json,
                              parse_iso, stable_hash_uint32, utc_now_iso)

GENESIS = "0" * 64


def _digest(prev: str, payload: str) -> str:
    return hashlib.sha256((prev + "|" + payload).encode("utf-8")).hexdigest()


class AuditLog:
    """决策日志写入器。同时写 SQLite 与（可选）JSONL 文件。"""

    def __init__(self, conn: sqlite3.Connection, jsonl_path: str = "") -> None:
        self.conn = conn
        self.jsonl_path = jsonl_path
        if jsonl_path:
            parent = os.path.dirname(os.path.abspath(jsonl_path))
            if parent and not os.path.isdir(parent):
                os.makedirs(parent, exist_ok=True)

    # ---- 请求登记 ----
    def record_request(self, request: Request) -> int:
        """登记请求，同一 request_id 重复出现则 attempt+1。
        返回当前 attempt。"""
        now = utc_now_iso()
        row = self.conn.execute(
            "SELECT attempt FROM requests WHERE request_id = ?",
            (request.request_id,)).fetchone()
        if row is None:
            self.conn.execute(
                "INSERT INTO requests(request_id, digest, session, principal, "
                "action, resource_kind, resource_id, attempt, created_at, "
                "last_seen_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (request.request_id, request.digest(), request.session,
                 request.principal.pid, request.action.canonical,
                 request.resource.kind, request.resource.rid,
                 max(1, request.attempt), now, now))
            return max(1, request.attempt)
        attempt = int(row["attempt"]) + 1
        self.conn.execute(
            "UPDATE requests SET attempt = ?, last_seen_at = ? "
            "WHERE request_id = ?", (attempt, now, request.request_id))
        return attempt

    # ---- 决策落库 ----
    def record_decision(self, request: Request, decision: Decision) -> int:
        now = utc_now_iso()
        fp = stable_hash_uint32(request.digest() + "|" + decision.effect + "|"
                                + decision.policy_version)
        cur = self.conn.execute(
            "INSERT INTO decisions(request_id, effect, policy_version, "
            "fingerprint, decision_json, request_json, created_at) "
            "VALUES(?,?,?,?,?,?,?)",
            (request.request_id, decision.effect, _ver(decision.policy_version),
             fp, canonical_json(decision.to_dict()),
             canonical_json(request.to_dict()), now))
        seq = int(cur.lastrowid)
        if self.jsonl_path:
            self._append_jsonl(seq, request, decision, now)
        return seq

    def _append_jsonl(self, seq: int, request: Request, decision: Decision,
                      ts: str) -> None:
        prev = GENESIS
        if os.path.exists(self.jsonl_path):
            # 取最后一条的 digest 作 prev。文件不大时整行读取，
            # 失败（空文件/被截断）就退回 genesis，并在 digest 里体现。
            try:
                with open(self.jsonl_path, "rb") as fh:
                    fh.seek(0, os.SEEK_END)
                    size = fh.tell()
                    fh.seek(max(0, size - 4096))
                    tail = fh.read().decode("utf-8", "replace").strip()
                if tail:
                    prev = json.loads(tail.splitlines()[-1])["digest"]
            except (OSError, ValueError, KeyError):
                prev = GENESIS
        body = {
            "seq": seq,
            "ts": ts,
            "request_id": request.request_id,
            "effect": decision.effect,
            "policy_version": decision.policy_version,
            "decision": decision.to_dict(),
            "request": request.to_dict(),
        }
        payload = canonical_json(body)
        line = {"prev": prev, "payload": body, "digest": _digest(prev, payload)}
        with open(self.jsonl_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(line, ensure_ascii=False,
                                separators=(",", ":")) + "\n")

    # ---- 查询 ----
    def history(self, request_id: str) -> List[Dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT seq, request_id, effect, policy_version, fingerprint, "
            "decision_json, created_at FROM decisions WHERE request_id = ? "
            "ORDER BY seq", (request_id,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["policy_version"] = _ver_str(d.get("policy_version"))
            d["decision"] = json.loads(d.pop("decision_json"))
            out.append(d)
        return out

    def recent(self, limit: int = 20, effect: Optional[str] = None
               ) -> List[Dict[str, Any]]:
        if effect:
            rows = self.conn.execute(
                "SELECT seq, request_id, effect, policy_version, created_at "
                "FROM decisions WHERE effect = ? ORDER BY seq DESC LIMIT ?",
                (effect, limit)).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT seq, request_id, effect, policy_version, created_at "
                "FROM decisions ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def stats(self) -> Dict[str, Any]:
        rows = self.conn.execute(
            "SELECT effect, COUNT(*) AS n FROM decisions GROUP BY effect"
        ).fetchall()
        by_effect = {r["effect"]: r["n"] for r in rows}
        total = sum(by_effect.values())
        top_forbid = self.conn.execute(
            "SELECT decision_json FROM decisions WHERE effect = 'DENY'"
        ).fetchall()
        forbid_hits: Dict[str, int] = {}
        for r in top_forbid:
            d = json.loads(r["decision_json"])
            for pid in d.get("matched_forbid") or []:
                forbid_hits[pid] = forbid_hits.get(pid, 0) + 1
        return {
            "total": total,
            "by_effect": by_effect,
            "top_forbid": sorted(forbid_hits.items(), key=lambda kv: -kv[1])[:10],
        }


def _ver(policy_version: str) -> int:
    """policy_version 在决策里存字符串（兼容策略文件 checksum），
    表里是整数列。能转就转，转不了记为 0。"""
    try:
        return int(policy_version)
    except (TypeError, ValueError):
        return 0


def _ver_str(policy_version: str) -> str:
    """读回来时还原成字符串：Decision.policy_version 的类型契约是 str。

    修过的坑：存入时 int("1") 成功，读回时直接取整型列得到 1（int），
    与原始决策的 "1"（str）比较恒不等 —— 重放被误判为「不一致」。
    """
    return str(policy_version) if policy_version is not None else ""


# ---------------------------------------------------------------------------
# JSONL 链校验
# ---------------------------------------------------------------------------

def verify_chain(path: str) -> Tuple[bool, List[str]]:
    """走链校验。返回 (ok, problems)。problems 为空才算 ok。"""
    problems: List[str] = []
    if not os.path.exists(path):
        return False, ["文件不存在: %s" % path]
    prev = GENESIS
    last_seq = 0
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                line = json.loads(raw)
            except json.JSONDecodeError:
                problems.append("第 %d 行不是合法 JSON" % lineno)
                continue
            for key in ("prev", "payload", "digest"):
                if key not in line:
                    problems.append("第 %d 行缺少字段 %s" % (lineno, key))
            if "payload" not in line or "digest" not in line:
                continue
            seq = line["payload"].get("seq", 0)
            if seq <= last_seq:
                problems.append("第 %d 行 seq 回退（%s → %s）" % (lineno, last_seq, seq))
            elif seq != last_seq + 1 and last_seq != 0:
                problems.append("第 %d 行 seq 跳号（%s → %s），可能中间被删"
                                % (lineno, last_seq, seq))
            if line["prev"] != prev:
                problems.append("第 %d 行 prev 与上一条 digest 不一致，链断开"
                                % lineno)
            expect = _digest(line["prev"], canonical_json(line["payload"]))
            if line["digest"] != expect:
                problems.append("第 %d 行 digest 不匹配，内容被篡改" % lineno)
            prev = line["digest"]
            last_seq = seq
    return not problems, problems


def tail_digest(path: str) -> str:
    if not os.path.exists(path):
        return GENESIS
    with open(path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        fh.seek(max(0, size - 4096))
        lines = fh.read().decode("utf-8", "replace").strip().splitlines()
    return json.loads(lines[-1])["digest"] if lines else GENESIS


def find_tamper_examples(path: str) -> List[str]:
    """只用于工具层演示：把常见篡改手法跑一遍，帮助确认校验器会红。"""
    examples = []
    if not os.path.exists(path):
        return examples
    with open(path, "r", encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    if len(lines) < 2:
        return ["行数不足，无法演示"]
    # 1) 删中间一行
    tampered = "\n".join(lines[:1] + lines[2:]) + "\n"
    examples.append(_verify_text(tampered))
    # 2) 改效果字段
    obj = json.loads(lines[0])
    obj["payload"]["effect"] = "ALLOW" if obj["payload"]["effect"] != "ALLOW" else "DENY"
    examples.append(_verify_text("\n".join([json.dumps(obj, ensure_ascii=False)] + lines[1:]) + "\n"))
    return examples


def _verify_text(text: str) -> str:
    import tempfile
    fd, tmp = tempfile.mkstemp(suffix=".jsonl")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        ok, probs = verify_chain(tmp)
        return "OK" if ok else probs[0]
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
