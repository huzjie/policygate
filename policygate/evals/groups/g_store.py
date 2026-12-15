"""自检组：存储层（SQLite schema、策略版本、账本链）。"""

from __future__ import annotations

import os
import tempfile
from typing import List, Tuple

from ...contract.model import (Action, Decision, Policy, Principal, Request,
                                Resource)
from ...store import (AuditLog, connect, create_version, activate,
                       active_version, get_version, list_versions,
                       verify_chain, tail_digest, verify_chain)
from ...store.schema import SCHEMA_VERSION, all_columns
from ._reg import reg


@reg("组: store")
def run() -> List[Tuple[str, bool, str]]:
    out: List[Tuple[str, bool, str]] = []
    conn = connect(":memory:")

    # 1) 全表存在 + 列齐全
    tables = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    want = set(all_columns())
    out.append(("schema 表齐全", want <= tables, "%d/%d" % (len(want & tables), len(want))))
    missing = []
    for t, cols in all_columns().items():
        have = {r[1] for r in conn.execute("PRAGMA table_info(%s)" % t)}
        missing += ["%s.%s" % (t, c) for c in cols if c not in have]
    out.append(("schema 列齐全", not missing, ",".join(missing) or "ok"))
    out.append(("user_version", conn.execute("PRAGMA user_version").fetchone()[0]
                == SCHEMA_VERSION, str(SCHEMA_VERSION)))

    # 2) 策略版本
    p1 = [Policy("p1", "permit", "**", "x.y", "**")]
    v1 = create_version(conn, "s1", p1)
    v2 = create_version(conn, "s1", p1 + [Policy("p2", "forbid", "**", "x.z", "**")])
    out.append(("版本创建", v1 == 1 and v2 == 2, "%s,%s" % (v1, v2)))
    activate(conn, v1)
    out.append(("激活版本", active_version(conn) == v1, str(active_version(conn))))
    ps, meta = get_version(conn, v2)
    out.append(("版本内容", len(ps) == 2 and meta["policy_count"] == 2, str(len(ps))))
    out.append(("版本列表", len(list_versions(conn)) == 2, "2"))

    # 3) 账本链
    fd, path = tempfile.mkstemp(suffix=".jsonl")
    os.close(fd)
    os.unlink(path)
    log = AuditLog(conn, path)
    req = Request(Action.parse("git.push"), Resource("repo", "acme/api"),
                  Principal("bot"), now="2026-12-15T00:00:00Z")
    for i, eff in enumerate(("ALLOW", "DENY", "ASK")):
        log.record_request(req)
        log.record_decision(req, Decision(effect=eff, request_id=req.request_id))
    ok, probs = verify_chain(path)
    out.append(("账本链校验", ok, probs[0] if probs else "3 行"))

    # 篡改检测：改中间行
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    tampered = path + ".tampered"
    with open(tampered, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines[:1] + lines[2:]) + "\n")
    ok2, probs2 = verify_chain(tampered)
    out.append(("删行被检出", not ok2, probs2[0][:40] if probs2 else ""))
    tampered2 = path + ".tampered2"
    with open(tampered2, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines[:1] + [lines[1].replace("DENY", "ALLOW")] + lines[2:]) + "\n")
    ok3, _ = verify_chain(tampered2)
    out.append(("改内容被检出", not ok3, ""))

    for p in (path, tampered, tampered2):
        try:
            os.unlink(p)
        except OSError:
            pass

    # 4) 请求去重 attempt 递增（累计 3 次 → 4）
    a = log.record_request(req)
    b = log.record_request(req)
    out.append(("重复请求 attempt 递增", b == a + 1, "%d->%d" % (a, b)))

    conn.close()
    return out
