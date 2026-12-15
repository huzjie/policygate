"""示例 07：链式哈希审计与篡改检测。

每条决策写一行 JSONL：{prev, payload, digest}，digest = sha256(prev | payload)。
三种篡改都能检出：
  1. 改一行 payload  → 该行 digest 对不上
  2. 删一行          → 下一条的 prev 对不上 / 跳号
  3. 重排一行        → 断链
"""

from __future__ import annotations

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from policygate.contract.model import Action, Principal, Resource
from policygate.runtime.config import RuntimeConfig
from policygate.runtime.gate import PolicyGate
from policygate.store.audit import verify_chain


def main() -> None:
    workdir = tempfile.mkdtemp(prefix="pg_ex07_")
    audit_path = os.path.join(workdir, "audit.jsonl")
    cfg = RuntimeConfig(db_path=os.path.join(workdir, "pg.db"),
                        audit_jsonl=audit_path)
    with PolicyGate(cfg) as gate:
        gate.load_policy_file(os.path.join("configs", "presets", "coding-agent.json"))
        ops = Principal("codex", frozenset({"ops", "viewer"}))
        actions = [
            ("git.read", Resource("repo", "acme/api")),
            ("git.push", Resource("repo", "acme/api", attrs={"branch": "feature/x"})),
            ("git.push", Resource("repo", "acme/api", attrs={"branch": "main"})),
            ("repo.delete", Resource("repo", "acme/api")),
        ]
        for act, res in actions:
            gate.check(gate.build_request(ops, Action.parse(act), res,
                                          now="2026-12-15T10:00:00Z"))

        ok, probs = verify_chain(audit_path)
        print("正常链校验 ->", ok, probs or "")
        assert ok

        lines = open(audit_path, encoding="utf-8").read().splitlines()
        print("链长度：%d 行" % len(lines))

        # 1) 改一行 payload
        bad = os.path.join(workdir, "tampered-modify.jsonl")
        rows = [json.loads(x) for x in lines]
        rows[1]["payload"]["effect"] = "ALLOW" if rows[1]["payload"].get("effect") != "ALLOW" else "DENY"
        with open(bad, "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        ok, probs = verify_chain(bad)
        print("改一行 ->", ok, "| 首个问题:", probs[0] if probs else "")
        assert not ok

        # 2) 删一行
        bad2 = os.path.join(workdir, "tampered-delete.jsonl")
        with open(bad2, "w", encoding="utf-8") as f:
            for r in lines[:1] + lines[2:]:
                f.write(r + "\n")
        ok, probs = verify_chain(bad2)
        print("删一行 ->", ok, "| 首个问题:", probs[0] if probs else "")
        assert not ok

        # 3) 重排
        bad3 = os.path.join(workdir, "tampered-swap.jsonl")
        with open(bad3, "w", encoding="utf-8") as f:
            for r in [lines[0], lines[2], lines[1]] + lines[3:]:
                f.write(r + "\n")
        ok, probs = verify_chain(bad3)
        print("重排一行 ->", ok, "| 首个问题:", probs[0] if probs else "")
        assert not ok

    print()
    print("链式哈希审计：改 / 删 / 重排 三种篡改全部检出。")


if __name__ == "__main__":
    main()
