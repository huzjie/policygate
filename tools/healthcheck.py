#!/usr/bin/env python3
"""端到端冒烟：用临时库从零走完 init → load → check → approve → audit → verify。"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from policygate.contract.model import Action, Principal, Resource  # noqa: E402
from policygate.runtime.config import RuntimeConfig  # noqa: E402
from policygate.runtime.gate import PolicyGate  # noqa: E402
from policygate.store.audit import verify_chain  # noqa: E402

NOW = "2026-12-15T10:00:00Z"


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="pg-health-")
    results = []

    def check(name, ok, detail=""):
        results.append((name, bool(ok), detail))
        print("%-4s %-34s %s" % ("PASS" if ok else "FAIL", name, detail))

    try:
        cfg = RuntimeConfig(
            db_path=os.path.join(tmp, "pg.db"),
            audit_jsonl=os.path.join(tmp, "audit.jsonl"))
        gate = PolicyGate(cfg)
        # 1) 加载一份预设
        preset = os.path.join(ROOT, "configs", "presets", "coding-agent.json")
        v = gate.load_policy_file(preset)
        check("加载预设", v >= 1, "版本 %d" % v)

        # 2) 审计链路
        ops = Principal("codex", frozenset({"ops", "viewer"}), {}, ("human.alice", "codex"))
        r = gate.build_request(ops, Action.parse("git.read"),
                               Resource("repo", "acme/api"), now=NOW)
        d = gate.check(r)
        check("只读放行", d.effect == "ALLOW", d.effect)

        r2 = gate.build_request(ops, Action.parse("git.push.force"),
                                Resource("repo", "acme/main"), now=NOW)
        d2 = gate.check(r2)
        check("force push 拒绝", d2.effect == "DENY", d2.effect)

        # 3) ASK → 审批 → 放行
        r3 = gate.build_request(ops, Action.parse("repo.delete"),
                                Resource("repo", "acme/api"), now=NOW)
        d3 = gate.check(r3)
        apr = [x.split("=", 1)[1] for x in d3.reasons
               if x.startswith("approval_id=")]
        check("删除需审批", d3.effect == "ASK" and bool(apr),
              apr[0] if apr else "无审批单")
        if apr:
            gate.store.approvals.decide(apr[0], True, "alice", "lgtm")
            d4 = gate.check(r3)
            check("审批后放行", d4.effect == "ALLOW", d4.effect)

        # 4) 统计
        st = gate.stats()
        check("统计有记录", st["total"] >= 4, str(st["total"]))

        # 5) JSONL 链
        gate.close()
        ok, probs = verify_chain(os.path.join(tmp, "audit.jsonl"))
        check("审计链完好", ok, probs[0] if probs else "ok")
    finally:
        try:
            shutil.rmtree(tmp, ignore_errors=True)
        except OSError:
            pass

    failed = [r for r in results if not r[1]]
    print("\n%d/%d 项通过" % (len(results) - len(failed), len(results)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
