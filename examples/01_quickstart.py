"""示例 01：十行跑起来。

最小闭环：初始化 → 加载一份预设 → 对一次工具调用求值 → 看解释。
输出的重点是「为什么放行 / 为什么拒绝」——每条决策都能追到命中规则。
"""

from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from policygate.contract.model import Action, Principal, Resource
from policygate.runtime.config import RuntimeConfig
from policygate.runtime.gate import PolicyGate


def main() -> None:
    workdir = tempfile.mkdtemp(prefix="pg_ex01_")
    cfg = RuntimeConfig(db_path=os.path.join(workdir, "pg.db"),
                        audit_jsonl=os.path.join(workdir, "audit.jsonl"))
    with PolicyGate(cfg) as gate:
        version = gate.load_policy_file(
            os.path.join("configs", "presets", "coding-agent.json"))
        print("策略版本：%d" % version)

        ops = Principal("codex", frozenset({"ops", "viewer"}))
        cases = [
            ("读仓库", Action.parse("git.read"), Resource("repo", "acme/api"), {}),
            ("push 特性分支", Action.parse("git.push"),
             Resource("repo", "acme/api", attrs={"branch": "feature/x"}), {}),
            ("push main", Action.parse("git.push"),
             Resource("repo", "acme/api", attrs={"branch": "main"}), {}),
            ("force push", Action.parse("git.push.force"),
             Resource("repo", "acme/api"), {}),
            ("删仓库", Action.parse("repo.delete"), Resource("repo", "acme/api"), {}),
        ]
        for label, action, resource, ctx in cases:
            req = gate.build_request(ops, action, resource, context=ctx,
                                     now="2026-12-15T10:00:00Z")
            d = gate.check(req)
            hit = (d.matched_forbid or d.matched_permit or d.matched_ask or ("-",))
            print("  %-16s %-5s  %s" % (label, d.effect, d.explanation()[:60]))

        print()
        print("—— 解释一条被拒绝的请求 ——")
        report = gate._get_evaluator().explain(
            gate.build_request(ops, Action.parse("git.push"),
                               Resource("repo", "acme/api",
                                        attrs={"branch": "main"}),
                               now="2026-12-15T10:00:00Z"))
        print(report["decision"]["effect"], "| 命中:", report["decision"]["matched_forbid"])


if __name__ == "__main__":
    main()
