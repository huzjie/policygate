"""示例 09：策略版本化 —— 加载 / 激活 / diff / 回滚 / 重放。

策略是数据，不是代码：
  - 每次 load 产生一个新版本（内容 checksum 与规则顺序无关）
  - activate 决定「现在用哪一版」
  - diff 看两个版本差了什么
  - replay 用当前版本重放历史请求，看影响面
"""

from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from policygate.contract.model import Action, Principal, Resource
from policygate.runtime.config import RuntimeConfig
from policygate.runtime.gate import PolicyGate
from policygate.runtime.replay import replay_one, diff_under_new_policy
from policygate.store import policies as pol

V1 = {
    "name": "v1",
    "roles": {"ops": []},
    "policies": [
        {"pid": "p-push", "effect": "permit", "principal": "role:ops",
         "action": "git.push", "resource": "repo:**"},
    ],
}

V2 = {
    "name": "v2",
    "roles": {"ops": []},
    "policies": [
        {"pid": "p-push", "effect": "permit", "principal": "role:ops",
         "action": "git.push", "resource": "repo:**"},
        {"pid": "f-main", "effect": "forbid", "principal": "**",
         "action": "git.push", "resource": "repo:**", "priority": 20,
         "conditions": [{"attr": "resource.attrs.branch", "op": "in",
                         "values": ["main"]}]},
    ],
}


def main() -> None:
    workdir = tempfile.mkdtemp(prefix="pg_ex09_")
    cfg = RuntimeConfig(db_path=os.path.join(workdir, "pg.db"),
                        audit_jsonl=os.path.join(workdir, "audit.jsonl"))
    with PolicyGate(cfg) as gate:
        ops = Principal("codex", frozenset({"ops"}))

        v1 = gate.load_policy_dict(V1)
        print("加载 v1 -> 版本", v1)
        r_feat = gate.build_request(ops, Action.parse("git.push"),
                                    Resource("repo", "acme/api",
                                             attrs={"branch": "feature/x"}),
                                    now="2026-12-15T10:00:00Z")
        r_main = gate.build_request(ops, Action.parse("git.push"),
                                    Resource("repo", "acme/api",
                                             attrs={"branch": "main"}),
                                    now="2026-12-15T10:00:00Z")
        d1 = gate.check(r_feat)
        d2 = gate.check(r_main)
        print("  v1 下 feature/x:", d1.effect, "| main:", d2.effect)

        v2 = gate.load_policy_dict(V2)
        print("加载 v2 -> 版本", v2)
        print("  v2 下 feature/x:",
              gate.check(gate.build_request(
                  ops, Action.parse("git.push"),
                  Resource("repo", "acme/api", attrs={"branch": "feature/x"}),
                  now="2026-12-15T10:00:00Z")).effect)
        print("  v2 下 main:",
              gate.check(gate.build_request(
                  ops, Action.parse("git.push"),
                  Resource("repo", "acme/api", attrs={"branch": "main"}),
                  now="2026-12-15T10:00:00Z")).effect)

        print()
        print("== 版本列表与 diff ==")
        for row in pol.list_versions(gate.conn):
            print("  v%d  %-10s %d 规则  %s" % (
                row["version"], row["name"], row["policy_count"], row["created_at"][:19]))
        d = pol.diff_versions(gate.conn, v1, v2)
        print("  v1→v2 diff:", d)

        print()
        print("== 回滚到 v1 ==")
        gate.activate_version(v1)
        print("  当前激活版本:", gate.current_version())
        print("  v1 下 main 重放:", gate.check(gate.build_request(
            ops, Action.parse("git.push"),
            Resource("repo", "acme/api", attrs={"branch": "main"}),
            now="2026-12-15T10:00:00Z")).effect)

        # 回到 v2
        gate.activate_version(v2)

        print()
        print("== 用当前版本重放历史请求（replay）==")
        # 找刚才那条被记成 ALLOW 的 main 请求（v1 时执行的）
        row = gate.conn.execute(
            "SELECT request_id FROM decisions WHERE effect = 'ALLOW' "
            "ORDER BY rowid DESC LIMIT 1").fetchone()
        rid = row["request_id"]
        out = replay_one(gate.conn, rid)
        print("  重放 %s -> 原=%s 重放=%s 一致=%s" % (
            rid, out["original"]["effect"], out["replayed"]["effect"],
            out["consistent"]))
        assert out["found"]

        print()
        print("== 新策略影响面 ==")
        impact = diff_under_new_policy(gate.conn, v1, v2)
        print("  v1→v2 下效果变化的请求数:", impact.get("changed", len(impact)) if isinstance(impact, dict) else len(impact))

    print()
    print("策略版本化：加载 / 激活 / diff / 回滚 / 重放 全流程完成。")


if __name__ == "__main__":
    main()
