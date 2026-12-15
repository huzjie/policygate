"""示例 03：ASK → 人工审批 → 放行 → 一次性消费。

演示审批的完整生命周期：
  1. ASK 不会自动放行，会生成一张待批单（approval_id）
  2. 人工批准后，同一请求（digest 相同）再 check 才放行
  3. 放行即消费，第二次 check 又回到 ASK —— 审批不是「通行证」
  4. 换个请求内容（digest 不同）不能复用审批
"""

from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from policygate.contract.model import (ALLOW, ASK, Action, Principal, Resource)
from policygate.runtime.config import RuntimeConfig
from policygate.runtime.gate import PolicyGate

NOW = "2026-12-15T10:00:00Z"


def main() -> None:
    workdir = tempfile.mkdtemp(prefix="pg_ex03_")
    cfg = RuntimeConfig(db_path=os.path.join(workdir, "pg.db"),
                        audit_jsonl=os.path.join(workdir, "audit.jsonl"))
    with PolicyGate(cfg) as gate:
        gate.load_policy_file(os.path.join("configs", "presets", "coding-agent.json"))
        ops = Principal("codex", frozenset({"ops"}))

        def make(resource):
            return gate.build_request(ops, Action.parse("repo.delete"),
                                      resource, now=NOW)

        # 1) 第一次：ASK
        req = make(Resource("repo", "acme/api"))
        d1 = gate.check(req)
        approval_id = ""
        for r in d1.reasons:
            if r.startswith("待审批单: "):
                approval_id = r.split(": ", 1)[1]
        print("1) 第一次 check      -> %-5s  approval_id=%s" % (d1.effect, approval_id))
        assert d1.effect == ASK and approval_id

        # 2) 批准
        ok = gate.store.approvals.decide(approval_id, True, "alice", "同意删除")
        print("2) 人工批准           -> %s" % ok)
        assert ok

        # 3) 再 check：同一 digest → 放行并消费
        d2 = gate.check(make(Resource("repo", "acme/api")))
        print("3) 审批后 check      -> %-5s" % d2.effect)
        assert d2.effect == ALLOW

        # 4) 再 check：审批已被消费，回到 ASK
        d3 = gate.check(make(Resource("repo", "acme/api")))
        print("4) 消费后 check      -> %-5s（回到待批）" % d3.effect)
        assert d3.effect == ASK

        # 5) 用审批去放行另一个资源：digest 不同，不放行
        req_other = make(Resource("repo", "acme/other"))
        req_other_decision = gate.check(req_other)
        print("5) 换资源 check      -> %-5s（审批不跨请求）"
              % req_other_decision.effect)
        assert req_other_decision.effect == ASK

        print()
        print("审批状态机：PENDING → APPROVED → CONSUMED；换 digest 不复用。")


if __name__ == "__main__":
    main()
