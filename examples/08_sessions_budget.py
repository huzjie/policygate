"""示例 08：会话 TTL / 吊销，以及预算（max_calls）。

会话是「同一串工具调用」的容器：
- 会话不存在 / 过期 / 被吊销 → DENY（reason 标明会话约束）
- 会话预算：max_calls 用完就拒绝
- 只有 ALLOW 才扣次数（DENY 不扣）
"""

from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from policygate.contract.model import (ALLOW, DENY, Action, Principal, Resource)
from policygate.runtime.config import RuntimeConfig
from policygate.runtime.gate import PolicyGate


def main() -> None:
    workdir = tempfile.mkdtemp(prefix="pg_ex08_")
    cfg = RuntimeConfig(db_path=os.path.join(workdir, "pg.db"),
                        audit_jsonl=os.path.join(workdir, "audit.jsonl"))
    with PolicyGate(cfg) as gate:
        gate.load_policy_file(os.path.join("configs", "presets", "coding-agent.json"))

        # 开会话：max_calls = 3
        gate.store.sessions.open("codex-sess-1", "codex", ttl_seconds=600,
                                 budget={"max_calls": 3})
        sess = gate.store.sessions.get("codex-sess-1")
        print("会话已开：%s budget=%s" % (sess["session_id"], sess["budget"]))

        ops = Principal("codex", frozenset({"ops", "viewer"}))

        def call(tag, action, resource):
            req = gate.build_request(ops, Action.parse(action), resource,
                                     session="codex-sess-1")
            d = gate.check(req)
            print("  %-12s -> %-5s  %s" % (tag, d.effect, d.reasons[:1] or ("",)))
            return d

        # 前 2 次 ALLOW 扣预算
        assert call("read-1", "git.read", Resource("repo", "acme/api")).effect == ALLOW
        assert call("read-2", "git.read", Resource("repo", "acme/api")).effect == ALLOW
        # 被 DENY 的不扣预算
        assert call("push-main", "git.push",
                    Resource("repo", "acme/api",
                             attrs={"branch": "main"})).effect == DENY
        assert call("read-3", "git.read", Resource("repo", "acme/api")).effect == ALLOW

        # 第 4 次：calls_used 已到 max_calls=3 → 会话约束拒绝
        d = call("read-4", "git.read", Resource("repo", "acme/api"))
        assert d.effect == DENY
        assert any("会话" in r for r in d.reasons)

        # 吊销后立刻不可用
        gate.store.sessions.revoke("codex-sess-1")
        d2 = call("revoked", "git.read", Resource("repo", "acme/api"))
        assert d2.effect == DENY and any("吊销" in r for r in d2.reasons)

        # 不存在的会话 → DENY
        d3 = gate.check(gate.build_request(
            ops, Action.parse("git.read"), Resource("repo", "acme/api"),
            session="no-such-session"))
        print("  %-12s -> %-5s  %s" % ("no-session", d3.effect, d3.reasons[:1]))
        assert d3.effect == DENY

        # 过期会话：TTL=1 秒，等它过期
        gate.store.sessions.open("codex-sess-expire", "codex", ttl_seconds=1)
        import time
        time.sleep(1.2)
        d4 = gate.check(gate.build_request(
            ops, Action.parse("git.read"), Resource("repo", "acme/api"),
            session="codex-sess-expire"))
        print("  %-12s -> %-5s  %s" % ("expired", d4.effect, d4.reasons[:1]))
        assert d4.effect == DENY and any("过期" in r for r in d4.reasons)

    print()
    print("会话 TTL / 吊销 / 次数预算全部生效，且只有 ALLOW 扣预算。")


if __name__ == "__main__":
    main()
