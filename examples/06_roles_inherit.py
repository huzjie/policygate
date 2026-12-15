"""示例 06：角色继承与环检测。

- 角色可继承：admin 继承 ops，breakglass 继承 admin
- 继承做闭包展开：主体只要有 admin，就同时拥有 ops
- 加载时检测环：a → b → a 直接拒绝（否则闭包会死循环）
"""

from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from policygate.contract.model import Action, Principal, Resource
from policygate.contract.roles import expand, find_cycles
from policygate.runtime.config import RuntimeConfig
from policygate.runtime.gate import PolicyGate

ROLES = {"viewer": [], "ops": [], "admin": ["ops"], "breakglass": ["admin"]}


def main() -> None:
    print("== 闭包展开 ==")
    print("  viewer      ->", sorted(expand(ROLES, frozenset({"viewer"}))))
    print("  admin       ->", sorted(expand(ROLES, frozenset({"admin"}))))
    print("  breakglass  ->", sorted(expand(ROLES, frozenset({"breakglass"}))))
    assert expand(ROLES, frozenset({"admin"})) == frozenset({"admin", "ops"})
    assert "viewer" not in expand(ROLES, frozenset({"admin"}))

    print()
    print("== 环检测 ==")
    cycles = find_cycles({"a": ["b"], "b": ["a"]})
    print("  a->b->a 的环:", cycles)
    assert cycles
    print("  无环图      :", find_cycles(ROLES))
    assert find_cycles(ROLES) == []

    print()
    print("== 继承在求值时的表现 ==")
    workdir = tempfile.mkdtemp(prefix="pg_ex06_")
    cfg = RuntimeConfig(db_path=os.path.join(workdir, "pg.db"),
                        audit_jsonl=os.path.join(workdir, "audit.jsonl"))
    with PolicyGate(cfg) as gate:
        gate.load_policy_dict({
            "name": "role-demo",
            "roles": ROLES,
            "policies": [
                # 只给 viewer 读权限；admin 继承 ops，ops 继承 ops 没有 viewer → 不能被读
                {"pid": "p-viewer-read", "effect": "permit",
                 "principal": "role:viewer", "action": "git.read",
                 "resource": "repo:**"},
                {"pid": "p-ops-push", "effect": "permit",
                 "principal": "role:ops", "action": "git.push",
                 "resource": "repo:**"},
            ],
        })
        for role in ("viewer", "ops", "admin", "breakglass"):
            p = Principal("codex", frozenset({role}))
            read = gate.check(gate.build_request(
                p, Action.parse("git.read"), Resource("repo", "acme/api")))
            push = gate.check(gate.build_request(
                p, Action.parse("git.push"), Resource("repo", "acme/api")))
            print("  %-11s read=%-5s push=%-5s" % (role, read.effect, push.effect))

        # admin 继承 ops → 能 push；但 admin 不继承 viewer → 不能 read
        admin = Principal("codex", frozenset({"admin"}))
        assert gate.check(gate.build_request(
            admin, Action.parse("git.push"), Resource("repo", "acme/api"))).effect == "ALLOW"
        assert gate.check(gate.build_request(
            admin, Action.parse("git.read"), Resource("repo", "acme/api"))).effect == "DENY"

    print()
    print("角色继承按闭包展开，admin ⊇ ops，环在加载时即被拒绝。")


if __name__ == "__main__":
    main()
