"""示例 02：四值决策的组合语义。

ALLOW / ASK / DENY / ERROR 各有各的来历：

- ALLOW  有 permit 命中且没有 forbid
- DENY   有 forbid 命中，或什么规则都没命中（默认拒绝）
- ASK    没有 forbid，有 ask 命中
- ERROR  求值抛异常 → fail-closed（策略坏了，单独一位）

注意：`action: "data.write"` 与 `action: "data.*"` 是两回事。
`*` 只占一段，所以 `data.*` 覆盖 `data.write`，但不覆盖 `data.write.x`。
"""

from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from policygate.contract.model import (ALLOW, ASK, DENY, ERROR, Action,
                                       Principal, Resource)
from policygate.engine.evaluator import Evaluator
from policygate.runtime.config import RuntimeConfig
from policygate.runtime.gate import PolicyGate

BUNDLE = {
    "name": "four-effects",
    "roles": {"dev": []},
    "policies": [
        {"pid": "p-read", "effect": "permit", "principal": "role:dev",
         "action": "data.read", "resource": "db:**"},
        {"pid": "p-write", "effect": "permit", "principal": "role:dev",
         "action": "data.write", "resource": "db:**",
         "conditions": [{"attr": "resource.attrs.table", "op": "ne",
                         "values": ["audit_log"]}]},
        {"pid": "f-audit", "effect": "forbid", "principal": "**",
         "action": "data.*", "resource": "db:**", "priority": 30,
         "conditions": [{"attr": "resource.attrs.table", "op": "in",
                         "values": ["audit_log"]}]},
        {"pid": "a-drop", "effect": "ask", "principal": "role:dev",
         "action": "data.drop", "resource": "db:**", "priority": 10},
    ],
}


def main() -> None:
    workdir = tempfile.mkdtemp(prefix="pg_ex02_")
    cfg = RuntimeConfig(db_path=os.path.join(workdir, "pg.db"),
                        audit_jsonl=os.path.join(workdir, "audit.jsonl"))
    with PolicyGate(cfg) as gate:
        gate.load_policy_dict(BUNDLE)
        dev = Principal("alice", frozenset({"dev"}))

        def run(label, action, resource, ctx=None):
            d = gate.check(gate.build_request(
                dev, Action.parse(action), resource, context=ctx or {},
                now="2026-12-15T10:00:00Z"))
            print("  %-26s -> %-5s  %s" % (label, d.effect,
                                           d.reasons[:1] or ("",)))
            return d.effect

        got = {}
        got["read"] = run("读普通表", "data.read", Resource("db", "app"))
        got["write"] = run("写普通表", "data.write", Resource("db", "app"))
        got["forbid"] = run("写审计表（forbid 命中）", "data.write",
                            Resource("db", "audit_log",
                                     attrs={"table": "audit_log"}))
        got["missing"] = run("没规则（默认拒绝）", "data.delete",
                             Resource("db", "app"))
        got["ask"] = run("drop 表（ask）", "data.drop",
                         Resource("db", "app"))

        assert got["read"] == ALLOW
        assert got["write"] == ALLOW
        assert got["forbid"] == DENY
        assert got["missing"] == DENY
        assert got["ask"] == ASK

        # 条件属性根本不存在时：否定运算符在空候选上为真 → 照常放行；
        # 而求值器自身出错（异常）才落到 ERROR（fail-closed）。
        print()
        print("—— 求值器异常 → ERROR（fail-closed）——")

        class Boom(Evaluator):
            def _evaluate(self, request):
                raise RuntimeError("模拟策略求值器异常")

        ev = Boom([], version="1")
        d = ev.evaluate(gate.build_request(dev, Action.parse("data.read"),
                                           Resource("db", "app")))
        print("  effect=%s  fail_closed=%s  %s"
              % (d.effect, d.fail_closed, d.reasons))
        assert d.effect == ERROR and d.fail_closed

        print()
        print("四值全部复核通过（forbid > ask > permit > 默认拒绝）")


if __name__ == "__main__":
    main()
