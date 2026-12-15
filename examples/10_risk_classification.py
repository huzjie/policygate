"""示例 10：风险分级 0-4 与参数升级。

  none(0) / read(1) / write(2) / money(3) / destructive(4)

基线由动词词表给出；一旦参数里出现破坏性标记（--force / -f / rm -rf /
--hard / --no-verify / drop / truncate / wipe），风险**直接拉到 4**。
条件里用 context.risk 判断，例如「低风险 shell 放行、高风险走审批」。
"""

from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from policygate.contract.model import Action, Principal, Resource
from policygate.engine.risk import classify, describe_risk, risk_of_action
from policygate.runtime.config import RuntimeConfig
from policygate.runtime.gate import PolicyGate


def main() -> None:
    print("== 动词词表基线 ==")
    for action in ("git.read", "git.list", "git.push", "repo.delete",
                   "shell.exec", "pay.charge"):
        print("  %-14s -> %s (%s)" % (action, risk_of_action(Action.parse(action)),
                                     describe_risk(risk_of_action(Action.parse(action)))))

    print()
    print("== 参数升级：破坏性标记直接拉到 4 ==")
    cases = [
        ("git.push", {}, 2),
        ("git.push", {"args": ["--force"]}, 4),
        ("git.push", {"args": ["-f"]}, 4),
        ("shell.exec", {"command": "rm -rf /"}, 4),
        ("git.reset", {"args": ["--hard"]}, 4),
        ("git.push", {"args": ["--no-verify"]}, 4),
    ]
    for action, params, expect in cases:
        got = classify(Action.parse(action), params)
        flag = "OK " if got == expect else "FAIL"
        print("  %-4s %-10s %-28s -> %d" % (flag, action, params, got))
        assert got == expect

    print()
    print("== 策略里用 context.risk 判断 ==")
    workdir = tempfile.mkdtemp(prefix="pg_ex10_")
    cfg = RuntimeConfig(db_path=os.path.join(workdir, "pg.db"),
                        audit_jsonl=os.path.join(workdir, "audit.jsonl"))
    with PolicyGate(cfg) as gate:
        gate.load_policy_dict({
            "name": "risk-demo",
            "roles": {"ops": []},
            "policies": [
                {"pid": "shell-low", "effect": "permit", "principal": "role:ops",
                 "action": "shell.exec", "resource": "env:**",
                 "conditions": [{"attr": "context.risk", "op": "lte",
                                 "values": [2]}]},
                {"pid": "shell-high-ask", "effect": "ask", "principal": "role:ops",
                 "action": "shell.exec", "resource": "env:**",
                 "conditions": [{"attr": "context.risk", "op": "gt",
                                 "values": [2]}]},
            ],
        })
        ops = Principal("codex", frozenset({"ops"}))

        # 不带参数：基线 risk=2 → permit
        req = gate.build_request(ops, Action.parse("shell.exec"),
                                 Resource("env", "dev"), now="2026-12-15T10:00:00Z")
        d = gate.check(req)
        print("  shell.exec 基线（risk=%s）-> %s" % (req.context.get("risk"), d.effect))
        assert d.effect == "ALLOW" and req.context.get("risk") == 2

        # 带 --force：升到 4 → ask
        req2 = gate.build_request(ops, Action.parse("shell.exec"),
                                  Resource("env", "dev"),
                                  params={"args": ["--force"], "command": "deploy"},
                                  now="2026-12-15T10:00:00Z")
        d2 = gate.check(req2)
        print("  shell.exec --force（risk=%s）-> %s" % (req2.context.get("risk"), d2.effect))
        assert d2.effect == "ASK" and req2.context.get("risk") == 4

        # 带 rm -rf：也是 4 → ask
        req3 = gate.build_request(ops, Action.parse("shell.exec"),
                                  Resource("env", "dev"),
                                  params={"command": "rm -rf /tmp/x"},
                                  now="2026-12-15T10:00:00Z")
        d3 = gate.check(req3)
        print("  shell.exec rm -rf（risk=%s）-> %s" % (req3.context.get("risk"), d3.effect))
        assert d3.effect == "ASK"

        # 调用方可以声明风险值，clamp 只把它夹在 0-4；但声明一个低值
        # 不是「降级」——它只是把「风险由调用方决定」这件事写进请求里。
        # 要防「自己说自己低风险就放行」，应该让策略不信任 context.risk，
        # 或者要求声明值不低于工具基线（由调用方/中间层校验）。
        req4 = gate.build_request(ops, Action.parse("shell.exec"),
                                  Resource("env", "dev"), context={"risk": 3},
                                  now="2026-12-15T10:00:00Z")
        print("  调用方声明 risk=3 -> %s（clamp 后 %s）"
              % (gate.check(req4).effect, req4.context.get("risk")))
        assert req4.context.get("risk") == 3

        # clamp 只负责把越界值拉回 0-4
        req_over = gate.build_request(ops, Action.parse("shell.exec"),
                                      Resource("env", "dev"), context={"risk": 99},
                                      now="2026-12-15T10:00:00Z")
        print("  声明 risk=99 -> clamp 后 %s" % req_over.context.get("risk"))
        assert req_over.context.get("risk") == 4

    print()
    print("风险分级：基线 0-4，参数升级到 4，条件用 context.risk 判断，clamp 把越界值夹回 0-4。")


if __name__ == "__main__":
    main()
