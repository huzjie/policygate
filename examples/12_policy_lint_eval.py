"""示例 12：策略 lint 与评测 —— 把「看得出会出问题」的策略提前拦下来。

- `validate_policies`：硬错误（重复 pid、`**` 不独占一段、`permit ** ** **`）
- `lint_warnings`：软警告（conflict 冲突、shadowed 被遮蔽、permit 过宽）
- `run_cases_data`：用一份「请求 → 期望效果」的用例表跑回归
"""

from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from policygate.contract.model import Policy, Condition
from policygate.contract.validate import validate_policies, lint_warnings
from policygate.evals.cases import run_cases_data

GOOD = {
    "name": "lint-demo",
    "roles": {"viewer": [], "ops": []},
    "policies": [
        {"pid": "p-read", "effect": "permit", "principal": "role:viewer",
         "action": "git.read", "resource": "repo:**"},
        {"pid": "p-push", "effect": "permit", "principal": "role:ops",
         "action": "git.push", "resource": "repo:**",
         "conditions": [{"attr": "resource.attrs.branch", "op": "ne",
                         "values": ["main"]}]},
        {"pid": "f-main", "effect": "forbid", "principal": "**",
         "action": "git.push", "resource": "repo:**", "priority": 20,
         "conditions": [{"attr": "resource.attrs.branch", "op": "in",
                         "values": ["main"]}]},
    ],
    "cases": [
        {"name": "viewer 可读",
         "principal": {"pid": "bot", "roles": ["viewer"]},
         "action": "git.read", "resource": {"kind": "repo", "rid": "acme/api"},
         "expect": "ALLOW"},
        {"name": "ops 推特性分支",
         "principal": {"pid": "codex", "roles": ["ops"]},
         "action": "git.push",
         "resource": {"kind": "repo", "rid": "acme/api",
                      "attrs": {"branch": "feature/x"}},
         "expect": "ALLOW"},
        {"name": "ops 推 main 被 forbid",
         "principal": {"pid": "codex", "roles": ["ops"]},
         "action": "git.push",
         "resource": {"kind": "repo", "rid": "acme/api",
                      "attrs": {"branch": "main"}},
         "expect": "DENY", "expect_forbid": "f-main"},
    ],
}

BAD = {
    "name": "bad-demo",
    "roles": {},
    "policies": [
        # ** 混在段内（a**b）—— 硬错误
        {"pid": "p-bad-glob", "effect": "permit", "principal": "role:x",
         "action": "git.a**b.push", "resource": "repo:**"},
        # 万能 permit —— 硬错误
        {"pid": "p-everything", "effect": "permit", "principal": "**",
         "action": "**", "resource": "**"},
        # 重复 pid
        {"pid": "p-dup", "effect": "permit", "principal": "**",
         "action": "a.b", "resource": "**"},
        {"pid": "p-dup", "effect": "forbid", "principal": "**",
         "action": "a.b", "resource": "**"},
    ],
}


def main() -> None:
    print("== 好策略：validate 通过，lint 无警告 ==")
    from policygate.store.jsonfmt import parse_bundle
    name, desc, roles, policies = parse_bundle(GOOD)
    errs = validate_policies(policies)
    warns = lint_warnings(policies)
    print("  errors:", errs or "无")
    print("  warnings:", warns or "无")
    assert not errs

    print()
    print("== 坏策略：硬错误必须被拦下 ==")
    _n, _d, _r, bad_policies = parse_bundle(BAD)
    errs = validate_policies(bad_policies)
    for e in errs:
        print("  ERROR", e)
    assert any("**" in e for e in errs)
    assert any("pid" in e.lower() for e in errs)

    print()
    print("== 构造一条「被遮蔽」的 permit，看看 lint 能不能指向它 ==")
    shadowed = [
        Policy("f-all", "forbid", "**", "git.push", "repo:**",
               conditions=(Condition("resource.attrs.branch", "in",
                                     ("main",)),), priority=10),
        Policy("p-dead", "permit", "**", "git.push", "repo:**",
               conditions=(Condition("resource.attrs.branch", "in",
                                     ("main",)),)),
    ]
    warns2 = lint_warnings(shadowed)
    print("  warnings:", warns2 or "无")
    assert any("p-dead" in w for w in warns2)

    print()
    print("== 评测用例：请求 → 期望效果 ==")
    report = run_cases_data(GOOD)
    total = report.get("total", 0)
    passed = report.get("passed", 0)
    print("  %d/%d 通过" % (passed, total))
    for r in report.get("results", []):
        print("  %-4s %s" % ("OK" if r.get("ok") else "FAIL", r.get("name")))
    assert total == 3 and passed == 3

    print()
    print("lint 与评测：硬错误 / 软警告 / 回归用例 三层守卫齐了。")


if __name__ == "__main__":
    main()
