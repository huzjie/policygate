"""评测用例执行器：读 JSON 用例文件，跑求值器，对比期望效果。

用例格式（configs/eval-cases.json）::

    {
      "name": "...",
      "roles": {"ops": ["admin"]},
      "policies": [ {...}, ... ],
      "cases": [
        {"name": "读操作放行",
         "principal": {"pid": "bot", "roles": ["viewer"]},
         "action": "git.read",
         "resource": {"kind": "repo", "rid": "acme/api"},
         "context": {},
         "expect": "ALLOW"}
      ]
    }

为什么用文件驱动的评测而不是只写单测：
单测的句子是「照着实现编的」，用例是把真实业务场景搬进文件——
改策略时不动一行代码就能验证「这个改动会不会误伤哪些场景」。
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from ..contract.model import Policy, Principal, Request, Resource, Action
from ..contract.roles import parse_roles
from ..engine.evaluator import Evaluator

DEFAULT_NOW = "2026-12-15T10:00:00Z"


def run_cases(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    return run_cases_data(data)


def run_cases_data(data: Dict[str, Any]) -> Dict[str, Any]:
    roles = parse_roles(data.get("roles") or {})
    policies = [Policy.from_dict(p) for p in data.get("policies") or []]
    ev = Evaluator(policies, roles, env_vars=data.get("env_vars") or {},
                   version="eval")
    details: List[Dict[str, Any]] = []
    passed = 0
    for i, case in enumerate(data.get("cases") or []):
        name = case.get("name") or "case-%d" % (i + 1)
        try:
            principal = Principal.from_dict(case["principal"])
            action = Action.parse(case["action"])
            res_raw = case["resource"]
            if isinstance(res_raw, str):
                kind, _, rid = res_raw.partition(":")
                resource = Resource(kind, rid)
            else:
                resource = Resource.from_dict(res_raw)
            request = Request(action=action, resource=resource,
                              principal=principal,
                              context=dict(case.get("context") or {}),
                              session=case.get("session", ""),
                              now=case.get("now", DEFAULT_NOW))
            decision = ev.evaluate(request)
            expected = case["expect"]
            ok = decision.effect == expected
            if case.get("expect_forbid"):
                ok = ok and case["expect_forbid"] in decision.matched_forbid
            if case.get("expect_permit"):
                # ASK 场景下命中的是 matched_ask 而不是 matched_permit
                hit = (case["expect_permit"] in decision.matched_permit
                       or case["expect_permit"] in decision.matched_ask)
                ok = ok and hit
            detail = "got %s, want %s" % (decision.effect, expected)
        except Exception as exc:  # noqa: BLE001
            ok = False
            detail = "异常: %s: %s" % (type(exc).__name__, exc)
        if ok:
            passed += 1
        details.append({"name": name, "ok": ok, "detail": detail})
    return {"name": data.get("name", ""), "total": len(details),
            "passed": passed, "ok": passed == len(details),
            "details": details}
