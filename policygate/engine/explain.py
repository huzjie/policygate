"""决策解释：把一次评估渲染成人类可读的报告。

审计要求：每个决策都能回答「为什么放行 / 为什么拒绝」。
所以 explain 输出里必须列出：
- 命中的规则（按优先级排）
- 每条规则的三段是否匹配、每个条件的真值
- 没命中的「差在哪」（只列候选：三段匹配但条件没过）
"""

from __future__ import annotations

from typing import Any, Dict, List

def render_text(report: Dict[str, Any], max_rules: int = 12) -> str:
    d = report["decision"]
    lines: List[str] = []
    lines.append("决策: %s   请求: %s" % (d["effect"], d["request_id"]))
    if d.get("policy_version"):
        lines.append("策略版本: %s" % d["policy_version"])
    if report.get("effective_roles"):
        lines.append("有效角色: %s" % ", ".join(report["effective_roles"]))
    reasons = d.get("reasons") or []
    if reasons:
        lines.append("理由:")
        for r in reasons:
            lines.append("  - %s" % r)
    lines.append("")
    lines.append("规则评估:")
    rules = report.get("rules") or []
    shown = [r for r in rules if r.get("matched")]
    near = [r for r in rules
            if not r.get("matched")
            and (r.get("principal_ok") or r.get("action_ok")
                 or r.get("resource_ok"))]
    for r in shown[:max_rules]:
        lines.append("  [命中] %-8s %s" % (r["effect"], r["pid"]))
        for c in r.get("conditions", []):
            lines.append("         %s %s %s -> %s" % (
                c["attr"], c["op"], c["values"], "✓" if c["ok"] else "✗"))
    if not shown:
        lines.append("  (无任何规则命中)")
    if near:
        lines.append("")
        lines.append("三段匹配但条件未过（最接近的候选）:")
        for r in near[:max_rules]:
            failed = [c for c in r.get("conditions", []) if not c["ok"]]
            if failed:
                lines.append("  [%s] %s 未过: %s %s %s" % (
                    r["effect"], r["pid"], failed[0]["attr"],
                    failed[0]["op"], failed[0]["values"]))
            else:
                lines.append("  [%s] %s 三段未全匹配" % (r["effect"], r["pid"]))
    return "\n".join(lines)


def summary_line(report: Dict[str, Any]) -> str:
    d = report["decision"]
    hit = d.get("matched_forbid") or d.get("matched_permit") or d.get("matched_ask") or []
    return "%s %s%s" % (d["effect"], d["request_id"],
                        (" by " + ",".join(hit[:2])) if hit else "")
