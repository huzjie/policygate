"""engine：策略求值，纯内存、确定性、无 IO。"""
from .context import build_env, get_attr, WEEKDAYS
from .ops import evaluate_op
from .matcher import (MatchDetail, match_policy, match_principal,
                      evaluate_conditions, find_matches, explain_matches)
from .evaluator import Evaluator, evaluate_once
from .risk import (DEFAULT_ACTION_RISK, DESTRUCTIVE_FLAGS, classify,
                   describe_risk, risk_of_action, set_overrides, clamp_risk)
from .explain import render_text, summary_line

__all__ = [
    "build_env", "get_attr", "WEEKDAYS", "evaluate_op", "MatchDetail",
    "match_policy", "match_principal", "evaluate_conditions", "find_matches",
    "explain_matches", "Evaluator", "evaluate_once", "DEFAULT_ACTION_RISK",
    "DESTRUCTIVE_FLAGS", "classify", "describe_risk", "risk_of_action",
    "set_overrides", "clamp_risk", "render_text", "summary_line",
]
