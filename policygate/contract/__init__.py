"""contract：纯数据结构与纯函数，零 IO。"""
from .model import (ALLOW, ASK, DENY, ERROR, DECISIONS, RISK_NAMES, RISK_NONE,
                    RISK_READ, RISK_WRITE, RISK_MONEY, RISK_DESTRUCTIVE,
                    US, Action, Condition, Decision, OPS, Policy, Principal,
                    Request, Resource, canonical_json, normalize_text,
                    parse_iso, sha256_hex, stable_hash_uint32, utc_now_iso)
from . import glob_match
from .verdict import (combine, conflicts, coerce_fail_closed,
                      decision_fingerprint, describe, effect_of, is_deny,
                      shadowed_policies, sort_policies)

__all__ = [
    "ALLOW", "ASK", "DENY", "ERROR", "DECISIONS", "RISK_NAMES", "RISK_NONE",
    "RISK_READ", "RISK_WRITE", "RISK_MONEY", "RISK_DESTRUCTIVE", "US",
    "Action", "Condition", "Decision", "OPS", "Policy", "Principal",
    "Request", "Resource", "canonical_json", "normalize_text", "parse_iso",
    "sha256_hex", "stable_hash_uint32", "utc_now_iso", "glob_match",
    "combine", "conflicts", "coerce_fail_closed", "decision_fingerprint",
    "describe", "effect_of", "is_deny", "shadowed_policies", "sort_policies",
]
