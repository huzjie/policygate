"""运行时配置：从 JSON 读，带默认值与校验。

为什么配置是 JSON：零依赖（标准库只有 json）+ 配置本身可被程序读
（--explain 可以把生效配置打出来）。需要说明的字段就是数据的一部分。

三级优先级：显式参数 > 配置文件 > 默认值。**任何字段都必须真的被用到**——
「字段加了不读」是最阴的 bug：改配置什么也不发生还不报错。
"""

from __future__ import annotations

import copy
import json
import os
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

DEFAULTS: Dict[str, Any] = {
    "db_path": "data/policygate.db",
    "audit_jsonl": "",
    "policy_file": "",
    "env": "prod",
    "fail_closed": True,
    "on_error": "DENY",
    "log_level": "INFO",
    "approval_ttl_seconds": 3600,
    "session_ttl_seconds": 1800,
    "tool_risk_overrides": {},
    "env_vars": {},
    "enforce_session": True,
    "enforce_budget": True,
    "enforce_approval": True,
    "dry_run": False,
    "notes": [],
}


class ConfigError(ValueError):
    pass


_BOOL_FIELDS = ("fail_closed", "enforce_session", "enforce_budget",
                "enforce_approval", "dry_run")
_INT_FIELDS = ("approval_ttl_seconds", "session_ttl_seconds")
_STR_FIELDS = ("db_path", "audit_jsonl", "policy_file", "env", "on_error",
               "log_level")


@dataclass
class RuntimeConfig:
    db_path: str = DEFAULTS["db_path"]
    audit_jsonl: str = DEFAULTS["audit_jsonl"]
    policy_file: str = DEFAULTS["policy_file"]
    env: str = DEFAULTS["env"]
    fail_closed: bool = True
    on_error: str = "DENY"
    log_level: str = "INFO"
    approval_ttl_seconds: int = 3600
    session_ttl_seconds: int = 1800
    tool_risk_overrides: Dict[str, int] = field(default_factory=dict)
    env_vars: Dict[str, Any] = field(default_factory=dict)
    enforce_session: bool = True
    enforce_budget: bool = True
    enforce_approval: bool = True
    dry_run: bool = False
    notes: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RuntimeConfig":
        cfg = cls()
        unknown = set(data) - set(DEFAULTS) - {"version", "name", "description"}
        if unknown:
            raise ConfigError("未知配置字段: %s" % ", ".join(sorted(unknown)))
        for key, value in data.items():
            if key not in DEFAULTS:
                continue
            setattr(cfg, key, value)
        cfg.validate()
        return cfg

    def validate(self) -> None:
        for name in _BOOL_FIELDS:
            if not isinstance(getattr(self, name), bool):
                raise ConfigError("%s 必须是 bool" % name)
        for name in _INT_FIELDS:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ConfigError("%s 必须是正整数" % name)
        for name in _STR_FIELDS:
            if not isinstance(getattr(self, name), str):
                raise ConfigError("%s 必须是字符串" % name)
        if self.on_error not in ("DENY", "ASK", "ERROR"):
            raise ConfigError("on_error 只能是 DENY/ASK/ERROR")
        if self.log_level not in ("DEBUG", "INFO", "WARN", "ERROR"):
            raise ConfigError("log_level 非法: %s" % self.log_level)
        for k, v in self.tool_risk_overrides.items():
            if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 4:
                raise ConfigError("tool_risk_overrides.%s 必须在 0-4" % k)
        if not isinstance(self.env_vars, dict):
            raise ConfigError("env_vars 必须是对象")
        if not isinstance(self.notes, list):
            raise ConfigError("notes 必须是数组")

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def copy(self, **changes: Any) -> "RuntimeConfig":
        data = self.to_dict()
        data.update(changes)
        return RuntimeConfig.from_dict(data)


def load_config(path: Optional[str]) -> RuntimeConfig:
    """没有 path → 默认配置。有 path → 读 JSON 合并默认值。"""
    if not path:
        return RuntimeConfig()
    if not os.path.exists(path):
        raise ConfigError("配置文件不存在: %s" % path)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except json.JSONDecodeError as exc:
        raise ConfigError("配置 JSON 解析失败 %s:%d:%d %s"
                          % (path, exc.lineno, exc.colno, exc.msg)) from exc
    if not isinstance(data, dict):
        raise ConfigError("配置顶层必须是对象")
    return RuntimeConfig.from_dict(data)


def save_config(cfg: RuntimeConfig, path: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(cfg.to_dict(), fh, ensure_ascii=False, indent=2,
                  sort_keys=True)
        fh.write("\n")


def default_config_dict() -> Dict[str, Any]:
    return copy.deepcopy(DEFAULTS)
