"""策略文件的 JSON 读写。

为什么配置用 JSON 而不是 YAML：零依赖是硬约束，标准库只有 json。
JSON 不能写注释，所以把说明放进字段（description / note / tags）——
这些说明程序也能读，`--explain` 直接展示「为什么要这一条」。

文件格式::

    {
      "name": "coding-agent",
      "description": "...",
      "roles": {"ops": ["admin"], "admin": []},
      "policies": [ {policy}, ... ]
    }

也支持最简形式：顶层直接是列表 ``[ {policy}, ... ]``。
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Tuple

from ..contract.model import Policy
from ..contract.roles import parse_roles, validate as validate_roles
from ..contract.validate import lint_warnings, validate_policies


class PolicyFileError(ValueError):
    """策略文件结构错误。"""


def read_raw(path: str) -> Any:
    if not os.path.exists(path):
        raise PolicyFileError("策略文件不存在: %s" % path)
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    if not text.strip():
        raise PolicyFileError("策略文件为空: %s" % path)
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise PolicyFileError("JSON 解析失败 %s:%d:%d %s"
                              % (path, exc.lineno, exc.colno, exc.msg)) from exc


def parse_bundle(data: Any) -> Tuple[str, str, Dict[str, frozenset], List[Policy]]:
    """返回 (name, description, roles, policies)。"""
    if isinstance(data, list):
        name, desc, roles_raw, raw_policies = "unnamed", "", {}, data
    elif isinstance(data, dict):
        name = str(data.get("name") or "unnamed")
        desc = str(data.get("description") or "")
        roles_raw = data.get("roles") or {}
        raw_policies = data.get("policies")
        if not isinstance(raw_policies, list):
            raise PolicyFileError("policies 必须是数组")
    else:
        raise PolicyFileError("策略文件顶层必须是对象或数组")

    policies: List[Policy] = []
    for i, item in enumerate(raw_policies):
        if not isinstance(item, dict):
            raise PolicyFileError("第 %d 条策略不是对象" % (i + 1))
        missing = [k for k in ("pid", "effect", "principal", "action",
                               "resource") if k not in item]
        if missing:
            raise PolicyFileError("第 %d 条策略缺少字段: %s"
                                  % (i + 1, ", ".join(missing)))
        try:
            policies.append(Policy.from_dict(item))
        except (ValueError, TypeError) as exc:
            raise PolicyFileError("第 %d 条策略无效: %s" % (i + 1, exc)) from exc

    roles = parse_roles(roles_raw)
    role_errs = validate_roles(roles)
    if role_errs:
        raise PolicyFileError("角色定义错误: " + "; ".join(role_errs))
    return name, desc, roles, policies


def load_bundle(path: str) -> Dict[str, Any]:
    """加载 + 校验 + lint。返回字典，errors 非空表示不能加载。"""
    data = read_raw(path)
    name, desc, roles, policies = parse_bundle(data)
    errors = validate_policies(policies)
    warnings = lint_warnings(policies)
    return {"name": name, "description": desc, "roles": roles,
            "policies": policies, "errors": errors, "warnings": warnings,
            "path": path}


def dump_bundle(name: str, description: str, roles: Dict[str, Any],
                policies: List[Policy]) -> str:
    payload = {
        "name": name,
        "description": description,
        "roles": {k: sorted(v) for k, v in sorted(roles.items())},
        "policies": [p.to_dict() for p in policies],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
