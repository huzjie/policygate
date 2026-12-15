"""请求/策略的字段级校验：把错误挡在求值前，别让半截数据进引擎。

`Schema` 描述一类请求「应该有哪些 context 字段、各是什么类型」；
对应 Cedar 的 schema 文件——策略写错字段名时，Cedar 能静态发现，
这里做的是运行时等价物：缺字段/类型不对立刻报 ERROR。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

_TYPES = {
    "string": (str,),
    "int": (int,),
    "float": (int, float),
    "bool": (bool,),
    "list": (list, tuple),
    "any": (object,),
}


@dataclass(frozen=True)
class FieldSpec:
    name: str
    ftype: str = "any"
    required: bool = False
    description: str = ""
    enum: Tuple[Any, ...] = ()

    def check(self, value: Any) -> Optional[str]:
        base = _TYPES.get(self.ftype)
        if base is None:
            return "未知类型 %r" % self.ftype
        if self.ftype == "int" and isinstance(value, bool):
            return "期望 int，拿到 bool"
        if self.ftype != "bool" and isinstance(value, bool) and self.ftype != "any":
            return "期望 %s，拿到 bool" % self.ftype
        if self.ftype == "int" and isinstance(value, float):
            return "期望 int，拿到 float"
        if not isinstance(value, base):
            return "字段 %s 期望 %s，拿到 %s" % (
                self.name, self.ftype, type(value).__name__)
        if self.enum and value not in self.enum:
            return "字段 %s 取值 %r 不在枚举 %r 内" % (
                self.name, value, self.enum)
        return None


@dataclass(frozen=True)
class ContextSchema:
    """一组 context 字段的约束。"""

    name: str
    fields: Tuple[FieldSpec, ...] = ()
    allow_extra: bool = True

    def validate(self, context: Dict[str, Any]) -> List[str]:
        errors: List[str] = []
        known = {f.name for f in self.fields}
        for spec in self.fields:
            if spec.name not in context:
                if spec.required:
                    errors.append("缺少必填字段 context.%s" % spec.name)
                continue
            err = spec.check(context[spec.name])
            if err:
                errors.append(err)
            if spec.name == "risk" and isinstance(context["risk"], int) \
                    and not isinstance(context["risk"], bool) \
                    and not 0 <= context["risk"] <= 4:
                errors.append("context.risk 超出范围 0-4: %r" % context["risk"])
        if not self.allow_extra:
            for k in context:
                if k not in known:
                    errors.append("未知字段 context.%s" % k)
        return errors


def default_agent_schema() -> ContextSchema:
    """通用 agent 工具上下文：这几个字段几乎每个策略都要用。"""
    return ContextSchema(
        name="agent-tool",
        fields=(
            FieldSpec("risk", "int", required=False,
                      description="调用方声明或归一化后的风险等级 0-4"),
            FieldSpec("ticket", "string",
                      description="关联工单号，SOD 常用的审批凭据"),
            FieldSpec("approved_by", "list",
                      description="已审批人列表"),
            FieldSpec("amount", "float",
                      description="涉及金额（仅记录/联查用）"),
            FieldSpec("env", "string", enum=("dev", "staging", "prod", "test")),
        ),
        allow_extra=True,
    )


def validate_request_context(request: Any,
                             schema: Optional[ContextSchema] = None
                             ) -> List[str]:
    errors: List[str] = []
    if schema is None:
        return errors
    for e in schema.validate(dict(request.context)):
        errors.append(e)
    if request.context.get("risk") is not None:
        risk = request.context["risk"]
        if isinstance(risk, bool) or not isinstance(risk, int):
            errors.append("context.risk 必须是整数")
        elif not 0 <= risk <= 4:
            errors.append("context.risk 超出范围 0-4: %r" % risk)
    return errors
