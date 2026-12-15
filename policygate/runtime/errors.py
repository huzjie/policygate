"""运行时异常层级。"""

from __future__ import annotations


class PolicyGateError(Exception):
    """所有运行时错误的基类。"""


class ConfigurationError(PolicyGateError):
    """配置/环境错误（缺文件、字段非法）。"""


class UnknownPolicyError(PolicyGateError):
    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


class ToolDeniedError(PolicyGateError):
    """被策略拒绝时由 execute() 抛出。"""

    def __init__(self, decision, tool: str = "") -> None:
        self.decision = decision
        self.tool = tool
        super().__init__("工具调用被拒绝: %s (%s)"
                         % (tool or "?", decision.explanation()))


class ApprovalRequiredError(PolicyGateError):
    """需要人工审批时抛出，带 approval_id。"""

    def __init__(self, approval_id: str, decision=None) -> None:
        self.approval_id = approval_id
        self.decision = decision
        super().__init__("需要人工审批: %s" % approval_id)


class ToolExecutionError(PolicyGateError):
    """工具执行时抛出的异常（gate 原样透传）。"""
