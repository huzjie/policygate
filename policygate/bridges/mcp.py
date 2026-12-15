"""MCP 桥接：把 PolicyGate 暴露成一组 MCP 工具（JSON-RPC over stdio）。

暴露的工具（MCP 协议里的 tools/list + tools/call）：
- policygate.check   对一次工具调用做授权决策，返回结构化 decision
- policygate.explain 返回逐条规则的解释报告
- policygate.stats   决策统计
- policygate.version 当前策略版本

为什么不把「被授权的工具」本身代理进来：本桥接是**决策点**，
上游 agent 框架拿着 decision 决定是否真的执行。这样这个进程不需要
任何文件/网络权限，部署面最小。

stdio 传输：每行一条 JSON-RPC 消息（换行分隔），与 MCP stdio 规范一致。
错误约定：任何异常都转成 jsonrpc error 响应，绝不打印 traceback 到 stdout
（stdout 被协议占用，打到 stderr 才是日志）。
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, Iterable, Optional, TextIO

from ..contract.model import ALLOW, Decision, Request, utc_now_iso
from ..engine.explain import render_text
from ..runtime.gate import PolicyGate
from .protocol import (APPROVAL_REQUIRED, INTERNAL_ERROR, INVALID_PARAMS,
                       INVALID_REQUEST, METHOD_NOT_FOUND, PARSE_ERROR,
                       POLICY_DENIED, TranslationError, err_response,
                       ok_response, to_request)

SERVER_NAME = "policygate"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2025-06-18"

TOOLS = [
    {
        "name": "policygate.check",
        "description": "对一次工具调用求值授权决策（不执行工具）。"
                       "返回 ALLOW/DENY/ASK/ERROR 与命中的规则。",
        "inputSchema": {
            "type": "object",
            "required": ["principal", "action", "resource"],
            "properties": {
                "principal": {"type": "object"},
                "action": {"type": "string"},
                "resource": {"oneOf": [{"type": "string"},
                                       {"type": "object"}]},
                "context": {"type": "object"},
                "session": {"type": "string"},
                "params": {"type": "object"},
            },
        },
    },
    {
        "name": "policygate.explain",
        "description": "返回每条规则对这次请求的匹配详情（为什么放行/拒绝）。",
        "inputSchema": {
            "type": "object",
            "required": ["principal", "action", "resource"],
            "properties": {"principal": {"type": "object"},
                           "action": {"type": "string"},
                           "resource": {"type": "object"},
                           "context": {"type": "object"},
                           "session": {"type": "string"}},
        },
    },
    {
        "name": "policygate.stats",
        "description": "返回决策统计（按效果分组、被 forbid 命中最多的规则）。",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "policygate.version",
        "description": "返回当前激活的策略版本号。",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


class McpServer:
    def __init__(self, gate: PolicyGate, cwd: str = "") -> None:
        self.gate = gate
        self.cwd = cwd
        self.initialized = False

    # ---- 工具实现 ----
    def _tool_check(self, args: Dict[str, Any]) -> Dict[str, Any]:
        request = to_request({k: v for k, v in args.items() if k != "params"},
                             now=utc_now_iso())
        if args.get("params") is not None and "risk" not in request.context:
            from ..engine.risk import classify
            rid = classify(request.action, args.get("params"))
            ctx = dict(request.context)
            ctx["risk"] = rid
            request = Request(request.action, request.resource,
                              request.principal, ctx, request.session,
                              request.request_id, request.now,
                              request.attempt)
        decision = self.gate.check(request)
        return {"decision": decision.to_dict(),
                "allowed": decision.allowed,
                "explanation": decision.explanation()}

    def _tool_explain(self, args: Dict[str, Any]) -> Dict[str, Any]:
        request = to_request({k: v for k, v in args.items() if k != "params"},
                             now=utc_now_iso())
        report = self.gate._get_evaluator().explain(request)
        report["rendered"] = render_text(report)
        return report

    def _tool_stats(self, args: Dict[str, Any]) -> Dict[str, Any]:
        return self.gate.stats()

    def _tool_version(self, args: Dict[str, Any]) -> Dict[str, Any]:
        return {"version": self.gate.current_version()}

    _TOOL_FNS = {
        "policygate.check": "_tool_check",
        "policygate.explain": "_tool_explain",
        "policygate.stats": "_tool_stats",
        "policygate.version": "_tool_version",
    }

    # ---- 请求分发 ----
    def handle(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            msg_id = msg.get("id") if isinstance(msg, dict) else None
            return err_response(msg_id, INVALID_REQUEST, "不是 JSON-RPC 2.0 消息")
        method = msg.get("method")
        params = msg.get("params")
        if "id" not in msg:
            # notification（例如 notifications/initialized）：无响应
            return None
        msg_id = msg.get("id")
        try:
            if method == "initialize":
                return ok_response(msg_id, {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME,
                                   "version": SERVER_VERSION}})
            if method == "ping":
                return ok_response(msg_id, {})
            if method == "tools/list":
                return ok_response(msg_id, {"tools": TOOLS})
            if method == "tools/call":
                if not isinstance(params, dict):
                    return err_response(msg_id, INVALID_PARAMS, "params 必须是对象")
                name = params.get("name")
                fn_name = self._TOOL_FNS.get(str(name))
                if fn_name is None:
                    return err_response(msg_id, INVALID_PARAMS,
                                        "未知工具: %s" % name)
                args = params.get("arguments") or {}
                if not isinstance(args, dict):
                    return err_response(msg_id, INVALID_PARAMS,
                                        "arguments 必须是对象")
                try:
                    result = getattr(self, fn_name)(args)
                except TranslationError as exc:
                    return err_response(msg_id, INVALID_PARAMS, str(exc))
                return ok_response(msg_id, {
                    "content": [{"type": "text",
                                 "text": json.dumps(result, ensure_ascii=False,
                                                    indent=2)}],
                    "isError": False,
                    "structuredContent": result})
            return err_response(msg_id, METHOD_NOT_FOUND,
                                "未知方法: %s" % method)
        except Exception as exc:  # noqa: BLE001 —— 协议层兜底
            print("[policygate-mcp] 内部错误: %r" % exc, file=sys.stderr)
            return err_response(msg_id, INTERNAL_ERROR,
                                "内部错误: %s" % type(exc).__name__)

    def handle_line(self, line: str) -> Optional[str]:
        line = line.strip()
        if not line:
            return None
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            return json.dumps(err_response(None, PARSE_ERROR, "JSON 解析失败"))
        resp = self.handle(msg)
        if resp is None:
            return None
        return json.dumps(resp, ensure_ascii=False)

    def serve(self, stdin: TextIO, stdout: TextIO) -> int:
        for line in stdin:
            out = self.handle_line(line)
            if out is not None:
                stdout.write(out + "\n")
                stdout.flush()
        return 0
