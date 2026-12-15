"""HTTP 桥接：标准库 http.server 上的极简授权 API。

路由（全部 POST，路径 /v1/...）：
    POST /v1/check         {"principal":..., "action":..., "resource":...} → decision
    POST /v1/explain       → 逐条规则解释
    POST /v1/execute       {"request": {...}, "tool": {"type":"echo","args":{...}}}
                           只有 ALLOW 时才执行内置的 echo/noop 替身并返回
    GET  /v1/stats         统计
    GET  /v1/policy       当前策略版本与规则列表
    GET  /healthz          健康检查

为什么用标准库而不是 Flask：零依赖约束。处理器是线程安全的：
每个请求独立构造 local 变量，SQLite 连接由 server 持有且 busy_timeout
兜底；决策路径本身不写共享可变状态。

安全：请求体上限 1MB；所有响应 JSON 序列化（不拼 HTML，天然防 XSS）。
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple

from ..runtime.gate import PolicyGate
from .protocol import TranslationError, to_request

MAX_BODY = 1024 * 1024


class PolicyGateHttpHandler(BaseHTTPRequestHandler):
    gate: PolicyGate = None  # type: ignore[assignment]
    server_version = "policygate/1.0"

    # ---- 响应工具 ----
    def _send(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None, "Content-Length 非法"
        if length <= 0:
            return None, "空请求体"
        if length > MAX_BODY:
            return None, "请求体超过 %d 字节" % MAX_BODY
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, "JSON 解析失败"
        if not isinstance(data, dict):
            return None, "请求体必须是对象"
        return data, None

    def log_message(self, fmt: str, *args: Any) -> None:  # 静音默认日志
        return

    # ---- 路由 ----
    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        try:
            if path == "/healthz":
                return self._send(200, {"status": "ok"})
            if path == "/v1/stats":
                return self._send(200, self.gate.stats())
            if path == "/v1/policy":
                ver = self.gate.current_version()
                from ..store.policies import get_version
                policies, meta = get_version(self.gate.conn, ver) if ver else ([], {})
                return self._send(200, {
                    "version": ver,
                    "policy_count": len(policies),
                    "policies": [p.to_dict() for p in policies],
                })
            return self._send(404, {"error": "not found", "path": path})
        except Exception as exc:  # noqa: BLE001
            return self._send(500, {"error": type(exc).__name__})

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0].rstrip("/")
        data, err = self._read_json()
        if err:
            return self._send(400, {"error": err})
        try:
            if path in ("/v1/check", "/v1/explain"):
                return self._handle_check(data, explain=(path == "/v1/explain"))
            if path == "/v1/execute":
                return self._handle_execute(data)
            return self._send(404, {"error": "not found", "path": path})
        except TranslationError as exc:
            return self._send(422, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001
            return self._send(500, {"error": type(exc).__name__})

    def _handle_check(self, data: Dict[str, Any], explain: bool) -> None:
        request = to_request(data)
        if explain:
            report = self.gate._get_evaluator().explain(request)
            return self._send(200, report)
        decision = self.gate.check(request)
        self._send(200, {"decision": decision.to_dict(),
                         "allowed": decision.allowed})

    def _handle_execute(self, data: Dict[str, Any]) -> None:
        req_data = data.get("request")
        if not isinstance(req_data, dict):
            return self._send(422, {"error": "缺少 request 对象"})
        request = to_request(req_data)
        tool = data.get("tool") or {"type": "noop"}
        decision = self.gate.check(request)
        if decision.effect != "ALLOW":
            return self._send(403, {"decision": decision.to_dict(),
                                    "executed": False})
        kind = tool.get("type")
        args = tool.get("args") or {}
        if kind == "echo":
            result = {"echo": args}
        elif kind == "noop":
            result = {"ok": True}
        else:
            result = {"ok": True, "note": "未知替身工具，仅返回 ok"}
        self._send(200, {"decision": decision.to_dict(), "executed": True,
                         "result": result})


def make_server(gate: PolicyGate, host: str = "127.0.0.1",
                port: int = 8787) -> ThreadingHTTPServer:
    # 用动态子类避免类属性跨 server 串扰
    handler = type("BoundHandler", (PolicyGateHttpHandler,), {"gate": gate})
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server


def serve(gate: PolicyGate, host: str = "127.0.0.1", port: int = 8787) -> int:
    server = make_server(gate, host, port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
