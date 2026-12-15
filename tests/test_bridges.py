"""桥接层测试：JSON-RPC 协议翻译、MCP 分发、HTTP 处理器、适配器。"""
from __future__ import annotations

import io
import json
import os
import shutil
import tempfile
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer

from policygate.bridges.adapters import (AgentLoopAdapter, ToolRegistry,
                                          decorate)
from policygate.bridges.http_server import make_server
from policygate.bridges.mcp import McpServer, TOOLS
from policygate.bridges.protocol import (TranslationError, err_response,
                                          ok_response, to_request)
from policygate.contract.model import Action, Principal, Resource
from policygate.runtime.config import RuntimeConfig
from policygate.runtime.gate import PolicyGate

BUNDLE = {
    "name": "bridge-test",
    "roles": {"ops": [], "viewer": []},
    "policies": [
        {"pid": "p-read", "effect": "permit", "principal": "role:viewer",
         "action": "git.read", "resource": "repo:**"},
        {"pid": "p-push", "effect": "permit", "principal": "role:ops",
         "action": "git.push", "resource": "repo:acme/*"},
        {"pid": "f-force", "effect": "forbid", "principal": "role:ops",
         "action": "git.push.force", "resource": "repo:acme/*",
         "priority": 10},
        {"pid": "a-del", "effect": "ask", "principal": "role:ops",
         "action": "repo.delete", "resource": "repo:acme/*"},
    ],
}


class TestProtocol(unittest.TestCase):
    def test_ok_response_shape(self):
        r = ok_response(1, {"x": 1})
        self.assertEqual(r["jsonrpc"], "2.0")
        self.assertEqual(r["id"], 1)
        self.assertIn("result", r)

    def test_err_response_shape(self):
        r = err_response(2, -32601, "no method")
        self.assertEqual(r["error"]["code"], -32601)

    def test_to_request_basic(self):
        req = to_request({"principal": {"pid": "codex", "roles": ["ops"]},
                          "action": "git.push",
                          "resource": {"kind": "repo", "rid": "acme/api"}})
        self.assertEqual(req.action.canonical, "git.push")
        self.assertEqual(req.resource.rid, "acme/api")
        self.assertIn("ops", req.principal.roles)

    def test_to_request_principal_string(self):
        req = to_request({"principal": "codex", "action": "git.push",
                          "resource": "repo:acme/api"})
        self.assertEqual(req.principal.pid, "codex")

    def test_to_request_resource_shorthand(self):
        req = to_request({"principal": "codex", "action": "git.push",
                          "resource": "repo:acme/api"})
        self.assertEqual(req.resource.kind, "repo")
        self.assertEqual(req.resource.rid, "acme/api")

    def test_missing_field_raises(self):
        with self.assertRaises(TranslationError):
            to_request({"action": "git.push", "resource": "repo:a/b"})

    def test_bad_action_raises(self):
        with self.assertRaises(TranslationError):
            to_request({"principal": "c", "action": "bad",
                        "resource": "repo:a"})

    def test_bad_resource_raises(self):
        with self.assertRaises(TranslationError):
            to_request({"principal": "c", "action": "git.push",
                        "resource": 123})

    def test_session_carried(self):
        req = to_request({"principal": "c", "action": "git.push",
                          "resource": "repo:a/b", "session": "sess-1"})
        self.assertEqual(req.session, "sess-1")

    def test_context_carried(self):
        req = to_request({"principal": "c", "action": "git.push",
                          "resource": "repo:a/b", "context": {"risk": 2}})
        self.assertEqual(req.context["risk"], 2)


class TestMcpServer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pg-mcp-")
        self.gate = PolicyGate(RuntimeConfig(
            db_path=os.path.join(self.tmp, "pg.db")))
        self.gate.load_policy_dict(BUNDLE)
        self.srv = McpServer(self.gate)

    def tearDown(self):
        self.gate.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _call(self, method, params=None, msg_id=1):
        return self.srv.handle({"jsonrpc": "2.0", "id": msg_id,
                                "method": method, "params": params or {}})

    def test_initialize(self):
        r = self._call("initialize")
        self.assertEqual(r["result"]["serverInfo"]["name"], "policygate")

    def test_ping(self):
        self.assertEqual(self._call("ping")["result"], {})

    def test_tools_list(self):
        r = self._call("tools/list")
        names = [t["name"] for t in r["result"]["tools"]]
        self.assertIn("policygate.check", names)
        self.assertEqual(len(TOOLS), 4)

    def test_check_allow(self):
        r = self._call("tools/call", {"name": "policygate.check", "arguments": {
            "principal": {"pid": "bot", "roles": ["viewer"]},
            "action": "git.read", "resource": "repo:acme/api"}})
        sc = r["result"]["structuredContent"]
        self.assertEqual(sc["decision"]["effect"], "ALLOW")
        self.assertTrue(sc["allowed"])

    def test_check_deny(self):
        r = self._call("tools/call", {"name": "policygate.check", "arguments": {
            "principal": {"pid": "codex", "roles": ["ops"]},
            "action": "git.push.force", "resource": "repo:acme/api"}})
        sc = r["result"]["structuredContent"]
        self.assertEqual(sc["decision"]["effect"], "DENY")

    def test_check_ask(self):
        r = self._call("tools/call", {"name": "policygate.check", "arguments": {
            "principal": {"pid": "codex", "roles": ["ops"]},
            "action": "repo.delete", "resource": "repo:acme/api"}})
        sc = r["result"]["structuredContent"]
        self.assertEqual(sc["decision"]["effect"], "ASK")

    def test_explain_tool(self):
        r = self._call("tools/call", {"name": "policygate.explain", "arguments": {
            "principal": {"pid": "codex", "roles": ["ops"]},
            "action": "git.push.force", "resource": "repo:acme/api"}})
        sc = r["result"]["structuredContent"]
        self.assertIn("rendered", sc)

    def test_stats_tool(self):
        self._call("tools/call", {"name": "policygate.check", "arguments": {
            "principal": {"pid": "bot", "roles": ["viewer"]},
            "action": "git.read", "resource": "repo:acme/api"}})
        r = self._call("tools/call", {"name": "policygate.stats",
                                      "arguments": {}})
        sc = r["result"]["structuredContent"]
        self.assertEqual(sc["total"], 1)

    def test_version_tool(self):
        r = self._call("tools/call", {"name": "policygate.version",
                                      "arguments": {}})
        self.assertEqual(r["result"]["structuredContent"]["version"], 1)

    def test_unknown_tool(self):
        r = self._call("tools/call", {"name": "nope", "arguments": {}})
        self.assertEqual(r["error"]["code"], -32602)

    def test_unknown_method(self):
        r = self._call("no/such")
        self.assertEqual(r["error"]["code"], -32601)

    def test_notification_no_response(self):
        self.assertIsNone(self.srv.handle({
            "jsonrpc": "2.0", "method": "notifications/initialized"}))

    def test_bad_json_rpc_version(self):
        r = self.srv.handle({"jsonrpc": "1.0", "id": 1, "method": "ping"})
        self.assertEqual(r["error"]["code"], -32600)

    def test_bad_arguments(self):
        r = self._call("tools/call", {"name": "policygate.check",
                                      "arguments": {"principal": "c"}})
        self.assertEqual(r["error"]["code"], -32602)

    def test_handle_line_parse_error(self):
        out = self.srv.handle_line("{not json")
        self.assertEqual(json.loads(out)["error"]["code"], -32700)

    def test_handle_line_blank(self):
        self.assertIsNone(self.srv.handle_line("   "))

    def test_serve_loop(self):
        stdin = io.StringIO(
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n")
        stdout = io.StringIO()
        self.assertEqual(self.srv.serve(stdin, stdout), 0)
        self.assertIn("result", stdout.getvalue())


class TestHttpServer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pg-http-")
        self.gate = PolicyGate(RuntimeConfig(
            db_path=os.path.join(self.tmp, "pg.db")))
        self.gate.load_policy_dict(BUNDLE)
        self.server = make_server(self.gate, "127.0.0.1", 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.gate.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _req(self, method, path, body=None):
        url = "http://127.0.0.1:%d%s" % (self.port, path)
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_healthz(self):
        code, body = self._req("GET", "/healthz")
        self.assertEqual(code, 200)
        self.assertEqual(body["status"], "ok")

    def test_check_allow(self):
        code, body = self._req("POST", "/v1/check", {
            "principal": {"pid": "bot", "roles": ["viewer"]},
            "action": "git.read", "resource": "repo:acme/api"})
        self.assertEqual(code, 200)
        self.assertTrue(body["allowed"])

    def test_check_deny(self):
        code, body = self._req("POST", "/v1/check", {
            "principal": {"pid": "codex", "roles": ["ops"]},
            "action": "git.push.force", "resource": "repo:acme/api"})
        self.assertEqual(body["decision"]["effect"], "DENY")

    def test_explain(self):
        code, body = self._req("POST", "/v1/explain", {
            "principal": {"pid": "codex", "roles": ["ops"]},
            "action": "git.push", "resource": "repo:acme/api"})
        self.assertEqual(code, 200)
        self.assertIn("rules", body)

    def test_execute_allow(self):
        code, body = self._req("POST", "/v1/execute", {
            "request": {"principal": {"pid": "bot", "roles": ["viewer"]},
                        "action": "git.read", "resource": "repo:acme/api"},
            "tool": {"type": "echo", "args": {"x": 1}}})
        self.assertEqual(code, 200)
        self.assertTrue(body["executed"])
        self.assertEqual(body["result"]["echo"], {"x": 1})

    def test_execute_denied(self):
        code, body = self._req("POST", "/v1/execute", {
            "request": {"principal": {"pid": "codex", "roles": ["ops"]},
                        "action": "git.push.force", "resource": "repo:acme/api"},
            "tool": {"type": "noop"}})
        self.assertEqual(code, 403)
        self.assertFalse(body["executed"])

    def test_stats(self):
        self._req("POST", "/v1/check", {
            "principal": "c", "action": "git.push", "resource": "repo:acme/a"})
        code, body = self._req("GET", "/v1/stats")
        self.assertEqual(code, 200)
        self.assertIn("total", body)

    def test_policy_endpoint(self):
        code, body = self._req("GET", "/v1/policy")
        self.assertEqual(code, 200)
        self.assertEqual(body["version"], 1)
        self.assertTrue(body["policies"])

    def test_not_found(self):
        code, body = self._req("GET", "/nope")
        self.assertEqual(code, 404)

    def test_bad_json(self):
        url = "http://127.0.0.1:%d/v1/check" % self.port
        req = urllib.request.Request(url, data=b"{oops", method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=5)
        except urllib.error.HTTPError as exc:
            self.assertEqual(exc.code, 400)

    def test_missing_request_on_execute(self):
        code, body = self._req("POST", "/v1/execute", {"tool": {"type": "noop"}})
        self.assertEqual(code, 422)


class TestAdapters(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pg-adp-")
        self.gate = PolicyGate(RuntimeConfig(
            db_path=os.path.join(self.tmp, "pg.db")))
        self.gate.load_policy_dict(BUNDLE)
        self.reg = ToolRegistry()
        self.reg.register("git_read", "git.read",
                          lambda a: Resource("repo", a["repo"]),
                          handler=lambda repo: "content of " + repo)
        self.reg.register("git_push", "git.push",
                          lambda a: Resource("repo", a["repo"]),
                          handler=lambda repo, **kw: "pushed " + repo)
        self.reg.register("repo_delete", "repo.delete",
                          lambda a: Resource("repo", a["repo"]),
                          handler=lambda repo: "deleted " + repo)
        self.reg.register("repo_sync", "repo.sync",
                          lambda a: Resource("repo", a["repo"]),
                          handler=lambda repo: "synced " + repo)

    def tearDown(self):
        self.gate.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_registry_names(self):
        self.assertEqual(self.reg.names(),
                         ["git_push", "git_read", "repo_delete", "repo_sync"])

    def test_registry_unknown(self):
        with self.assertRaises(KeyError):
            self.reg.spec("nope")

    def test_registry_empty_action(self):
        with self.assertRaises(ValueError):
            self.reg.register("x", "")

    def test_adapter_call_allowed(self):
        adapter = AgentLoopAdapter(self.gate, self.reg,
                                   Principal("bot", frozenset({"viewer"})))
        self.assertEqual(adapter.call("git_read", {"repo": "acme/api"}),
                         "content of acme/api")

    def test_adapter_call_denied(self):
        from policygate.runtime.errors import ToolDeniedError
        adapter = AgentLoopAdapter(self.gate, self.reg,
                                   Principal("bot", frozenset({"viewer"})))
        with self.assertRaises(ToolDeniedError):
            adapter.call("git_push", {"repo": "acme/api"})

    def test_adapter_check_ask(self):
        adapter = AgentLoopAdapter(self.gate, self.reg,
                                   Principal("codex", frozenset({"ops"})))
        d = adapter.check("repo_delete", {"repo": "acme/api"})
        self.assertEqual(d.effect, "ASK")

    def test_adapter_ticket_from_args(self):
        adapter = AgentLoopAdapter(self.gate, self.reg,
                                   Principal("codex", frozenset({"ops"})))
        req = adapter.build_request("git_push", {"repo": "acme/api",
                                                 "ticket": "CHG-1"})
        self.assertEqual(req.context["ticket"], "CHG-1")

    def test_adapter_call_many(self):
        adapter = AgentLoopAdapter(self.gate, self.reg,
                                   Principal("codex", frozenset({"ops", "viewer"})))
        out = adapter.call_many([
            ("git_read", {"repo": "acme/api"}),
            ("git_push", {"repo": "acme/api"}),
            ("repo_sync", {"repo": "acme/api"}),
        ])
        self.assertEqual(len(out), 3)
        self.assertTrue(out[0]["allowed"])
        self.assertTrue(out[1]["allowed"])
        # repo.sync 没有任何 permit 命中（默认拒绝）→ 被拒绝但不中断整批
        self.assertFalse(out[2]["allowed"])

    def test_adapter_call_many_denied_tool_does_not_abort(self):
        adapter = AgentLoopAdapter(self.gate, self.reg,
                                   Principal("bot", frozenset({"viewer"})))
        out = adapter.call_many([("git_push", {"repo": "acme/other"}),
                                 ("git_read", {"repo": "acme/api"})])
        self.assertFalse(out[0]["allowed"])
        self.assertEqual(out[0]["effect"], "DENY")
        self.assertTrue(out[1]["allowed"])

    def test_decorate(self):
        @decorate(self.gate, Principal("bot", frozenset({"viewer"})),
                  "git.read", lambda repo: Resource("repo", repo))
        def read(repo):
            return "ok:" + repo
        self.assertEqual(read("acme/api"), "ok:acme/api")

    def test_decorate_denied(self):
        from policygate.runtime.errors import ToolDeniedError

        @decorate(self.gate, Principal("bot", frozenset({"viewer"})),
                  "git.push", lambda repo: Resource("repo", repo))
        def push(repo):
            return "pushed"
        with self.assertRaises(ToolDeniedError):
            push("acme/api")


if __name__ == "__main__":
    unittest.main()
