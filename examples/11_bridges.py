"""示例 11：三个对外入口 —— MCP stdio、HTTP、适配器。

MCP：每行一条 JSON-RPC 消息（initialize / tools/list / tools/call）。
HTTP：/v1/check /v1/explain /v1/stats /v1/policy /healthz。
适配器：把「模型提出调用 → 执行」这一步夹在 gate 中间。

全部用临时库 + 临时端口，跑完就退出，不常驻。
"""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import threading
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from policygate.contract.model import Action, Principal, Resource
from policygate.bridges.mcp import McpServer
from policygate.bridges.http_server import make_server
from policygate.bridges.adapters import AgentLoopAdapter, ToolRegistry
from policygate.runtime.config import RuntimeConfig
from policygate.runtime.errors import ToolDeniedError
from policygate.runtime.gate import PolicyGate


def _gate(workdir: str) -> PolicyGate:
    cfg = RuntimeConfig(db_path=os.path.join(workdir, "pg.db"),
                        audit_jsonl=os.path.join(workdir, "audit.jsonl"))
    gate = PolicyGate(cfg)
    gate.load_policy_file(os.path.join("configs", "presets", "coding-agent.json"))
    return gate


def _req(pid="codex", roles=("ops", "viewer"), action="git.push",
         resource=None, context=None):
    return {
        "principal": {"pid": pid, "roles": list(roles)},
        "action": action,
        "resource": resource or {"kind": "repo", "rid": "acme/api",
                                 "attrs": {"branch": "feature/x"}},
        "context": context or {},
    }


def main() -> None:
    workdir = tempfile.mkdtemp(prefix="pg_ex11_")

    print("== 1) MCP stdio（JSON-RPC 行协议）==")
    gate = _gate(workdir)
    server = McpServer(gate)
    out = []
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
    out.append(json.loads(server.handle_line(json.dumps(init))))
    tools = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
    out.append(json.loads(server.handle_line(json.dumps(tools))))
    print("  initialize ->", out[0]["result"]["serverInfo"])
    print("  tools/list ->", [t["name"] for t in out[1]["result"]["tools"]])

    call = {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "policygate.check", "arguments": _req()}}
    resp = json.loads(server.handle_line(json.dumps(call)))
    print("  tools/call(check) ->", resp.get("result", {}).get("structuredContent",
                                                               resp.get("result")))
    gate.close()

    print()
    print("== 2) HTTP（本地临时端口）==")
    workdir2 = tempfile.mkdtemp(prefix="pg_ex11_http_")
    gate2 = _gate(workdir2)
    httpd = make_server(gate2, "127.0.0.1", 0)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        base = "http://127.0.0.1:%d" % port
        with urllib.request.urlopen(base + "/healthz", timeout=5) as r:
            print("  GET /healthz ->", r.status, r.read().decode()[:60])

        body = json.dumps(_req()).encode("utf-8")
        req = urllib.request.Request(base + "/v1/check", data=body,
                                     headers={"Content-Type": "application/json"},
                                     method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            data = json.loads(r.read().decode())
            dec = data.get("decision", {})
            print("  POST /v1/check ->", dec.get("effect"),
                  "permit=", dec.get("matched_permit"), "allowed=", data.get("allowed"))

        # 被 forbid 的请求
        bad = json.dumps(_req(resource={"kind": "repo", "rid": "acme/api",
                                        "attrs": {"branch": "main"}})).encode("utf-8")
        req2 = urllib.request.Request(base + "/v1/check", data=bad,
                                      headers={"Content-Type": "application/json"},
                                      method="POST")
        with urllib.request.urlopen(req2, timeout=5) as r:
            data2 = json.loads(r.read().decode())
            dec2 = data2.get("decision", {})
            print("  POST /v1/check(main) ->", dec2.get("effect"),
                  "forbid=", dec2.get("matched_forbid"), "allowed=", data2.get("allowed"))
            assert dec2.get("effect") == "DENY" and data2.get("allowed") is False
    finally:
        httpd.shutdown()
        httpd.server_close()
        gate2.close()

    print()
    print("== 3) 适配器：把 gate 夹在 agent 循环中间 ==")
    workdir3 = tempfile.mkdtemp(prefix="pg_ex11_adapter_")
    gate3 = _gate(workdir3)
    reg = ToolRegistry()
    reg.register("git_push", "git.push",
                 lambda a: Resource("repo", a["repo"],
                                    attrs={"branch": a.get("branch", "feature/x")}))
    reg.register("repo_delete", "repo.delete",
                 lambda a: Resource("repo", a["repo"]))
    calls = []

    def git_push(repo, branch="feature/x"):
        calls.append(("git_push", repo, branch))
        return "pushed"

    def repo_delete(repo):
        calls.append(("repo_delete", repo))
        return "deleted"

    adapter = AgentLoopAdapter(
        gate3, reg, Principal("codex", frozenset({"ops"})),
        tool_handlers={"git_push": git_push, "repo_delete": repo_delete})
    print("  git_push(feature/x) ->", adapter.call("git_push",
                                                {"repo": "acme/api"}))
    try:
        adapter.call("git_push", {"repo": "acme/api", "branch": "main"})
        print("  git_push(main) -> 不应该到这里")
        raise SystemExit(1)
    except ToolDeniedError as exc:
        print("  git_push(main) -> ToolDeniedError:", exc.decision.effect,
              exc.decision.matched_forbid)
    print("  实际执行次数:", len(calls), "(被拒的没有执行)")
    assert len(calls) == 1
    gate3.close()

    print()
    print("MCP / HTTP / 适配器 三个入口全部验证通过。")


if __name__ == "__main__":
    main()
