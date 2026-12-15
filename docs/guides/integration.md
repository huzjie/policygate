# 集成指南：三种接入方式

policygate 提供三种接入方式，取决于你的 agent 跑在哪：

| 方式 | 适用 | 入口 |
|---|---|---|
| MCP stdio | 支持 MCP 的客户端（Claude / Codex / Cursor…） | `serve --transport stdio` |
| HTTP | 任何能发 HTTP 的服务 | `serve --transport http --port 8787` |
| 适配器 | 自己写的 agent 循环（Python） | `bridges.adapters` |

## 1. MCP stdio

```bash
python -m policygate serve --transport stdio
```

每行一条 JSON-RPC 2.0 消息。暴露 4 个工具：

| 工具 | 作用 |
|---|---|
| `policygate.check` | 求值一次授权决策（不执行工具） |
| `policygate.explain` | 返回逐条规则解释 |
| `policygate.stats` | 决策统计 |
| `policygate.version` | 当前策略版本 |

stdout 被协议占用，所有日志打到 stderr。异常转成 JSON-RPC error，
**绝不打印 traceback 到 stdout**。

MCP 客户端配置（示例）：

```json
{
  "mcpServers": {
    "policygate": {
      "command": "python",
      "args": ["-m", "policygate", "serve", "--transport", "stdio"],
      "cwd": "/path/to/policygate"
    }
  }
}
```

## 2. HTTP

```bash
python -m policygate serve --transport http --host 127.0.0.1 --port 8787
```

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/v1/check` | 请求 → 决策 |
| POST | `/v1/explain` | 请求 → 逐条规则报告 |
| POST | `/v1/execute` | 只有 ALLOW 时执行内置 echo/noop 替身 |
| GET | `/v1/stats` | 统计 |
| GET | `/v1/policy` | 当前策略版本与规则列表 |
| GET | `/healthz` | 健康检查 |

请求体：

```json
{
  "principal": {"pid": "codex", "roles": ["ops"], "chain": ["human.alice", "codex"]},
  "action": "git.push",
  "resource": {"kind": "repo", "rid": "acme/api", "attrs": {"branch": "feature/x"}},
  "context": {},
  "session": ""
}
```

响应：

```json
{
  "decision": {
    "effect": "ALLOW",
    "request_id": "req_9c59525e90a71707",
    "matched_forbid": [],
    "matched_permit": ["push-feature-branch"],
    "matched_ask": [],
    "reasons": ["permit push-feature-branch"],
    "policy_version": "1",
    "fail_closed": false
  },
  "allowed": true
}
```

**认证**：HTTP 桥接不做认证——假定前面有反向代理。
`deploy/nginx/policygate.conf` 给了示例（basic auth / API key / IP 白名单）。

## 3. Python 适配器

### `AgentLoopAdapter`

把「模型提出调用 → 执行」这一步夹在 gate 中间：

```python
from policygate.bridges.adapters import AgentLoopAdapter, ToolRegistry
from policygate.contract.model import Principal, Resource

reg = ToolRegistry()
reg.register("git_push", "git.push",
             lambda a: Resource("repo", a["repo"],
                                attrs={"branch": a.get("branch", "feature/x")}))
reg.register("repo_delete", "repo.delete",
             lambda a: Resource("repo", a["repo"]))

adapter = AgentLoopAdapter(
    gate, reg, Principal("codex", frozenset({"ops"})),
    tool_handlers={"git_push": git_push, "repo_delete": repo_delete})

adapter.call("git_push", {"repo": "acme/api"})  # 被拒会抛 ToolDeniedError
adapter.call_many([("git_push", {...}), ("repo_delete", {...})])
```

`call` 的行为：
- `ALLOW` → 执行 handler 并返回结果
- `DENY` → 抛 `ToolDeniedError`（`.decision` 里有详情）
- `ASK` → 抛 `ApprovalRequiredError`（`.approval_id` 里有待批单号）
- `ERROR` → 抛 `ToolDeniedError`

`call_many` 批量调用：单条被拒**不中断整批**，每条结果里记录 decision。

### `decorate`

把一个普通 Python 函数包成「调用前过 gate」：

```python
from policygate.bridges.adapters import decorate
from policygate.contract.model import Principal, Resource

@decorate(gate, Principal("codex", frozenset({"ops"})),
          action="git.push",
          resource_of=lambda repo, branch="feature/x": Resource(
              "repo", repo, attrs={"branch": branch}))
def push(repo, branch="feature/x"):
    return do_push(repo, branch)
```

## 请求结构

三种入口都把请求翻译成同一个 `Request`（`bridges/protocol.py:to_request`）。
`action` 可以是 `"git.push"` 字符串或 `{"ns","verb","sub"}`；
`resource` 可以是 `"kind:rid"` 或对象。

`params` 字段（可选）只用于风险分类（`context.risk`），不进 `Request`。

## 错误处理

- 翻译失败 → `TranslationError`（HTTP 422 / MCP INVALID_PARAMS）
- 被策略拒绝 → `ToolDeniedError` / MCP `POLICY_DENIED (-32001)` / HTTP `allowed:false`
- 需要审批 → `ApprovalRequiredError` / MCP `APPROVAL_REQUIRED (-32002)`

异常详情都带 `decision`，含 `matched_forbid` / `matched_permit` / `reasons`。
