# API 参考

## Python

```python
from policygate import PolicyGate
from policygate.runtime.config import RuntimeConfig
from policygate.contract.model import Action, Principal, Resource
```

### 构造

```python
cfg = RuntimeConfig(db_path="data/policygate.db",
                    audit_jsonl="data/audit.jsonl",
                    env="prod",
                    fail_closed=True,
                    enforce_session=True,
                    enforce_budget=True,
                    enforce_approval=True)
gate = PolicyGate(cfg)
# 或 with PolicyGate(cfg) as gate: ...
```

### 加载策略

```python
gate.load_policy_file("configs/presets/coding-agent.json")   # 返回版本号
gate.load_policy_dict({"name": ..., "roles": ..., "policies": [...]})
gate.activate_version(1)       # 切换激活版本
gate.reload()                  # 清缓存，下回重新读策略
gate.current_version()         # 当前激活版本号
```

### 构造请求

```python
req = gate.build_request(
    Principal("codex", frozenset({"ops"}), attrs={}, chain=("human.alice", "codex")),
    Action.parse("git.push"),
    Resource("repo", "acme/api", attrs={"branch": "feature/x"}),
    context={"ticket": "JIRA-123"},
    session="sess-1",
    params={"args": ["--force"]},      # 只用于风险分类
    now="2026-12-15T10:00:00Z",        # 可选；缺省 utc_now_iso()
)
```

### 求值与执行

```python
decision = gate.check(req)            # 记录审计
decision.effect                        # ALLOW / ASK / DENY / ERROR
decision.matched_forbid / matched_permit / matched_ask
decision.reasons
decision.allowed                       # 属性：effect == ALLOW
decision.to_dict()

result = gate.execute(req, lambda: do_the_thing())
```

`execute` 的行为：非 ALLOW 抛 `ToolDeniedError` / `ApprovalRequiredError`；
ALLOW 时执行并返回。

### 解释

```python
ev = gate._get_evaluator()
report = ev.explain(req)
report["decision"]        # 决策 dict
report["rules"]           # 每条规则的匹配详情
report["effective_roles"]
```

### 存储直连

```python
gate.conn                       # sqlite3.Connection
gate.store.approvals.decide(approval_id, True, "alice", "ok")
gate.store.sessions.open("sess-1", "codex", ttl_seconds=600, budget={"max_calls": 100})
gate.store.sessions.revoke("sess-1")
gate.stats()                    # 统计 dict
```

## 关键类型

### Principal

```python
Principal(pid, roles=frozenset(), attrs={}, chain=())
```

`chain` 自外向内（第一个是发起的人，最后是实际调用者）。
链上任意一环 `untrusted` → 所有 permit 失效（委托降权）。

### Action

```python
Action(ns, verb, sub="")      # 或 Action.parse("git.push.force")
a.parts                       # ("git", "push", "force")
a.canonical                   # "git.push.force"
```

### Resource

```python
Resource(kind, rid, attrs={}, owner="", tags=frozenset())
```

### Decision

```python
Decision(effect, request_id, matched_forbid, matched_permit, matched_ask,
         reasons, latency_ms, policy_version, fail_closed)
decision.allowed  # True 仅当 effect == ALLOW
```

### Request

```python
Request(action, resource, principal, context={}, session="",
        request_id="", now="", attempt=1)
req.digest()    # 语义内容哈希（不含 request_id/attempt/now）
```

## 错误类型

| 类型 | 何时 |
|---|---|
| `ToolDeniedError` | `execute` 被 DENY/ERROR（`.decision` 有详情） |
| `ApprovalRequiredError` | `execute` 被 ASK（`.decision`、`.approval_id`） |
| `ToolExecutionError` | handler 本身抛异常 |
| `ConfigurationError` | 配置错误 |
| `PolicyGateError` | 基类 |

## HTTP 接口

见 `docs/guides/integration.md`。

## MCP 工具

| 工具 | 参数 | 返回 |
|---|---|---|
| `policygate.check` | `{principal, action, resource, context?, session?, params?}` | `{decision, allowed, explanation}` |
| `policygate.explain` | 同上 | 解释报告 |
| `policygate.stats` | `{}` | 统计 |
| `policygate.version` | `{}` | 策略版本 |

## 自定义钩子

`GateHook.before(request)` 返回 `Decision` 可短路（ALLOW 之前先被约束拦住）。
`GateHook.after(request, decision)` 可改写决策。

内置：`SessionHook`（会话 TTL/吊销/预算）、`BudgetHook`（当日调用上限）、
`RiskBudgetHook`（当日风险预算）。
