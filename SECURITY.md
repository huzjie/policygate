# 安全策略

## 报告漏洞

如果你发现安全漏洞，请**不要**公开 Issue，直接邮件联系维护者
（`huzjie@example.com`，或本仓库维护者）。

## 安全模型

### 它防什么

- **模型越权**：模型想做的事被确定性策略拦住，不依赖提示词的「请勿……」。
- **权限放大**：通配符语义按段精确，不存在「一个后缀绕过去」。
- **审批复用**：审批绑定请求摘要，换请求内容不能复用；一次性消费。
- **审计篡改**：链式哈希检出改一行 / 删一行 / 重排一行。
- **静默失效**：求值异常 fail-closed 成 `ERROR`，不吞成 ALLOW。

### 它不防什么

- **能改文件的人**：能改 `audit.jsonl` 的人也能重算全链。链式哈希防的是
  「非授权改动」，不是「防作者本人」。
- **策略写错**：策略写宽了（例如 `permit ** ** **`）会被 `validate` 拦，
  但「写了一条看似合理、实际过宽」的规则需要 `lint` + `eval` + 评审发现。
- **HTTP 认证**：HTTP 桥接不做认证，假定前有反向代理。
- **进程提权**：Docker/K8s/systemd 配置里做了最小权限（非 root、只读根
  文件系统、drop capabilities）。

## 默认安全配置

| 项 | 默认 | 说明 |
|---|---|---|
| `fail_closed` | `true` | 求值异常按拒绝 |
| `on_error` | `DENY` | `ERROR` 对外映射；**不可配成 ALLOW** |
| `enforce_approval` | `true` | ASK 不自动放行 |
| `enforce_session` | `true` | 会话 TTL / 吊销 / 预算生效 |
| `enforce_budget` | `true` | 当日调用上限生效 |

## 硬约束（改这些会让安全属性失效）

1. `forbid > ask > permit > 默认拒绝`
2. 动作按段精确（不放心放宽）
3. 段级 `*` 恰好一段、`**` 零或多段
4. 否定运算全称量化
5. 求值异常 → `ERROR`（fail-closed）
6. 审计链 `digest = sha256(prev | payload)`
7. 审批绑定 `request.digest()`（不含 `request_id`/`attempt`/`now`）

`docs/adr/` 里有每一条的代价分析。
