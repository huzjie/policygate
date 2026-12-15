# Changelog

本项目遵循 [语义化版本](https://semver.org/)。

## 1.0.0 — 2026-12-15

首个正式版本。把「智能体工具调用授权」做成确定性、可重放、可审计的网关。

### 新增

- **四值决策**：`ALLOW` / `ASK` / `DENY` / `ERROR`，组合顺序
  `forbid > ask > permit > 默认拒绝`；求值异常 fail-closed 并单独成 `ERROR`。
- **策略语言**：三要素（principal / action / resource）+ 条件全合取。
  - 动作按 `.` 分段精确匹配（不做前缀放宽）
  - 资源按 `:` 分段（`kind:rid`）
  - 段级通配：`*` 恰好一段、`**` 零或多段、段内 `*`/`?`
  - 值级通配（条件运算符）：尾 `*` 前缀、头 `*` 后缀、`*x*` 包含、其余段内通配
  - 14 个条件运算符，否定运算全称量化
  - 属性环境：`action.*` / `principal.*` / `resource.*` / `context.*` /
    `env.*` / `role.*` / `time.*`
- **风险分级 0-4**：动词词表基线，破坏性参数直接拉到 4，`tool_risk_overrides` 覆盖。
- **角色继承**：闭包展开，加载时检测环。
- **策略版本快照**：`content_checksum`（与顺序无关）、activate / rollback / diff。
- **链式哈希审计**：JSONL `{prev, payload, digest}`，`verify_chain` 检出改/删/重排。
- **人工审批**：状态机 `PENDING → APPROVED → CONSUMED / DENIED / EXPIRED`，
  绑定 `request.digest()`，一次性消费，过期失效。
- **会话**：TTL / 吊销 / 预算（`max_calls` / `max_risk_sum` / `max_deny`）。
- **重放**：`replay_one` / `replay_batch` / `diff_under_new_policy`。
- **CLI**：`init / policy / check / explain / approvals / sessions / audit /
  replay / replay-batch / doctor / lint / eval / serve / stats`。
- **桥接**：MCP stdio（JSON-RPC 2.0，4 工具）、HTTP（6 端点）、适配器
  （`AgentLoopAdapter` / `ToolRegistry` / `decorate`）。
- **自检**：60 项（`evals/groups/` 5 组），`@register` 注册表。
- **评测用例**：12 条（`configs/eval-cases.json`）。
- **预设**：7 份（`configs/presets/*.json`，共 51 条规则）。
- **示例**：12 个可跑示例。
- **工具**：`check_deps` / `check_layers` / `check_presets` / `check_schema` /
  `healthcheck` / `audit_report`。
- **部署**：Docker / docker-compose / K8s / Helm / nginx / systemd。
- **CI**：GitHub Actions 三套（ci / nightly / release）。
- **文档**：17 篇 ADR + guides + reference。

### 已知限制

- 单机单库（SQLite 单文件 WAL）。多副本部署需要共享卷或换外置存储。
- HTTP 桥接不做认证（假定前有反向代理）。
- 不做策略自动生成（授权规则必须人写）。
