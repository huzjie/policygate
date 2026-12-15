# 文档索引

## 快速上手

- [guides/quickstart.md](../guides/quickstart.md) — 5 分钟从零到第一次授权决策
- [guides/integration.md](../guides/integration.md) — MCP / HTTP / 适配器 三种接入
- [guides/deployment.md](../guides/deployment.md) — Docker / K8s / Helm / systemd
- [guides/extending.md](../guides/extending.md) — 加规则 / 加 hook / 加预设

## 参考

- [reference/policy-language.md](policy-language.md) — 策略文件全量语法
- [reference/cli.md](cli.md) — 全部子命令与退出码
- [reference/api.md](api.md) — Python API、HTTP、MCP 工具

## 架构决策（ADR）

| # | 主题 |
|---|---|
| [001](../adr/001-four-valued-decision.md) | 四值决策：ALLOW / ASK / DENY / ERROR |
| [002](../adr/002-combine-order-default-deny.md) | 组合顺序 forbid > ask > permit > 默认拒绝 |
| [003](../adr/003-segment-glob-no-prefix-relaxation.md) | 动作匹配按段精确，不做前缀放宽 |
| [004](../adr/004-segment-star-vs-doublestar.md) | 段级通配：`*` 一段，`**` 多段 |
| [005](../adr/005-value-glob-rules.md) | 值级通配：前缀 / 后缀 / 包含 |
| [006](../adr/006-negation-universal-quantifier.md) | 否定运算用全称量化 |
| [007](../adr/007-fail-closed-on-error.md) | 求值异常 fail-closed |
| [008](../adr/008-audit-chain-hash-jsonl.md) | 链式哈希审计 JSONL |
| [009](../adr/009-approval-binds-request-digest.md) | 审批绑定 request digest |
| [010](../adr/010-sqlite-single-file-wal.md) | SQLite 单文件 / WAL / check_same_thread |
| [011](../adr/011-policy-version-snapshot.md) | 策略版本快照与 checksum |
| [012](../adr/012-pure-function-replay-determinism.md) | 决策纯函数 + 重放确定性 |
| [013](../adr/013-layer-direction-enforced.md) | 分层方向由脚本强制 |
| [014](../adr/014-self-check-registry.md) | 自检注册表，空注册表抛错 |
| [015](../adr/015-zero-dependency-stdlib-only.md) | 零依赖，配置 JSON |
| [016](../adr/016-error-field-config-must-be-used.md) | 配置字段必须被使用 |
| [017](../adr/017-corpus-driven-examples.md) | 示例即语料，必然断言 |

## 预设

`configs/presets/` 下 7 份：

| 文件 | 场景 |
|---|---|
| `coding-agent.json` | 代码代理：可读全区、push 特性分支、禁主干/force push |
| `devops-release.json` | 发布流程：环境隔离、发布窗口 |
| `finance-ops.json` | 财务操作：金额阈值、双人复核 |
| `strict-audit.json` | 审计场景：默认全拒，逐条显式授权 |
| `support-desk.json` | 客服辅助：受限于工单范围 |
| `local-dev.json` | 本地开发：宽松但保留安全带 |
| `multi-tenant.json` | 多租户隔离：租户归属校验 |

## 示例

`examples/` 下 12 个可跑示例，覆盖：快速上手、四值决策、审批、通配、
条件运算符、角色继承、审计链、会话预算、策略版本、风险分级、桥接、lint/评测。
