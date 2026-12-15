# ADR-016：配置字段「加了不读」是最阴的 bug

## 状态
已采纳（2026-12-15）

## 背景

`RuntimeConfig` 有一堆字段（`enforce_session`、`enforce_budget`、
`enforce_approval`、`on_error`、`session_ttl_seconds`…）。

常见的失效模式：字段在 dataclass 上存在、在默认值里有，
但某个代码路径里**从来没读它**。于是改配置什么也不发生，也不报错。

这个项目自己踩到的例子（历史教训来自同类项目）：

- `decay` 字段根本不在配置里，只读 `atom.meta` 或硬编码 30 天
- 改配置文件里的 `decay` 什么都不变 → 排查半天以为是别的问题

## 决策

1. **`RuntimeConfig.from_dict` 拒绝未知字段**（拼写错误立刻报错）。
2. **每个配置字段都要在测试里「改它 → 行为必须变」**（钉死联动），或至少
   在 `validate` 里校验取值范围。
3. 不允许「字段存在但无人读」。

## 已做的验证

- `test_risk_classification.py`：`tool_risk_overrides` 改了就影响 `context.risk`
- `test_sessions`：`session_ttl_seconds` 改了就影响过期
- `test_gate`：`enforce_approval=False` 时 ASK 降级为 DENY
- `test_gate`：`enforce_session=False` 时不查会话

## 代价

- 加一个配置字段要连带加测试；只加字段不加测试会被 review 拦

## 相关

- `policygate/runtime/config.py`
- `tests/test_gate.py`、`tests/test_risk.py`
