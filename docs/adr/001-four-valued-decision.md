# ADR-001：四值决策，ALLOW / ASK / DENY / ERROR

## 状态
已采纳（2026-12-15）

## 背景

「授权决策」最常见的实现是三值：允许 / 拒绝 / 需要审批。
但在实现 `policygate` 的过程中撞到一个问题：**策略求值本身出错时怎么办？**

- 条件里引用了不存在的属性
- 数字比较用在字符串上
- 角色图有环

这些情况下，求值函数要么抛异常，要么返回「没命中」（于是默认拒绝）。

## 决策

对外暴露**四个值**：

| 值 | 含义 |
|---|---|
| `ALLOW` | 至少有一条 permit 命中，且没有任何 forbid 命中 |
| `ASK` | 没有 forbid，有 ask 命中且无 permit 命中 |
| `DENY` | 有 forbid 命中，或没有任何规则命中（默认拒绝） |
| `ERROR` | 求值过程中抛出异常（fail-closed） |

`ERROR` 不与 `DENY` 合并。`error_decision()` 生成的决策带
`fail_closed=True` 标记，便于统计与告警。

## 理由

**对外**，`ERROR` 和 `DENY` 都是「拒绝」；但**运维上**完全是两件事：

- `DENY` 是策略在正常工作，每一条都能对应到某条规则或「默认拒绝」
- `ERROR` 是策略**坏了**——属性名写错、类型不匹配、角色环

把 `ERROR` 混进 `DENY`，策略就会在「静默拒绝一切」的状态下运行，
直到某个用户报「为什么我的工具调用全被拒了」才被发现。单独一位，
`stats` 里 `error > 0` 就是可报警的信号。

## 代价

- 多一个枚举值，调用方的 `if effect == ALLOW / elif DENY` 要覆盖 ERROR（多半直接当拒绝处理）
- `Decision` 多一个 `fail_closed` 字段

## 相关

- `policygate/contract/verdict.py:coerce_fail_closed`
- `policygate/engine/evaluator.py:Evaluator.evaluate` 的 `try/except`
