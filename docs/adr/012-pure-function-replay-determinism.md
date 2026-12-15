# ADR-012：决策是纯函数，重放可确定性验证

## 状态
已采纳（2026-12-15）

## 背景

「审计」要想有意义，必须能回答：**同样的请求 + 同样的策略，今天还会得到
同样的结果吗**？

如果决策依赖 `datetime.now()`、随机数、全局可变状态，重放就不可靠。

## 决策

**`Evaluator.evaluate(request)` 是纯函数**：

- 不读墙钟——`time.*` 属性来自 `request.now`（请求自带的时间），
  不是 `datetime.now()`
- 不碰随机数
- 不写任何全局状态
- 所有输入都从参数传入（policies / role_graph / env_vars / request）

`request_id` 的生成用 `utc_now_iso()` 或随机，但它**不在** `digest()` 里，
所以不影响决策重放的比较。

## 重放协议

`replay_one(conn, request_id, version=None)`：
- 读回原始请求（`requests` 表）
- 用当前（或指定）版本的策略重新 `evaluate`
- 比较 effect（决策结果）
- `consistent` 字段标明原决策与重放是否一致

## 为什么要「显式传 version 才验一致性」

- 未指定版本 → 用**当前激活版本**：这是常用场景（「新策略会怎么判老请求」）
- 显式指定版本 = 当时记录的版本 → 验证确定性（「同样的输入同样的输出」）

混在一起会让人误解：明明改了策略，重放结果却「一致」——
那是因为它拿的是旧版本。区分开之后语义清楚。

## 代价

- `now` 必须由调用方传入（选默认 `utc_now_iso()`）——少传一次就变成当前时间
- 决策里 `latency_ms` 不是确定性的（不参与重放比较）

## 相关

- `policygate/engine/evaluator.py`
- `policygate/runtime/replay.py`
- `examples/09_policy_versioning.py`
