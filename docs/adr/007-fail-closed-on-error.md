# ADR-007：求值异常 fail-closed，ERROR 独立成值

## 状态
已采纳（2026-12-15）

## 背景

求值器可能因各种原因抛异常：属性路径写错、类型不匹配、角色图有环…

「出错时怎么办」有三个选项：

1. 抛出来让调用方处理
2. 当作拒绝（默认拒绝）
3. 单独一个值 `ERROR`

## 决策

**求值器内部 `try/except` 兜住一切异常，返回 `ERROR` 决策**（`fail_closed=True`）。

`RuntimeConfig.on_error` 决定 `ERROR` 对外映射成什么（默认 `DENY`，可配 `ASK` / `ERROR`）。

```python
class Evaluator:
    def evaluate(self, request):
        try:
            return self._evaluate(request)
        except Exception as exc:
            return coerce_fail_closed(exc, request.request_id)
```

## 理由

**永远不被异常变成放行**。这是 fail-closed 的核心：异常时「我不知道该不该放行」
——把未知当授权是最糟的选择。

**单独成值而非合并进 DENY**：见 ADR-001。`ERROR` 是运维信号
（策略坏了），`DENY` 是正常工作（策略确实拒绝了）。

## 配置钩子

`on_error` 允许改映射：某些团队希望「ERROR 也走审批」（`on_error=ASK`），
但**默认是 DENY**，且没有「ERROR → ALLOW」的配置（那等于关掉安全网）。

## 代价

- 异常被吞掉——但 `fail_closed=True` 与 `reasons` 里有异常类型，
  `stats` 里也单独统计 `error`
- 调试时要看 `Decision.reasons` 才能知道具体出了什么错

## 相关

- `policygate/contract/verdict.py:coerce_fail_closed`
- `policygate/engine/evaluator.py:Evaluator.evaluate`
- `examples/02_four_effects.py`（ERROR 那段）
