# ADR-002：组合顺序 forbid > ask > permit > 默认拒绝

## 状态
已采纳（2026-12-15）

## 背景

多条规则同时命中时（三条 rule 都匹配同一请求），需要决定结果。
常见的策略引擎有两种做法：

1. **优先级排序**：规则带显式 priority 数字，最高者胜。
2. **固定优先级**：按 effect 的类型决定，forbid 永远压过 permit。

## 决策

采用**固定优先级** + priority 仅作为 pare-beak：

```
forbid > ask > permit > 默认拒绝
```

同一 effect 内部才比较 `priority` 与 pid 做确定性排序（`sort_policies`）。

## 理由

**可预测性**。如果「最高 priority 者胜」，那么一条 permit 只要 priority 足够高
就能覆盖 forbid —— 但就是「有人随手写个 1000 的 permit」把否决规则给绕了。

固定顺序的好处是：**加一条规则不会改变已有规则的结论**（除非它本身就是
更严格的那一类）。审计上也好解释：「为什么拒绝？因为命中了一条 forbid」——
不用再算一遍优先级数字。

`priority` 只用在同 effect 内部打平手（例如两条 permit 谁先列出来），
不影响跨 effect 的胜负。

## 相关

- `policygate/contract/verdict.py:combine`
- `policygate/contract/verdict.py:sort_policies`
- 示例 02：`examples/02_four_effects.py`
