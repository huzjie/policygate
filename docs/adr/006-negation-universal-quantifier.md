# ADR-006：多值属性上的否定运算用全称量化

## 状态
已采纳（2026-12-15）

## 背景

属性值**永远是列表**（单值输入归一化时包成单元素列表）。
于是 `ne` / `not_in` 在多值上有两种可能语义：

| 语义 | `branch = ["main", "release/1.2"]` 上 `ne ["main"]` |
|---|---|
| 存在语义：任一候选等于期望 → 不成立 | 不成立（因为 `main` 在列表里） |
| 全称语义：所有候选都不等于期望 | 不成立（因为 `release/1.2` 不等于 `main`，但 `main` 等于） |

**等等，这两种看起来一样。** 正确的是：

- **存在语义**：存在一个候选**不**等于期望 → `ne` 为真
  → `["main","release/1.2"]` 上 `ne main` 为**真**（因为 `release/1.2` 不等）
- **全称语义**：**所有**候选都**不**等于期望 → `ne` 为真
  → `["main","release/1.2"]` 上 `ne main` 为**假**（因为 `main` 等于）

## 决策

**否定运算符用全称量化**：

- `ne` / `not_in`：`all(c not match v  for c in candidates, v in values)`
- `eq` / `in` / `contains` / `prefix` 等肯定运算符：`any(c matches any v)`

## 理由

**安全方向**。看这个例子：

```
resource.attrs.branch = ["main", "release/1.2"]   (某个资源同时属于主干与发布)
ne ["main"] 的状态：
  - 存在语义 → True  → 放行 → 在主干上做了不该做的事
  - 全称语义 → False → 拒绝
```

条件「branch 不是 main」的本意是「别碰主干」。当一个资源**既**是 main
**又**是 release 时，用存在语义会放行——这就是越权。

**全称语义下，否定条件只有在确认「没有任何一个候选命中」时才成立。**

## 空候选

空候选（属性不存在）上：
- 肯定运算符 → `False`（`any` 空为假）
- 否定运算符 → `True`（`all` 空为真）

这是数学上的自然结果，也符合「`ne` 空集合成立」的直觉。要区分
「属性存在但为空」与「属性不存在」，用 `exists`。

## 代价

- 用户写 `ne ["main"]` 时，如果资源有多个 branch 属性，可能意外为 False
  —— 但这正是「别碰 main」该有的行为

## 相关

- `policygate/engine/ops.py:evaluate_op`
- `examples/05_conditions_ops.py`
