# ADR-005：值级通配 —— 前缀 / 后缀 / 包含

## 状态
已采纳（2026-12-15）

## 背景

条件运算符（`eq` / `in` / `ne` / `not_in` …）的操作数看起来和段级 pattern
一样，但语义完全不同：

- 段级 `release/*` 被理解为「两段中的第二段叫 `*`」
- 值级 `release/*` 应该被理解为「以 `release/` 开头」

同一个字符串，两套语义。如果没有明确定义，就会出两种冲突：

1. 用户以为 `in` 是精确匹配，写了 `release/*`，结果被当成普通字符 → 不命中
2. 用户以为 `in` 支持通配，写了 `release/*`，结果恰好看懂了 → 命中

## 决策

`value_match(pattern, text)` 按固定顺序判断：

1. `pattern == "*"` → 全匹配
2. 不含 `*` 也不含 `?` → `==`
3. 以 `*` 结尾（且前面无 `*`）→ **前缀**：`release/*` 命中 `release/1.2`
4. 以 `*` 开头（且后面无 `*`）→ **后缀**：`*.md` 命中 `README.md`
5. 两头 `*`（`*x*`）→ **包含**：`*secret*` 命中 `my-secret-key`
6. 其余含通配（`v?.x` / `v*.x`）→ **段内通配**（`_seg_inner`）

## 理由

**「通配的语义」取决于它在哪个位置**。值级字段是一整个字符串（分支名、
角色名、工具名），不是分段路径。`release/*` 在值级几乎只可能理解为
「release 前缀」。

用户只需要记住一句话：**值级通配看两头星号**。

## 与段级 `match()` 的区别

- `match(pattern, text, sep=".")` 按分隔符切段 → 段级语义
- `value_match(pattern, text)` 不切段 → 值级语义

调用点：`engine/ops.py:_scalar_eq` 用 `value_match`。

## 代价

- 两套函数、两套语义，文档要讲清楚
- `v*.x` 在段级 `match` 和值级 `value_match` 行为不同（段级按 `.` 切后
  是两段 `v*` 和 `x`；值级视为段内通配）

## 相关

- `policygate/contract/glob_match.py:value_match`
- `policygate/engine/ops.py:_scalar_eq`
- `examples/04_wildcards.py`
