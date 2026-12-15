# ADR-004：段级通配 —— `*` 恰好一段，`**` 零或多段

## 状态
已采纳（2026-12-15）

## 背景

用 `fnmatch` 的 `*`（翻成 `.*`）会跨分隔符。在授权里，「多匹配一段」
就是权限放大：

```
pattern: fs:read:*
value:   fs:read:/work/a/b.csv
```

`*` 被当成段内通配后，能匹配 `/work/a/b.csv` —— 一条「只读一个段」
的规则把一个目录树全放开了。

## 决策

按分隔符切段后逐段匹配（`split_segments` + `seg_match`）：

- 整段 `*`：匹配**恰好一段**（不跨分隔符）
- 整段 `**`：匹配**零个或多个段**
- 段内 `*`：匹配段内任意字符（可多个，可空）
- 段内 `?`：匹配单个字符

实现上：`_seg_inner(pattern, text)` 处理段内通配，`_seg_match` 先特判
整段 `*`，`seg_match` 处理 `**` 的跨段回溯。

## 理由

`fnmatch` 的 `*` 跨段是「方便」语义，在授权里「方便」= 「多放了几样东西」。
把 `*` 收紧到一段，`**` 显式给跨段，语义变成两层：

| 写法 | 含义 | 例子 |
|---|---|---|
| `git.*` | 一段 | `git.push` ✓ / `git.push.force` ✗ |
| `git.**` | 零或多段 | `git.push.force` ✓ |

## 两个分隔符

- **动作 / 主体**按 `.` 切段
- **资源**按 `:` 切段（`kind:rid`）

资源里 `rid` 本身可以带 `/`（`repo:acme/api`），`:` 切段后 `rid` 是**一个段**。
所以 `repo:*` 匹配 `repo:acme/api`（`*` 吃下 `acme/api` 这一整段），
要按 `/` 拆细必须写 `repo:acme/*`。

## 代价

- `fs:read:**` 里的 `**` 必须独占一段（按 `:` 切），否则加载时报错
- 资源按 `:` 分段意味着 `rid` 里的 `:` 会被切——文档里钉死「资源标识不要含 `:`」

## 相关

- `policygate/contract/glob_match.py`
- `policygate/contract/validate.py:_check_pattern`
- `examples/04_wildcards.py`
