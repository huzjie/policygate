# ADR-003：动作匹配按段精确，不做「同族前缀」放宽

## 状态
已采纳（2026-12-15）

## 背景

动作是 `ns.verb[.sub]`，例如 `git.push` 和 `git.push.force`。

第一版为了让「`git.*` 覆盖 `git.push` 和 `git.push.force`」这种直觉成立，
曾让 `git.push` 也顺带命中 `git.push.force`（「同一族」的近似）。

## 决策

**逐段精确匹配**，不做前缀放宽：

- `git.push` 只匹配 `git.push`，**不匹配** `git.push.force`
- `git.*` 匹配 `git.push`，但不跨段
- `git.**` 跨段，匹配 `git.push.force`
- `*` 只占一段；顶层 `"*"` / `"**"` 是「任意动作」的全称特判

## 理由

**自检抓到过一次真实越权**：`viewer` 的 `git.*` 意外放行了一次 `git.push.force`。
根因就是「同族放宽」：

```
seg_match(["git","*"], ["git","push","force"])
  → 直觉上「* 覆盖 push.force」→ 权限放大
```

这跟「读一堆配置」的宽容场景不同——**授权里任何『约等于同一族』的便利语义
都是权限放大**。宁可让规则写烦一点（要覆盖子动作就写 `git.**`），
也不能让一条规则意外覆盖它没写的东西。

## 对 `match()` 顶层 `*` 的处理

`glob_match.match("*", "a.b")` 返回 `True`，因为顶层 `*` 是「任意串」的
全称特判，**不按段算**。这是为了兼容「action: '*'」这类「该字段不限」的写法。
段内的 `*`（`git.*`）仍然是「恰好一段」。

## 代价

- `git.push` 不能覆盖 `git.push.force`，要覆盖必须显式写 `git.**` 或 `git.push.*`
- 读起来「反直觉」一次，但反直觉的方向是**收紧**而不是放宽——这是可接受的

## 相关

- `policygate/engine/matcher.py:_match_action`
- `policygate/contract/glob_match.py:seg_match`
- `examples/04_wildcards.py`
