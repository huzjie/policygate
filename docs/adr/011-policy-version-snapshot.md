# ADR-011：策略版本快照，content checksum 与规则顺序无关

## 状态
已采纳（2026-12-15）

## 背景

策略要能演进：加载新版本、激活、回滚、diff。
「同一份内容」需要一个指纹用来做缓存键和「内容是否变了」的判定。

## 决策

- 每次 `load` 产生一个新 `version`（自增整数）
- `content_checksum(policies)` 对**按 pid 排序后的规则**做哈希 →
  **与规则在文件里的顺序无关**
- `active_policy` 表单独存「当前激活哪个版本」（一个指针）
- 支持 `activate` / `rollback` / `diff_versions`

## 为什么 checksum 与顺序无关

同一组规则，重新排一下 json 数组顺序，内容没变——checksum 应该相同。
否则 diff 会显示一堆无意义的改动，评测缓存也会失效。

实现：`content_checksum` 先把 policies 按 pid 排序再哈希。

## 缓存键

`PolicyGate._get_evaluator()` 的缓存键是 **`"version:checksum"`**：

```python
cache_key = "%s:%s" % (version, checksum)
```

一开始只用 version 比较 → 「同版本号内容变了」不会重建 evaluator。
用 `version:checksum` 二者都要对才复用。

## 激活指针单独表

`active_policy` 只有一行（指向当前 version）。`activate(v)` 更新它。
回滚就是 `activate(old_version)` —— 不用重新 load。

## replay 与版本

`replay_one(conn, request_id, version=None)`：
- 未给 version → 用**当前激活版本**重放（「这个策略改动会怎样影响历史请求」）
- 显式给 version → 在该版本下重放（验证确定性：同一请求同一版本得到同一结果）

## 代价

- 每次 load 都存一份完整规则快照（空间不敏感，规则量小）
- checksum 依赖 canonical json 序列化（键排序）

## 相关

- `policygate/store/policies.py`
- `policygate/runtime/replay.py`
- `examples/09_policy_versioning.py`
