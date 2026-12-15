# ADR-008：链式哈希审计，append-only JSONL

## 状态
已采纳（2026-12-15）

## 背景

审计日志要能回答「**这条决策被改过吗**」。
常见做法：

1. 普通日志 + 一个「只追加」约定 —— 改文件不会被发现
2. 数据库带 `updated_at` —— 改一行不会留下痕迹
3. 区块链 —— 太重

## 决策

**链式哈希 JSONL**：每行 `{prev, payload, digest}`，其中

```
digest = sha256(canonical_json(payload) + "|" + prev_or_GENESIS)
```

- 第一条 `prev = "GENESIS"`
- 之后 `prev = 上一条的 digest`
- 每行带 `seq`（序号）帮助发现跳号

`verify_chain(path)` 逐行验证：seq 连续、`prev` 链对、`digest` 对。
返回 `(ok, problems)`，`problems` 是问题描述列表。

## 理由

**三种篡改都能检出**（示例 07 演示）：

| 篡改 | 怎么被检出 |
|---|---|
| 改一行 payload | 该行 digest 对不上 |
| 删一行 | 下一条的 seq 跳号（`1 → 3`）且 prev 断链 |
| 重排一行 | prev 链断 |

**不需要区块链**：`verify_chain` 成本 O(n)，单文件、单进程足够；
「某人能不能改整条链」不在威胁模型里（能改文件的人本来就能重算全链）。
链式哈希的目的是「发现非授权改动」，不是「防作者本人」。

## 格式

```json
{"prev":"GENESIS","seq":1,"payload":{"kind":"decision","effect":"ALLOW",...},"digest":"ab12..."}
{"prev":"ab12...","seq":2,"payload":{...},"digest":"cd34..."}
```

`payload` 用 `canonical_json` 序列化（键排序、无多余空格），
保证「同样的 payload 得到同样的 digest」。

## 写入时机

**审计必须发生在返回之前**——`gate.check` 里最后一步是 `audit.record_*`，
即使决策是 `ERROR` 也要记。「出事那天没日志」比没有日志更糟。

## 代价

- 每行多 64+ 字节的 digest
- 单文件写入，多进程并发需要锁（当前单进程 + SQLite WAL）

## 相关

- `policygate/store/audit.py`
- `examples/07_audit_chain.py`
