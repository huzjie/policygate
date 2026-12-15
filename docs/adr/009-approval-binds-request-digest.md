# ADR-009：审批绑定 request digest，不是 request_id

## 状态
已采纳（2026-12-15）

## 背景

`ASK` 决策生成一张待批单，人工批准后同一请求再 `check` 才放行。
问题：**「同一请求」怎么判定**？

`Request` 里有 `request_id`（每次构造随机生成）、`attempt`、`now`（时间戳）。
如果用 `request_id` 绑定审批：

- 攻击/误操作：有人拿到 `approval_id` 后改一下请求内容重发 → 审批还能用
- 或者：同一个请求因为重试生成了新 `request_id` → 审批失效

## 决策

审批绑定 **`request.digest()`** —— 对请求的语义内容做哈希，**排除**
`request_id`、`attempt`、`now` 三个字段：

```python
def digest(self):
    # 不含 request_id / attempt / now
    return sha256(canonical_json({
        "action": ..., "resource": ..., "principal": ...,
        "context": ..., "session": ...,
    }))
```

`ApprovalStore.find_valid_for(digest)` 按 `request_digest` 找有效审批。

## 理由

**绑定「意图」而不是「编号」**：

- 换个 `request_id` 重发：digest 相同 → 审批仍有效（这是对的，是同一次请求）
- 改请求内容重发：digest 不同 → 审批无效（必须重新审批，这是防越权）
- 换时间重试：digest 相同 → 未过期则仍有效（同一件事）

## 一次性消费

审批**消费后即失效**（`status = CONSUMED`）。第二次 `check` 同一 digest
会回到 `ASK`——审批是「这一次」的通行证，不是「这一类」的。

## 过期

`APPROVED` 也有 `expires_at`；过期的审批在 `find_valid_for` 里会被
标记为 `EXPIRED` 并跳过（不返回），即使状态还是 `APPROVED`。

## 代价

- `digest()` 的实现要小心「哪些字段算语义内容」——漏了 `context` 会
  导致「同一请求不同 context 复用审批」；多了 `now` 会让重试失效
- 审批不能被「批量授权」（一个审批覆盖多次调用）——这是有意为之

## 相关

- `policygate/contract/model.py:Request.digest`
- `policygate/store/approvals.py:ApprovalStore.find_valid_for`
- `examples/03_ask_approval.py`
