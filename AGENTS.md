# AGENTS.md — 给 AI 编程助手的项目说明

## 这是什么

`policygate` 是「智能体工具调用的确定性授权网关」：
把「这个 agent 能不能做这件事」从提示词挪进确定性策略引擎。
决策 = f(principal, action, resource, context, policies)，纯函数、可重放、可审计。

## 快速命令

```bash
python -m unittest discover -s tests -q          # 455 单测
python -m policygate doctor                      # 60 项自检
python -m policygate eval --cases configs/eval-cases.json   # 12 条评测用例
python scripts/verify_all.py                     # 一条命令跑完全部门禁（约 26s）
python tools/audit_report.py                     # 规模报告
```

改代码后**必须**跑 `python scripts/verify_all.py`，它跑的就是 CI 的全部门禁。

## 分层（依赖只能向上）

```
contract (0)  →  store (1)  →  engine (2)  →  runtime (3)  →  bridges (4)  →  cli (5)
```

- `contract`：纯数据 + 纯函数（model / glob_match / verdict / roles / schema / validate）
- `store`：SQLite 落盘（db / policies / audit / approvals / sessions / budgets）
- `engine`：求值（context / ops / matcher / evaluator / risk / explain）
- `runtime`：门面与编排（gate / config / errors / sessions / approvals / stats / replay）
- `bridges`：对外（protocol / mcp / http_server / adapters）
- `cli`：命令行（parser / main）
- `evals`：自检与评测（**只被 cli / tools 调用**，生产路径不得 import）

`tools/check_layers.py` 扫 AST 强制这一点。扫到 0 个 import 会 FAIL（检查器自己坏了
不能报告全绿）。

## 不能改的东西（违反会破坏语义）

1. **组合顺序** `forbid > ask > permit > 默认拒绝`（`contract/verdict.py:combine`）
2. **动作匹配按段精确**，不做前缀放宽（`engine/matcher.py:_match_action`）
3. **段级 `*` 恰好一段、`**` 零或多段**（`contract/glob_match.py`）
4. **否定运算符全称量化**（`engine/ops.py:evaluate_op`）
5. **求值异常 fail-closed → ERROR**（`engine/evaluator.py:evaluate`）
6. **审计链 digest = sha256(prev | payload)**（`store/audit.py`）
7. **审批绑定 request.digest()**（不含 request_id/attempt/now）
8. **配置字段必须被使用**（加了不读 = 最阴的 bug）

每一条在 `docs/adr/` 里都有对应的 ADR。

## 改动流程

- 改语义 → 先读相关 ADR → 改代码 → 改 `evals/groups/` 自检 + `tests/` 单测
  + `examples/` 示例 + `configs/eval-cases.json` 用例 → 跑 `verify_all.py`
- 加规则预设 → 放 `configs/presets/` → `tools/check_presets.py` 会校验
  能被加载、无错误、非空、与其他预设 checksum 不同
- 加 CLI 子命令 → `cli/parser.py` + `cli/main.py` 的 `handlers` 字典
- 加网络接口 → `bridges/http_server.py`；加 MCP 工具 → `bridges/mcp.py`

## 约定

- **零第三方依赖**（标准库 only）。`tools/check_deps.py` 扫 AST 强制。
- 配置用 JSON，不用 YAML；理由写在 `notes` / `description` 字段里（数据可被程序读）。
- 时间一律来自 `Request.now`，不用 `datetime.now()`（可重放的前提）。
- 错误信息写中文，带原因（给用户看，不是给日志看）。
- 测试的名字就是被修复 bug 的那句话（回归钉）。

## 常见陷阱

- **`Resource(..., attrs={})`**：`attrs` 是关键词参数，位置参数是 `key` 顺序
  （`kind, rid, attrs, owner, tags`）—— 第 3 个位置是 `attrs`，不要以为它是 `owner`。
- **`glob_match.match()` 默认 `sep="."`**：资源模式用 `sep=":"`。
- **顶层 `"*"` / `"**"`** 是「任意」特判，不按段算。
- **`check` 退出码**：0 ALLOW / 1 一般错误 / 2 DENY / 3 ASK。
- **`replay_one(conn, rid)`** 未给 version 时用当前激活版本；给 version 才验确定性。
- **`tool_risk_overrides`** 是引擎模块级状态（`set_overrides`），gate 构造时注入。
