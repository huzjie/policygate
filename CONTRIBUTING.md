# 贡献指南

## 开始之前

```bash
git clone https://github.com/huzjie/policygate
cd policygate
python scripts/verify_all.py     # 确认基线全绿（9/9）
```

## 改代码的规矩

1. **先读 ADR**。`docs/adr/` 里每条设计决定都有代价分析，改语义前先看。
2. **跑全量门禁**：`python scripts/verify_all.py`。它跑的就是 CI 的全部门禁。
3. **分层方向不能破**：`contract → store → engine → runtime → bridges → cli`，
   `evals` 只被 cli / tools 调。`tools/check_layers.py` 会抓。
4. **零依赖**：只用标准库。`tools/check_deps.py` 会抓。
5. **测试是回归钉**：测试名写「修复的那句话」，别写 `test_foo_1`。

## 改什么要动哪里

| 改什么 | 改哪里 |
|---|---|
| 条件运算符 | `contract/model.py:OPS`、`engine/ops.py`、`contract/validate.py`、`evals/groups/g_ops.py`、`tests/test_ops.py`、`docs/reference/policy-language.md` |
| 规则预设 | `configs/presets/*.json`（`tools/check_presets.py` 会校验） |
| 评测用例 | `configs/eval-cases.json` |
| CLI 子命令 | `cli/parser.py` + `cli/main.py` |
| HTTP 端点 | `bridges/http_server.py` |
| MCP 工具 | `bridges/mcp.py` |
| 自检 | `evals/groups/g_*.py`（`@reg("组: 名称")`） |
| 配置字段 | `runtime/config.py:DEFAULTS` + `from_dict` 校验 + 测试钉死「改它行为要变」 |

## 提交信息

```
feat: 简短描述
fix: 修了什么
docs: 文档
test: 测试
```

## 设计原则（写代码时对照）

- **授权必须显式**（默认拒绝）
- **任何「方便」的通配语义 = 权限放大**，宁可不留
- **否定运算用全称量化**
- **出错 fail-closed，ERROR 单独成值**
- **决策是纯函数**：时间来自请求，不读墙钟
- **审计发生在返回之前**，即使决策是 ERROR
- **检查器在什么都没检测到时必须失败**
