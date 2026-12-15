# 扩展指南

## 加一条规则

1. 在 `configs/presets/*.json` 里加一条 policy（或用 `policy load` 加载新版本）
2. `python -m policygate policy validate <file>` 看有无硬错误
3. `python -m policygate lint <file>` 看有无软警告
4. 加上评测用例（`configs/eval-cases.json`）并跑 `policygate eval`

规则字段见 `docs/reference/policy-language.md`。

## 加一份预设

1. 复制 `configs/presets/coding-agent.json`，改 `name` 和 `policies`
2. `python tools/check_presets.py` 会校验：能被加载、无错误、非空、
   与其他预设 checksum 不同（防止复制粘贴忘了改）

## 加一个条件运算符

1. `policygate/contract/model.py` 的 `OPS` 元组里加名字
2. `policygate/engine/ops.py` 的 `evaluate_op` 里加分支
3. `policygate/engine/ops.py` 的 `explain_op` 通常无需改（通用串）
4. `policygate/contract/validate.py` 的 `_check_condition` 里加值个数校验
5. 在 `policygate/evals/groups/g_ops.py` 加自检
6. 在 `tests/test_ops.py` 加单测
7. 在 `docs/reference/policy-language.md` 和 `examples/05_conditions_ops.py` 补文档/示例

## 加一个 GateHook

```python
from policygate.runtime.gate import GateHook
from policygate.contract.model import Decision, DENY

class MyHook(GateHook):
    def before(self, request):
        if should_block(request):
            return Decision(effect=DENY, request_id=request.request_id,
                            reasons=("自定义约束: ...",))
        return None

gate.hooks.append(MyHook())
```

`before` 在策略 ALLOW 之后、返回之前调用；返回 Decision 则短路。

## 加一个自检

```python
from ...evals.groups._reg import reg

@reg("mymodule: what it checks")
def check_xxx():
    assert something
```

`doctor` 会跑全部注册项。组名用「模块: 说明」格式。
空注册表会抛 `RuntimeError`。

## 加一个 CLI 子命令

1. `policygate/cli/parser.py` 加 subparser
2. `policygate/cli/main.py` 加 `cmd_xxx` 函数并放进 `handlers` 字典

## 加一个 HTTP 端点

`policygate/bridges/http_server.py` 的 handler 里 `do_GET` / `do_POST`
加路径分支。保持「响应 JSON、不拼 HTML」。

## 加一个 MCP 工具

`policygate/bridges/mcp.py` 的 `TOOLS` 列表加工具描述，
`handle` 的 `tools/call` 分支加对应 `_tool_xxx`。

## 改策略语义前

先跑 `python scripts/verify_all.py` 确认全绿，改完再跑一次。
语义的变更会连带影响：
- `examples/`（12 个示例有断言）
- `configs/eval-cases.json`（12 条用例）
- `policygate/evals/groups/`（60 项自检）
- `tests/`（455 条单测）
