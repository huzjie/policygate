# 快速上手

目标：从零到「一个 agent 的工具调用被 policygate 拦住/放行」，5 分钟。

## 1. 初始化

```bash
cd policygate
python -m policygate init --dir ./my-gate --policy configs/presets/coding-agent.json
```

会创建：

```
my-gate/
├── policygate.db    # SQLite：策略 / 决策 / 审批 / 会话 / 计数器
└── audit.jsonl      # 链式哈希审计
```

## 2. 用 CLI 做一次决策

```bash
python -m policygate --db ./my-gate/policygate.db check \
    --principal "codex=ops" \
    --action git.push \
    --resource "repo:acme/api" \
    --context '{"branch":"feature/x"}'
```

输出类似：

```
ALLOW req_9c59525e90a71707  permit push-feature-branch
```

退出码：`0` ALLOW / `2` DENY / `3` ASK。

再试一条会被拒绝的：

```bash
python -m policygate --db ./my-gate/policygate.db check \
    --principal "codex=ops" --action git.push \
    --resource "repo:acme/api" --context '{"branch":"main"}'
# DENY  req_xxxx  forbid forbid-push-main    (退出码 2)
```

## 3. 解释为什么

```bash
python -m policygate --db ./my-gate/policygate.db explain \
    --principal "codex=ops" --action git.push \
    --resource "repo:acme/api" --context '{"branch":"main"}'
```

输出会列出：有效角色 → 命中规则及其条件逐条真值 → 三段匹配但条件没过的候选。

## 4. 在 Python 里用

```python
from policygate import PolicyGate
from policygate.runtime.config import RuntimeConfig
from policygate.contract.model import Action, Principal, Resource

cfg = RuntimeConfig(db_path="./my-gate/policygate.db",
                    audit_jsonl="./my-gate/audit.jsonl")

with PolicyGate(cfg) as gate:
    gate.load_policy_file("configs/presets/coding-agent.json")
    ops = Principal("codex", frozenset({"ops"}))
    req = gate.build_request(ops, Action.parse("git.push"),
                             Resource("repo", "acme/api",
                                      attrs={"branch": "feature/x"}))
    d = gate.check(req)
    print(d.effect, d.reasons)
    if d.effect == "ALLOW":
        # 真正的工具调用放在这里
        ...
```

## 5. 接一个 agent

见 `docs/guides/integration.md`：

- MCP stdio：`python -m policygate serve --transport stdio`
- HTTP：`python -m policygate serve --transport http --port 8787`
- 适配器：`policygate.bridges.adapters.AgentLoopAdapter`

## 6. 跑一次全量验证

```bash
python scripts/verify_all.py
```

期望：9/9 通过。

## 下一步

- 读 `docs/reference/policy-language.md` 学策略怎么写
- 读 `configs/presets/*.json` 看现成的 7 份预设
- 读 `docs/adr/` 看每个设计决定背后的取舍
