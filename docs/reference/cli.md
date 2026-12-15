# CLI 参考

```
python -m policygate [--config CONFIG] [--db DB] [--json] <command> ...
```

全局选项：

| 选项 | 说明 |
|---|---|
| `--config` / `-c` | 运行时配置 JSON 路径 |
| `--db` | 覆盖 `db_path` |
| `--json` | 以 JSON 输出（多数子命令） |
| `--version` | 打印版本 |

退出码：

| 码 | 含义 |
|---|---|
| 0 | 成功 / ALLOW |
| 1 | 一般错误（参数、IO、校验不通过） |
| 2 | 授权拒绝（check DENY） |
| 3 | 需要审批（check ASK） |

## init

```bash
python -m policygate init --dir ./my-gate --policy configs/presets/coding-agent.json
```

初始化数据库（建 `policygate.db`、`audit.jsonl`），可选加载策略文件。
`--config-out` 可写出配置文件。

## policy

```bash
python -m policygate policy validate <file>    # 静态校验
python -m policygate policy load <file>        # 加载（默认激活） --no-activate --note
python -m policygate policy list               # 列出所有版本（* 是当前激活）
python -m policygate policy show [--version N] # 显示某版本规则
python -m policygate policy activate <N>       # 激活指定版本
python -m policygate policy diff <A> <B>       # 对比两版本
python -m policygate policy export <file>      # 导出当前版本
```

## check / explain

```bash
python -m policygate check \
    --principal "codex=ops,viewer" \
    --action git.push \
    --resource "repo:acme/api" \
    --context '{"branch":"feature/x"}' \
    [--session S] [--chain a,b] [--now ISO] [--no-record] [--explain] [--json]

python -m policygate explain --principal ... --action ... --resource ...
```

| 选项 | 说明 |
|---|---|
| `--principal` | `pid` 或 `pid=role1,role2` |
| `--action` | `ns.verb[.sub]` |
| `--resource` | `kind:rid` |
| `--context` | JSON 对象 |
| `--session` | 会话 id |
| `--chain` | 逗号分隔委托链 |
| `--now` | 固定时间（重放用） |
| `--no-record` | 不写审计 |
| `--explain` | 输出解释报告 |

## approvals

```bash
python -m policygate approvals list
python -m policygate approvals approve <approval_id> --approver alice --comment "ok"
python -m policygate approvals deny <approval_id> --approver alice
python -m policygate approvals show <approval_id>
```

## sessions

```bash
python -m policygate sessions open <id> --principal codex [--ttl 600] [--max-calls 100]
python -m policygate sessions list
python -m policygate sessions revoke <id>
python -m policygate sessions close <id>
```

## audit

```bash
python -m policygate audit recent [--limit N]
python -m policygate audit history <request_id>
python -m policygate audit verify           # 校验 JSONL 链
python -m policygate audit stats
```

## replay / replay-batch

```bash
python -m policygate replay <request_id> [--version N]
python -m policygate replay-batch [--version N] [--limit N]
```

未给 `--version` → 用当前激活版本重放；显式给 → 在该版本下重放（验确定性）。

## doctor

```bash
python -m policygate doctor
```

跑全部 60 项自检（真写库、真求值、真跑审批）。

## lint

```bash
python -m policygate lint <file>
```

不阻断的软警告（conflict / shadowed / 过宽 permit）。

## eval

```bash
python -m policygate eval --cases configs/eval-cases.json
```

跑「请求 → 期望效果」用例表。

## serve

```bash
python -m policygate serve --transport stdio          # MCP stdio
python -m policygate serve --transport http --port 8787
```

## stats

```bash
python -m policygate stats [--json]
```

决策统计：总数、按 effect 分布、top forbid、top principal。
