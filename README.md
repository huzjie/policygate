# policygate

**智能体工具调用的确定性授权网关** — 把「这个 agent 能不能做这件事」从提示词挪进确定性策略引擎。

模型可以想做什么，网关决定放不放行。

零第三方依赖 · 单文件 SQLite · 链式哈希审计 · 四值决策（ALLOW / ASK / DENY / ERROR）

---

```
151 文件 · 86 个 Python 文件 / 10540 行 · 455 条单测 · 60 项自检 · 12 条评测用例
7 份策略预设 / 51 条规则 · 17 篇 ADR · 12 个可跑示例 · 6 个运维工具
Docker · Kubernetes · Helm · nginx · systemd · 3 套 GitHub Actions
```

> 数字由 `python tools/audit_report.py` 统计（`python scripts/verify_all.py` 跑全部门禁）。

## 为什么需要它

2026 年下半年，「Agent 调工具」已经从演示走到生产，但授权这件事还停在两处：

1. **写在提示词里** — "不要 push 到 main 分支" 写进 system prompt。模型可能不听，用户也可能绕过去。
   提示词是建议，不是边界。
2. **写在代码的 if 里** — `if action == "delete_repo": raise`。能防住一条，防不住第 40 条；
   加一条规则要改代码、发版、等评审；出事之后翻日志只能翻到一句 "工具被拒绝"。

真正要回答的问题其实很朴素：**这个主体、对这份资源、做这个动作，此刻放不放行？**
一份 51 条规则、7 个角色、4 种结果的策略，用 if 写能写，但没法审、没法测、没法回滚、没法回答「为什么放行了」。

**policygate 做的事**：把授权决策抽成一个确定性函数

```
decide(principal, action, resource, context) → ALLOW | ASK | DENY | ERROR
```

决策只依赖策略文件与请求，**不调模型、不看时钟、不看随机数**。同一份请求重放 100 次结果相同——
这是「可审计」的物理前提。策略以 JSON 文件描述，版本化落库，可 diff、可回滚、可重放。

## 30 秒上手

```bash
# 1. 初始化（建库 + 写默认配置）
python -m policygate init --dir ./my-gate --policy configs/presets/coding-agent.json

# 2. 用 CLI 做一次授权决策
python -m policygate --db ./my-gate/policygate.db check \
    --principal "codex=ops,viewer" --action git.push --resource "repo:acme/api" \
    --context '{"branch":"feature/x"}'
# → ALLOW req-xxxx  ... 退出码 0

python -m policygate --db ./my-gate/policygate.db check \
    --principal "codex=ops" --action git.push --resource "repo:acme/api" \
    --context '{"branch":"main"}'
# → DENY  req-xxxx  forbid=forbid-push-main  退出码 2

# 3. 解释一次决策
python -m policygate --db ./my-gate/policygate.db explain \
    --principal "codex=ops" --action repo.delete --resource "repo:acme/api"
```

## 核心概念：四值决策

| 结果 | 含义 | 何时发生 |
|---|---|---|
| `ALLOW` | 放行 | 至少有一条 `permit` 命中，且没有任何 `forbid` 命中 |
| `DENY` | 拒绝 | 有 `forbid` 命中，或没有任何规则命中（默认拒绝） |
| `ASK` | 需人工审批 | 没有 `forbid`，有 `ask` 命中且无 `permit` 命中（或 `ask` 优先级更高） |
| `ERROR` | 求值出错 | 策略求值过程中抛出异常（fail-closed） |

**组合规则严格优先级**：`forbid > ask > permit > 默认拒绝`。

`ALLOW` 是最严格的结果——只有存在正向授权且没有任何否决才成立。
这跟很多策略引擎的「默认允许 + 规则禁止」是反的：**授权必须显式**。
漏写一条 `forbid` 最多是「该拒的放了」，漏写一条 `permit` 是「该放的全拒了」——后者会在开发第一天就被发现并修好。

`ERROR` 单独成值而不是合并进 `DENY`：两者对外都拒绝，但运维上要区分——
`DENY` 是策略正常工作，`ERROR` 是策略本身坏了（条件引用了不存在的属性、比较了不可比的类型）。
`ERROR` 必须报警，否则策略在「静默拒绝一切」的状态下运行，直到有人报障才发现。

## 策略语言

一份策略文件（`configs/presets/*.json`）长这样：

```json
{
  "name": "coding-agent",
  "roles": {"viewer": [], "ops": [], "admin": ["ops"]},
  "policies": [
    {
      "pid": "push-feature-branch",
      "effect": "permit",
      "principal": "role:ops",
      "action": "git.push",
      "resource": "repo:**",
      "conditions": [
        {"attr": "resource.attrs.branch", "op": "ne", "values": ["main", "master", "release/*"]}
      ]
    },
    {
      "pid": "forbid-push-main",
      "effect": "forbid",
      "principal": "**",
      "action": "git.push",
      "resource": "repo:**",
      "priority": 20,
      "conditions": [
        {"attr": "resource.attrs.branch", "op": "in", "values": ["main", "master", "release/*"]}
      ]
    }
  ]
}
```

三要素 + 条件，每一处语义都是刻意收紧的：

### 主体：`principal`

- `**` 匹配所有主体
- `role:<name>` 匹配拥有该角色的主体（角色继承展开后）
- `pid` 精确匹配主体 ID
- `role.x` 读「角色定义里挂的属性」（角色定义可带 attrs）

### 动作：`action` — 段级精确，不做前缀放宽

动作是 `ns.verb[.sub]`（如 `git.push`、`git.push.force`、`repo.delete`）。
按 `.` 切成段，**逐段精确匹配**：

- `git.push` 只匹配 `git.push`，**不匹配 `git.push.force`**
- 想让 `git.push.force` 也命中，必须写 `git.push.**` 或 `git.push.*`

这条规则是被踩出来的。曾经为了让 `git.*` 覆盖子动作，做了一个「同族放宽」——
结果 `forbid git.push` 拦不住 `git.push.force`，一条否决规则被一个后缀绕过去了。
**任何「约等于同一族」的便利语义，放在授权里都是权限放大。**

### 资源：`resource` — `kind:rid`

资源是 `kind:rid`（如 `repo:acme/api`、`env:prod`、`fs:/etc/passwd`），
按 `:` 切段，`kind` 与 `rid` 分开匹配。预设里最常见的是 `repo:**` / `env:*`。

### 通配符：三层语义，三层不同

| 层 | 位置 | `*` | `**` |
|---|---|---|---|
| 段级 | `action` / `resource` / `principal` | **恰好一段** | **零或多段** |
| 段内 | 同一段里的 `*` `?` | 任意字符 | — |
| 值级 | 条件运算符 `in`/`eq` 等里的值 | 规则不同（见下） |

最反直觉的一块：**条件值里的通配**。条件运算符的操作数不是 pattern，而是「候选集合」。
为了避免「我以为 `in` 是精确匹配，结果 `*` 被当成了普通字符」和「我以为 `in` 支持通配，结果它不支持」
两种冲突，四条确定规则按顺序判定：

- 尾 `*` 是前缀匹配：`release/*` 匹配 `release/1.2`
- 头 `*` 是后缀：`*.md` 匹配 `README.md`
- 两头 `*` 是包含：`*secret*` 匹配 `my-secret-key`
- 其余含 `*`/`?` 的（如 `v?.x`、`v*.x`）走**段内通配**：`v?.x` 匹配 `v1.x`

这也是为什么资源段用 `:` 分段而不是 `/`：`fs:read:**` 里的 `**` 独占一段才有意义，
而 `/etc/passwd` 这种路径里的 `:` 很少。`**` 必须独占一段，否则加载时就报错。

### 条件运算符

`ops = eq, ne, in, not_in, gt, gte, lt, lte, contains, prefix, suffix, exists, between`

全部是**全称量化**语义——多值属性上的否定运算是「**所有候选都不等于任何期望值**」：

```
resource.attrs.branch = ["main", "release/1.2"]
ne ["main"]  →  FALSE（`release/1.2` 也不等于 `main`，但第一个等于，全称不成立）
```

等等——不对。`in` 是「**任一候选等于任一期望值**」，`ne` / `not_in` 是「**所有候选都不等于任何期望值**」。
写错了这一条，就会出现「branch 是列表时 `ne main` 仍放行」的越权。
属性的值**永远是列表**（单值输入在归一化时包成单元素列表），这样 `in`/`ne` 的语义对所有属性统一。

### 属性环境

| 前缀 | 可读属性 |
|---|---|
| `action.` | `ns` / `verb` / `sub` / `name` |
| `principal.` | `pid` / `role` / `attrs.*` / `chain` / `delegator` / `untrusted` |
| `resource.` | `kind` / `rid` / `owner` / `tags` / `attrs.*` |
| `context.` | 调用方传入的键值（`risk`、`command`…） |
| `env.` | 环境变量（策略里显式声明才读） |
| `role.<name>` | 角色定义里挂的属性 |
| `time.` | `hour` / `weekday` / `iso` / `date`（来自请求的 `now`，不是墙钟） |

`time.*` 来自请求自带的 `now` 而不是 `datetime.now()`，同样是为了可重放。
同一个请求在第二天重放，结论必须跟当天做出时一致。

### 风险分级 0-4

`none / read / write / money / destructive`。
动词词表给出基线（`read`=1、`push`=2、`delete`=4），参数会**升级**基线：

- `--force` / `-f` / `rm -rf` / `--hard` → 风险 +1
- `tool_risk_overrides` 可按工具覆盖
- 条件里用 `context.risk` 判断（`{"attr": "context.risk", "op": "lte", "values": [2]}`）

这样「同是 `shell.exec`，带 `--force` 的放行条件是另一个」就写进策略，而不是写进注释。

## 审计与追溯

每一次 `check` 都会被记录：请求原文、四值结果、命中规则、延迟、策略版本。
**决策是链式哈希的 JSONL**（`audit.jsonl`）：

```
{ "prev": "<上一条 digest>", "payload": {...}, "digest": "sha256(prev|payload)" }
```

- 改一行，它后面的每一行 `prev` 都对不上
- 删一行，`verify_chain` 发现跳号与断链
- 重排一行，同样断链

`audit.replay` 支持用**当前激活版本**重放历史请求（默认）或指定版本（验证确定性）——
把「上周的某个决定」拿到今天的策略下重放一遍，就知道新策略会对它做什么。
这是策略改动的回归测试：`diff_under_new_policy` 列出「改了之后哪些请求会从 ALLOW 变 DENY」，
上线前就能看到影响面。

## 审批与会话

- **ASK 不会自动放行**：`approvals` 落库，状态机 `PENDING → APPROVED → CONSUMED / DENIED / EXPIRED`。
- 审批绑定 `request_digest`（不含 `request_id`/`attempt`/`now`）：换个 request_id 重发**不能复用**审批。
  这是防「审批了一批、然后反复重放同一请求」。
- 审批**一次性消费**，过期的 `APPROVED` 失效。
- 会话带 TTL 与预算：`max_calls`、`max_risk_sum`、`max_deny`，超了自动拒。
  ALLOW 才扣预算，DENY 不扣。

## 对外接口

| 方式 | 入口 | 说明 |
|---|---|---|
| CLI | `python -m policygate <cmd>` | `check/explain/policy/approvals/sessions/audit/replay/serve/stats/doctor/eval` |
| MCP stdio | `python -m policygate serve --transport stdio` | JSON-RPC 2.0，4 个工具：`check/explain/stats/version` |
| HTTP | `python -m policygate serve --transport http --port 8787` | `/v1/check` `/v1/explain` `/v1/execute` `/v1/stats` `/v1/policy` `/healthz` |
| Python | `from policygate import PolicyGate` | `check()` / `execute()` / `explain()` / `reload()` |
| 适配器 | `bridges.adapters.AgentLoopAdapter` / `decorate` | 把工具表包成「先过网关再调用」 |

一个 Claude/Cursor 类代码代理接进来只要三步：

```python
from policygate import PolicyGate
from policygate.bridges.adapters import AgentLoopAdapter
from policygate.contract.model import Action, Principal, Resource

gate = PolicyGate(cfg)
gate.load_policy_file("configs/presets/coding-agent.json")

reg = ToolRegistry()
reg.register("git_push", "git.push", lambda a: Resource("repo", a["repo"]))
reg.register("repo_delete", "repo.delete", lambda a: Resource("repo", a["repo"]))

adapter = AgentLoopAdapter(gate, reg, Principal("codex", frozenset({"ops"}), {}),
                           tool_handlers={"git_push": push, "repo_delete": delete})
adapter.call("git_push", {"repo": "acme/api"})     # 无分支属性 → ALLOW
adapter.call("repo_delete", {"repo": "acme/api"})  # 策略是 ASK → 抛 ApprovalRequiredError
# 被 forbid 时抛 ToolDeniedError（decision.matched_forbid 里是那条规则）
```

## 可复用的工程要点

1. **把授权做成纯函数，再谈别的。** 决策 = f(principal, action, resource, context, policies)。
   没有时钟、没有随机数、没有状态。重放、diff、审计、回归全从这个性质里长出来。
   一旦它依赖 `datetime.now()` 或某个全局 flag，上面所有能力都不成立。

2. **四值里给「出错」单列一位。** 把异常合并进 DENY 省事，但你会失去「策略本身坏了」的信号。
   `ERROR` 对应 fail-closed + 告警，`DENY` 对应正常拒绝。运维上完全是两件事。

3. **组合规则要能被「一眼算出来」。** `forbid > ask > permit > 默认拒绝` 加 `priority` 打平手。
   复杂优先级表最后没人能预测结果，也就没人敢改策略。

4. **通配符分层写死，别用同一套语义。** 段级 `*`（恰好一段）和值级 `*`（前缀）长得一样但行为不同——
   与其统一成一个含糊的规则，不如显式区分并在文档里钉死。

5. **否定运算用全称量化。** 多值属性上的 `ne` 要「所有候选都不匹配」，否则一个列表就绕过了把关。
   这是最容易写反、也最容易被利用的一条。

6. **审计日志做链式哈希而不是加一个「防篡改」字段。** 链的验证成本 O(n)，但能检出「删一行」「改一行」
   「重排一行」三种篡改。一行 `append-only` 的 JSONL 就够了，不需要区块链。

7. **审批绑定请求摘要，而不是 request_id。** 摘要不含 request_id / attempt / now——
   同一请求换个 id 重发，审批不能复用；同一请求换个时间重试，审批还能用（未过期时）。

8. **策略版本化落库，激活指针单独存。** `content_checksum` 与规则顺序无关，
   同一份内容永远同一个校验和 → 评测缓存键和 diff 都稳定。

9. **分层依赖用脚本扫 AST 强制，不靠 code review。** `contract` → `store` → `engine` →
   `runtime` → `bridges` → `cli`。`tools/check_layers.py` 必须扫到 >0 个 import 才报 OK，
   否则检查器自己坏了却报告全绿——**一个在什么都没检测到时报告成功的检查器是负资产**。

10. **自检用注册表而不是一个 if 链。** `@register("组: 名称")` 装饰器，`doctor()` 跑全部。
    空注册表直接抛错。每条自检是真写库、真求值、真跑审批状态机，不是「文件存在」。

11. **配置用 JSON 而不是 YAML。** 零依赖的代价，但换来的是 `notes`/`description` 字段能承载理由，
    而且程序能读它——「为什么这样配」成为可展示的数据，不是注释。

12. **`replay` 默认用当前激活版本。** 一开始我用「当时记录的版本」，那重放永远跟记录一致，
    看不出新策略的影响。要用新版本对旧请求重放才有意义；显式传 version 才验确定性。

## 目录结构

```
policygate/
├── contract/          纯数据与纯函数：模型、通配、四值组合、角色、schema、校验
├── store/             SQLite 落盘：db、policies 版本、audit 链、approvals、sessions、budgets
├── engine/            策略求值：context 环境、ops 运算符、matcher 匹配、evaluator、risk、explain
├── runtime/           编排：gate 门面、config、errors、sessions、approvals、stats、replay
├── bridges/           对外：protocol、mcp（stdio）、http_server、adapters
├── cli/               命令行：parser、main
└── evals/             自检与评测：registry、groups（60 项）、cases
configs/presets/       7 份策略预设（51 条规则）
configs/eval-cases.json 12 条评测用例
examples/              12 个可跑示例
tools/                 6 个运维工具（依赖/分层/预设/schema/健康检查/规模报告）
scripts/verify_all.py  一条命令跑完所有门禁
deploy/                docker / k8s / helm / nginx / systemd
docs/                  14 篇 ADR + guides + reference
```

## 验证

```bash
python scripts/verify_all.py          # 全部门禁（约 30s）：455 单测 / 60 自检 / 12 评测 / 依赖 / 分层 / 预设 / schema / 健康检查 / 12 示例
make check                            # 同上（make 可用时）
```

单项：

```bash
python -m unittest discover -s tests -q    # 455 tests
python -m policygate doctor                # 60/60 自检
python -m policygate eval --cases configs/eval-cases.json   # 12/12
python tools/check_deps.py                 # 零第三方依赖
python tools/check_layers.py               # 分层方向
python tools/check_presets.py              # 7 份预设合法且互不相同
python tools/check_schema.py               # SQLite schema 与期望列一致
python tools/healthcheck.py                # 端到端冒烟
```

## 文档

- `docs/reference/cli.md` — 全部子命令、参数、退出码
- `docs/reference/policy-language.md` — 策略文件全量语法：三要素、通配、条件、属性环境
- `docs/reference/api.md` — Python API 与 HTTP/MCP 接口
- `docs/guides/quickstart.md` — 接入一个 agent 的最小路径
- `docs/guides/integration.md` — MCP / HTTP / 适配器三种集成方式
- `docs/guides/deployment.md` — Docker / K8s / Helm / systemd 部署
- `docs/adr/` — 14 篇架构决策记录（为什么这样设计、代价是什么）

## 限制

- 单机、单库：SQLite 单文件，WAL 模式。够用一个人/一个小团队的 agent 授权；
  多副本部署需要把 `db_path` 放到共享卷，或换成外置存储（`GateStore` 是抽象层，替换点在 `runtime/gate.py`）。
- 不做认证：HTTP 桥接假定前面有反向代理（`deploy/nginx/policygate.conf` 给了示例）。
  MCP 走 stdio，天然只有本地进程。
- 不做策略「自动生成」：策略是人写的，用 `lint` 和 `eval` 守卫。**授权规则不能交给模型生成**——
  模型会写出看起来合理、但该拦的没拦的规则。

## License

MIT
