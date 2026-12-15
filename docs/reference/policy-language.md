# 策略语言参考

一份策略文件（JSON）结构：

```json
{
  "name": "coding-agent",
  "description": "可选说明",
  "roles": {"viewer": [], "ops": [], "admin": ["ops"]},
  "policies": [
    {"pid": "...", "effect": "permit|forbid|ask",
     "principal": "...", "action": "...", "resource": "...",
     "priority": 0, "conditions": [...], "description": "...", "tags": [...]}
  ]
}
```

## 规则（Policy）

| 字段 | 必填 | 说明 |
|---|---|---|
| `pid` | ✓ | 唯一 id（合法名：字母数字下划线横线点） |
| `effect` | ✓ | `permit` / `forbid` / `ask` |
| `principal` | ✓ | 主体 pattern，见下 |
| `action` | ✓ | 动作 pattern，按 `.` 分段 |
| `resource` | ✓ | 资源 pattern，按 `:` 分段 |
| `priority` | | 整数，同 effect 内打平手用（默认 0） |
| `conditions` | | 条件数组，**全合取**（AND） |
| `description` | | 人类可读说明 |
| `tags` | | 标签数组 |

## 组合顺序

```
forbid > ask > permit > 默认拒绝（DENY）
```

同一 effect 内比较 `priority`，再按 pid 排序（确定性）。

## principal

| 写法 | 含义 |
|---|---|
| `**` | 所有主体 |
| `*` | 所有主体（特判） |
| `role:<name>` | 拥有该角色（含继承）的主体 |
| `role.<name>` | 同上（点号形式） |
| `pid` 字面 | 主体 id 精确匹配 |
| `bot-*` 等 | 通配匹配 pid |

## action

格式 `ns.verb[.sub]`，按 `.` 分段。

| 写法 | 匹配 | 不匹配 |
|---|---|---|
| `git.push` | `git.push` | `git.push.force` |
| `git.*` | `git.push` | `git.push.force`、`git` |
| `git.**` | `git.push`、`git.push.force` | — |
| `**` / `*`（顶层） | 任意动作 | — |

**不做前缀放宽**：`git.push` 不覆盖 `git.push.force`（详见 ADR-003）。

## resource

格式 `kind:rid`，按 `:` 分段。

| 写法 | 匹配 |
|---|---|
| `repo:**` | `repo:acme/api`、`repo:x` |
| `repo:*` | `repo:acme/api`（`*` 吃下 `rid` 整段） |
| `repo:acme/*` | `repo:acme/api` |
| `repo:acme/api` | 精确 |
| `env:*` | `env:prod` |
| `**` | 任意资源 |

`rid` 里的 `/` 不是分隔符——`acme/api` 是一个段。

## 通配符

段级：

| 通配 | 含义 |
|---|---|
| `*`（整段） | 恰好一段 |
| `**`（整段） | 零或多段 |
| 段内 `*` | 段内任意字符（多个、可空） |
| 段内 `?` | 段内一个字符 |

`**` 必须整段（`a**b` 非法，加载时拒绝）。

## 条件（Condition）

```json
{"attr": "resource.attrs.branch", "op": "ne", "values": ["main"]}
```

| 字段 | 说明 |
|---|---|
| `attr` | 属性路径（见「属性环境」） |
| `op` | 运算符 |
| `values` | 值列表 |

所有条件**全合取**（AND）：任一不成立则整条不命中。

### 运算符

| op | 语义 | 候选 vs 值 |
|---|---|---|
| `eq` | 任一候选 == 任一期值 | any |
| `in` | 任一候选匹配任一期值 | any |
| `ne` | **所有**候选都不等于任一期值 | all |
| `not_in` | **所有**候选都不匹配任一期值 | all |
| `gt` / `gte` / `lt` / `lte` | 数值比较（需 1 个数字期值） | any |
| `between` | low <= x <= high（2 个数字） | any |
| `contains` | 候选包含子串 | any |
| `prefix` / `suffix` | 前缀 / 后缀 | any |
| `exists` | 属性存在（`values: [true]` 或 `[false]`） | — |

**否定运算符用全称量化**：`ne`/`not_in` 只有在「所有候选都不命中」时为真。
详见 ADR-006。

### 值级通配

在 `eq`/`in`/`ne`/`not_in` 的值里可以用通配（`value_match`）：

| 模式 | 语义 |
|---|---|
| `release/*` | 前缀 |
| `*.md` | 后缀 |
| `*secret*` | 包含 |
| `v?.x` | 段内通配（`?` 单字符，`*` 任意） |
| 其它 | 精确 |

## 属性环境

| 前缀 | 属性 |
|---|---|
| `action.` | `ns` / `verb` / `sub` / `name` |
| `principal.` | `pid` / `role` / `attrs.*` / `chain` / `delegator` / `untrusted` |
| `resource.` | `kind` / `rid` / `owner` / `tags` / `attrs.*` |
| `context.` | 任意键值（`risk`、`command`、`ticket`…） |
| `env.` | 环境变量（`env_vars` 配置） |
| `role.<name>` | 角色属性 |
| `time.` | `hour` / `weekday` / `iso` / `date`（来自 `request.now`） |

**属性值永远是列表**。单值输入 `context.risk = 2` 在求值时是 `[2]`。

**属性不存在**：`get_attr` 返回 `None`，条件按空候选求值
（肯定运算符 → False，否定运算符 → True）。用 `exists` 区分「不存在」与「空」。

## 角色

```json
"roles": {"ops": [], "admin": ["ops"]}
```

`admin` 继承 `ops` → 有 `admin` 的主体同时拥有 `admin` 和 `ops`。
环（`a → b → a`）在加载时拒绝。

## 静态校验

`validate_policies` 检查：

- pid 重复 / 非法
- effect 非法
- pattern 里的 `**` 必须整段
- 条件 op 与值个数匹配
- `permit ** ** **`（万能 permit）拒绝加载
- 条件 attr 根在已知命名空间内

`lint_warnings`（不阻断）检查：

- conflict（三要素相同、permit 与 forbid 并存）
- shadowed（permit 被更高优先级 forbid 覆盖）
- 过宽的 permit（`action: **` + `resource: **`）
- priority ≥ 1000 且无条件的 permit

## 风险

`context.risk` 0-4（`none/read/write/money/destructive`）：
- 基线由动词词表给出
- 参数含 `--force` / `-f` / `rm -rf` / `--hard` / `--no-verify` / `drop` / `truncate` / `wipe` → 拉到 4
- `tool_risk_overrides` 可按动词覆盖

## 示例

```json
{
  "pid": "push-feature-branch",
  "effect": "permit",
  "principal": "role:ops",
  "action": "git.push",
  "resource": "repo:**",
  "conditions": [
    {"attr": "resource.attrs.branch", "op": "ne", "values": ["main", "master", "release/*"]}
  ]
}
```
