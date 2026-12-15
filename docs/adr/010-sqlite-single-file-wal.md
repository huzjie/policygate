# ADR-010：SQLite 单文件，WAL 模式，check_same_thread=False

## 状态
已采纳（2026-12-15）

## 背景

需要落盘的东西：策略版本、决策审计、审批单、会话、计数器。
选项：

1. 每种一个 JSON 文件
2. SQLite 单文件
3. 外部数据库（Postgres/SQLite 服务）

零依赖约束下，选项 3 排除。选项 1（多 JSON 文件）并发写麻烦、
一致性难保证。

## 决策

**SQLite 单文件**，`WAL` 模式，`isolation_level=None`（手动事务），
`check_same_thread=False`，`PRAGMA user_version` 做 schema 迁移。

表：`meta` / `policy_sets` / `active_policy` / `requests` / `decisions` /
`approvals` / `sessions` / `counters`，`SCHEMA_VERSION = 3`。

## 三个关键参数

- **`WAL`**：读写并发不互斥，适合「读多写少」的授权查询
- **`isolation_level=None`**：手动控制事务边界（迁移时要整段 DDL 在一个事务里）
- **`check_same_thread=False`**：HTTP 服务用 `ThreadingHTTPServer`，
  每个请求一个线程共用同一个连接 → 必须关掉线程检查

## 为什么要 `check_same_thread=False`

HTTP 桥接是 `ThreadingHTTPServer`（每请求一线程）。默认 SQLite 连接
只能在创建它的线程用，否则 `sqlite3.ProgrammingError`。

`ThreadingHTTPServer` 的请求处理调用 `gate.check` → 用连接 → 跨线程报错。
打开 `check_same_thread=False` 解决（连接内部用 `busy_timeout` 兜底）。

## Guard

`tools/check_schema.py` 建真实库后核对 `PRAGMA table_info` 与
`all_columns()` 期望列清单。加了列忘了写迁移会被它抓到。

## 迁移

`store/db.py:migrate`：`user_version == 0` 跑 `DDL` 设 version；
否则逐版本跑 `MIGRATIONS`。DDL 拆成单条语句（不用 `executescript`）
以便在一个事务内完成。

## 代价

- 单机单文件：多副本部署需要共享卷或换外置存储（`GateStore` 是抽象层）
- 并发写有锁竞争（WAL 下读不阻塞，写串行）

## 相关

- `policygate/store/db.py`
- `policygate/store/schema.py`
- `tools/check_schema.py`
