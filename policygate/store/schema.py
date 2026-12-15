"""SQLite 表结构与迁移。

设计原则：
- 只用标准库 sqlite3，单文件，WAL 模式，写串行读并发。
- 决策日志 (decisions) 与请求 (requests) 分表：日志是 append-only，
  请求是去重表（同一 request_id 只记一次，attempt 递增）。
- 策略集按「版本」快照存 (policy_sets)：评估时加载的是某一版本的
  不可变快照，热更新只改 active 指针，绝不原地改正在被读的集合。
"""

from __future__ import annotations

SCHEMA_VERSION = 3

DDL = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_sets (
    version     INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    source      TEXT NOT NULL DEFAULT '',
    checksum    TEXT NOT NULL,
    policy_count INTEGER NOT NULL DEFAULT 0,
    policies_json TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    note        TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS active_policy (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS requests (
    request_id  TEXT PRIMARY KEY,
    digest      TEXT NOT NULL,
    session     TEXT NOT NULL DEFAULT '',
    principal   TEXT NOT NULL,
    action      TEXT NOT NULL,
    resource_kind TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    attempt     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS decisions (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id   TEXT NOT NULL,
    effect       TEXT NOT NULL,
    policy_version INTEGER NOT NULL DEFAULT 0,
    fingerprint  INTEGER NOT NULL,
    decision_json TEXT NOT NULL,
    request_json TEXT NOT NULL,
    created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id  TEXT PRIMARY KEY,
    request_id   TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    status       TEXT NOT NULL,
    approver     TEXT NOT NULL DEFAULT '',
    comment      TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    decided_at   TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id   TEXT PRIMARY KEY,
    principal    TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    revoked      INTEGER NOT NULL DEFAULT 0,
    calls_used   INTEGER NOT NULL DEFAULT 0,
    budget_json  TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS counters (
    scope        TEXT NOT NULL,
    key          TEXT NOT NULL,
    value        INTEGER NOT NULL DEFAULT 0,
    updated_at   TEXT NOT NULL,
    PRIMARY KEY (scope, key)
);

CREATE INDEX IF NOT EXISTS idx_decisions_request ON decisions(request_id);
CREATE INDEX IF NOT EXISTS idx_decisions_effect  ON decisions(effect);
CREATE INDEX IF NOT EXISTS idx_decisions_created ON decisions(created_at);
CREATE INDEX IF NOT EXISTS idx_requests_session  ON requests(session);
CREATE INDEX IF NOT EXISTS idx_approvals_status  ON approvals(status);
CREATE INDEX IF NOT EXISTS idx_approvals_request ON approvals(request_id);
"""

#: 逐版本增量迁移脚本。key 是「从该版本升到 +1 要执行的语句」。
MIGRATIONS = {
    1: [
        "ALTER TABLE decisions ADD COLUMN fingerprint INTEGER NOT NULL DEFAULT 0",
    ],
    2: [
        "ALTER TABLE approvals ADD COLUMN request_digest TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE sessions ADD COLUMN calls_used INTEGER NOT NULL DEFAULT 0",
    ],
}


def all_columns() -> dict:
    """给 tools/check_schema.py 用的期望列清单。"""
    return {
        "decisions": ["seq", "request_id", "effect", "policy_version",
                      "fingerprint", "decision_json", "request_json",
                      "created_at"],
        "requests": ["request_id", "digest", "session", "principal", "action",
                     "resource_kind", "resource_id", "attempt", "created_at",
                     "last_seen_at"],
        "approvals": ["approval_id", "request_id", "request_digest", "status",
                      "approver", "comment", "created_at", "expires_at",
                      "decided_at"],
        "sessions": ["session_id", "principal", "created_at", "expires_at",
                     "revoked", "calls_used", "budget_json"],
        "policy_sets": ["version", "name", "source", "checksum",
                        "policy_count", "policies_json", "created_at", "note"],
    }
