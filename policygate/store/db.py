"""SQLite 连接与迁移。

要点：
- ``connect(path)`` 永远返回一个已迁移到 SCHEMA_VERSION 的连接。
- 迁移用 ``PRAGMA user_version`` 判断，逐版本执行 MIGRATIONS，
  整段包在事务里 —— 迁移失败回滚，不留下半升级的库。
- 所有写操作都必须参数绑定（? 占位），这个项目里没有一处字符串拼 SQL。
"""

from __future__ import annotations

import os
import sqlite3
from typing import Optional

from .schema import DDL, MIGRATIONS, SCHEMA_VERSION


def connect(path: str) -> sqlite3.Connection:
    if path != ":memory:":
        parent = os.path.dirname(os.path.abspath(path))
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
    # check_same_thread=False：HTTP 桥接用 ThreadingHTTPServer，连接在
    # 主线程建、在请求线程用。并发靠 WAL + busy_timeout 兜底，
    # 写路径都是单语句原子更新，不加 Python 锁也能保证一致。
    conn = sqlite3.connect(path, timeout=10.0, isolation_level=None,
                           check_same_thread=False)  # 手动事务
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    migrate(conn)
    return conn


def current_version(conn: sqlite3.Connection) -> int:
    row = conn.execute("PRAGMA user_version").fetchone()
    return int(row[0]) if row else 0


def migrate(conn: sqlite3.Connection) -> int:
    """执行未应用的迁移，返回最终版本号。

    空库（version=0）先跑 DDL 再标到 version 3——DDL 里已经是最新结构，
    增量迁移只服务于「旧库升级」。
    """
    ver = current_version(conn)
    if ver >= SCHEMA_VERSION:
        return ver
    conn.execute("BEGIN")
    try:
        if ver == 0:
            # 不用 executescript：它会隐式 COMMIT，破坏事务边界
            # 空库(ver=0)时 DDL 全是 IF NOT EXISTS，重复跑也安全；
            # 旧库(1..2)升级必须先跑补列迁移再跑 DDL，因为 DDL 只含 CREATE。
            for stmt in _split_ddl(DDL):
                conn.execute(stmt)
            ver = SCHEMA_VERSION
            conn.execute("PRAGMA user_version=%d" % SCHEMA_VERSION)
        for v in range(ver, SCHEMA_VERSION):
            for stmt in MIGRATIONS.get(v, ()):
                try:
                    conn.execute(stmt)
                except sqlite3.OperationalError as exc:
                    if "duplicate column" not in str(exc).lower():
                        raise
            conn.execute("PRAGMA user_version=%d" % (v + 1))
        conn.execute("COMMIT")
        return SCHEMA_VERSION
    except Exception:
        conn.execute("ROLLBACK")
        raise


def _split_ddl(ddl: str):
    """按分号切语句。DDL 里没有字符串字面量含分号，切分是安全的。"""
    out = []
    for chunk in ddl.split(";"):
        stmt = chunk.strip()
        if stmt:
            out.append(stmt)
    return out


def get_meta(conn: sqlite3.Connection, key: str,
             default: Optional[str] = None) -> Optional[str]:
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row[0] if row else default


def set_meta(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO meta(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value))
