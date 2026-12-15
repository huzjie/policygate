#!/usr/bin/env python3
"""SQLite schema 守门：真实建库后核对 PRAGMA table_info 与期望列清单。"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from policygate.store.db import connect  # noqa: E402
from policygate.store.schema import SCHEMA_VERSION, all_columns  # noqa: E402


def main() -> int:
    conn = connect(":memory:")
    errors = []
    ver = conn.execute("PRAGMA user_version").fetchone()[0]
    if ver != SCHEMA_VERSION:
        errors.append("user_version=%s，期望 %s" % (ver, SCHEMA_VERSION))
    for table, cols in all_columns().items():
        have = {r[1] for r in conn.execute("PRAGMA table_info(%s)" % table)}
        if not have:
            errors.append("缺表 %s" % table)
            continue
        for c in cols:
            if c not in have:
                errors.append("缺列 %s.%s" % (table, c))
    conn.close()
    if errors:
        for e in errors:
            print("FAIL " + e)
        return 1
    print("OK schema 校验通过：版本 %s，%d 张表" % (ver, len(all_columns())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
