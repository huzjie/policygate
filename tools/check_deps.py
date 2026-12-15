#!/usr/bin/env python3
"""零依赖守门：扫描 policygate/ 下所有 import，确认没有第三方依赖。

允许的只有：标准库 + 包内相对/绝对导入（policygate.*）。
**扫不到任何文件时要失败而不是通过** —— 一个什么都没检查的检查器
报告全绿，比没有检查器更危险。
"""
from __future__ import annotations

import ast
import os
import sys
from typing import Dict, List, Set

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, "policygate")

ALLOWED_LOCAL = {"policygate"}


def stdlib_names() -> Set[str]:
    names = set(getattr(sys, "stdlib_module_names", set()))
    names.update({"__future__"})
    return names


def scan(root: str) -> tuple:
    files = 0
    bad: Dict[str, List[str]] = {}
    std = stdlib_names()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ("__pycache__", ".git")]
        for fn in sorted(filenames):
            if not fn.endswith(".py"):
                continue
            files += 1
            path = os.path.join(dirpath, fn)
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read(), filename=path)
            for node in ast.walk(tree):
                mods: List[str] = []
                if isinstance(node, ast.Import):
                    mods = [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom):
                    if node.level:
                        continue
                    mods = [(node.module or "").split(".")[0]]
                for m in mods:
                    if not m or m in std or m in ALLOWED_LOCAL:
                        continue
                    bad.setdefault(os.path.relpath(path, ROOT), []).append(m)
    return files, bad


def main() -> int:
    files, bad = scan(PKG)
    if files == 0:
        print("FAIL: 在 policygate/ 下没找到任何 .py 文件（检查器失效？）")
        return 1
    if bad:
        for f, mods in sorted(bad.items()):
            print("FAIL 第三方依赖: %s -> %s" % (f, ", ".join(sorted(set(mods)))))
        return 1
    print("OK 零依赖：扫描 %d 个文件，未发现第三方 import" % files)
    return 0


if __name__ == "__main__":
    sys.exit(main())
