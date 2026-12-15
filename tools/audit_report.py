#!/usr/bin/env python3
"""规模报告：统计文件数、代码行数、模块数、文档数、预设数。"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP = {"__pycache__", ".git", "build", "dist", ".pytest_cache", "data"}


def walk(ext=None):
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP]
        for fn in filenames:
            if ext is None or fn.endswith(ext):
                yield os.path.join(dirpath, fn)


def count_lines(paths):
    total = 0
    for p in paths:
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                total += sum(1 for _ in fh)
        except OSError:
            pass
    return total


def count_files(base):
    n = 0
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in ("__pycache__", ".git")]
        n += len(filenames)
    return n


def main() -> int:
    all_files = [p for p in walk() if os.path.relpath(p, ROOT).split(os.sep)[0] != "data"]
    py_impl = [p for p in all_files
               if os.path.sep + "policygate" + os.path.sep in p and p.endswith(".py")]
    py_tests = [p for p in all_files
                if os.sep + "tests" + os.sep in p and p.endswith(".py")]
    py_examples = [p for p in all_files
                   if os.sep + "examples" + os.sep in p and p.endswith(".py")]
    py_tools = [p for p in all_files
                if os.sep + "tools" + os.sep in p and p.endswith(".py")]
    py_scripts = [p for p in all_files
                  if os.sep + "scripts" + os.sep in p and p.endswith(".py")]
    md = [p for p in all_files if p.endswith(".md")]
    json_cfg = [p for p in all_files
                if p.endswith(".json") and os.sep + "configs" + os.sep in p]

    # 预设里的规则条数（configs/presets/*.json 的 policies 数组长度之和）
    rule_count = 0
    preset_dir = os.path.join(ROOT, "configs", "presets")
    if os.path.isdir(preset_dir):
        import json
        for fn in sorted(os.listdir(preset_dir)):
            if not fn.endswith(".json"):
                continue
            try:
                with open(os.path.join(preset_dir, fn), encoding="utf-8") as fh:
                    rule_count += len(json.load(fh).get("policies") or [])
            except (OSError, ValueError):
                pass

    print("policygate 规模报告")
    print("-" * 40)
    print("文件总数          %d" % len(all_files))
    print("预设规则数        %d" % rule_count)
    print("Python 实现文件   %d 个，%d 行" % (len(py_impl), count_lines(py_impl)))
    print("测试文件          %d 个，%d 行" % (len(py_tests), count_lines(py_tests)))
    print("示例脚本          %d 个，%d 行" % (len(py_examples), count_lines(py_examples)))
    print("运维工具          %d 个，%d 行" % (len(py_tools), count_lines(py_tools)))
    print("脚本              %d 个，%d 行" % (len(py_scripts), count_lines(py_scripts)))
    print("文档 md           %d 个，%d 行" % (len(md), count_lines(md)))
    print("配置 json         %d 个" % len(json_cfg))
    print("全仓代码行数      %d" % count_lines(p for p in all_files if p.endswith(".py")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
