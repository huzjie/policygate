#!/usr/bin/env python3
"""分层方向守门：确认 import 只能向上，不许倒流。

层次（rank 越小越底层）::

    contract (0)  纯数据与纯函数，零 IO
      store (1)   SQLite 落盘
      engine (2)  策略求值
      evals (3)   自检与评测（旁路层：只被 cli / tools 调用）
      runtime (3) 编排
      bridges (4) 对外适配
      cli (5)     命令行

额外禁止方向：
- runtime -> evals   （生产路径不得依赖自检层）
- store  -> engine   （存储不该知道求值）
- contract -> 任何带 IO 的层（contract 层零 IO）
- engine -> store/runtime/evals/bridges/cli（engine 纯内存）
- store -> runtime/evals/bridges/cli

自检说明：此检查器过去曾因「只解析绝对导入」和「方向判断写反」两次
静默失效。现在同时处理相对导入（level 还原）与绝对导入；并且要求
至少扫出一个 import 才算「检测到了东西」，矩阵全 0 时直接 FAIL。
"""
from __future__ import annotations

import ast
import os
import sys
from typing import Dict, List, Set, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, "policygate")

LAYERS: Dict[str, int] = {
    "contract": 0, "store": 1, "engine": 2, "runtime": 3, "evals": 3,
    "bridges": 4, "cli": 5,
}

FORBIDDEN = {
    ("runtime", "evals"): "生产路径不得依赖自检层",
    ("store", "engine"): "存储层不应知道求值",
    ("store", "runtime"): "存储层是被编排的一方",
    ("store", "evals"): "存储层不依赖自检",
    ("store", "bridges"): "存储层不依赖对外层",
    ("store", "cli"): "存储层不依赖命令行",
    ("contract", "store"): "contract 层零 IO，不能反向依赖存储",
    ("contract", "engine"): "contract 层零 IO",
    ("contract", "runtime"): "contract 层零 IO",
    ("contract", "evals"): "contract 层零 IO",
    ("contract", "bridges"): "contract 层零 IO",
    ("contract", "cli"): "contract 层零 IO",
    ("engine", "store"): "engine 纯内存，不能落盘",
    ("engine", "runtime"): "engine 纯内存，不能依赖编排",
    ("engine", "evals"): "engine 纯内存，不依赖自检",
    ("engine", "bridges"): "engine 纯内存",
    ("engine", "cli"): "engine 纯内存",
}


def layer_of(rel: str) -> str:
    parts = rel.replace("\\", "/").split("/")
    if len(parts) >= 2 and parts[0] == "policygate" and parts[1] in LAYERS:
        return parts[1]
    return ""


def target_layer(dotted: str) -> str:
    parts = dotted.split(".")
    if len(parts) >= 2 and parts[0] == "policygate" and parts[1] in LAYERS:
        return parts[1]
    return ""


def iter_py_files():
    for dirpath, dirnames, filenames in os.walk(PKG):
        dirnames[:] = [d for d in dirnames if d not in ("__pycache__", ".git")]
        for fn in sorted(filenames):
            if fn.endswith(".py"):
                yield os.path.join(dirpath, fn)


def imports_of(path: str) -> List[Tuple[str, int, str]]:
    rel = os.path.relpath(path, ROOT).replace("\\", "/")
    src_layer = layer_of(rel)
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=path)
    out: List[Tuple[str, int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                tgt = target_layer(a.name)
                if tgt:
                    out.append((tgt, node.lineno, a.name))
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                # 文件在 policygate/<layer>/...，其包路径是 policygate.<layer>[.<sub>]
                rel_norm = rel
                pkg_parts = rel_norm.split("/")[:-1]  # 去掉文件名
                up = node.level - 1
                base = pkg_parts[:len(pkg_parts) - up] if up else pkg_parts
                if node.module:
                    base = base + node.module.split(".")
                dotted = ".".join(base)
            else:
                dotted = node.module or ""
            tgt = target_layer(dotted)
            if tgt:
                out.append((tgt, node.lineno, dotted))
    return out


def main() -> int:
    files = 0
    edges: List[Tuple[str, str, str, int, str]] = []
    total_imports = 0
    for path in iter_py_files():
        rel = os.path.relpath(path, ROOT).replace("\\", "/")
        src_layer = layer_of(rel)
        if not src_layer:
            files += 1
            continue
        files += 1
        for tgt, line, dotted in imports_of(path):
            total_imports += 1
            src_rank = LAYERS[src_layer]
            tgt_rank = LAYERS[tgt]
            if tgt == src_layer:
                continue
            reason = FORBIDDEN.get((src_layer, tgt))
            if reason is None and tgt_rank > src_rank:
                reason = "rank 倒流（%s→%s，只能依赖更底层）" % (src_rank, tgt_rank)
            if reason:
                edges.append((rel, src_layer, tgt, line, "%s: %s" % (reason, dotted)))

    if files == 0:
        print("FAIL: 没扫到任何文件")
        return 1
    if total_imports == 0:
        print("FAIL: 扫到的包内 import 为 0（检测器失效？—— 曾因只解析绝对导入而静默失效）")
        return 1
    if edges:
        for rel, src, tgt, line, why in edges:
            print("FAIL %s:%d  %s -> %s  %s" % (rel, line, src, tgt, why))
        print("共 %d 处违规" % len(edges))
        return 1
    print("OK 分层方向正确：扫描 %d 个文件，%d 条包内 import 全部合规"
          % (files, total_imports))
    return 0


if __name__ == "__main__":
    sys.exit(main())
