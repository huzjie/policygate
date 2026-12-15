#!/usr/bin/env python3
"""配置预设守门：每份 preset 都能被 load_bundle 加载且校验通过，
并且彼此内容不同（防止复制粘贴后忘了改）。"""
from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from policygate.store.jsonfmt import load_bundle  # noqa: E402
from policygate.store.policies import content_checksum  # noqa: E402

PRESET_DIR = os.path.join(ROOT, "configs", "presets")


def main() -> int:
    if not os.path.isdir(PRESET_DIR):
        print("FAIL: 没有 configs/presets 目录")
        return 1
    files = sorted(f for f in os.listdir(PRESET_DIR) if f.endswith(".json"))
    if not files:
        print("FAIL: configs/presets 下没有预设")
        return 1
    seen = {}
    failed = 0
    total_policies = 0
    for fn in files:
        path = os.path.join(PRESET_DIR, fn)
        try:
            b = load_bundle(path)
        except Exception as exc:  # noqa: BLE001
            print("FAIL %s: 加载异常 %s" % (fn, exc))
            failed += 1
            continue
        if b["errors"]:
            print("FAIL %s: %s" % (fn, "; ".join(b["errors"])))
            failed += 1
            continue
        if not b["policies"]:
            print("FAIL %s: 没有任何策略" % fn)
            failed += 1
            continue
        ck = content_checksum(b["policies"])
        if ck in seen:
            print("FAIL %s: 与 %s 内容完全相同" % (fn, seen[ck]))
            failed += 1
        seen[ck] = fn
        total_policies += len(b["policies"])
        print("OK %-22s %2d 条规则  %2d 个角色  %d 条 lint 提示" % (
            fn, len(b["policies"]), len(b["roles"]), len(b["warnings"])))
    if failed:
        print("FAIL: %d/%d 个预设未通过" % (failed, len(files)))
        return 1
    print("OK 预设校验通过：%d 份，共 %d 条规则" % (len(files), total_policies))
    return 0


if __name__ == "__main__":
    sys.exit(main())
