"""示例 05：条件运算符，以及多值属性上的「否定 = 全称量化」。

这是最容易写反、也最容易被利用的一条：
  in      —— 任一候选等于任一期望值
  ne      —— 所有候选都不等于任何期望值
  not_in  —— 同上

如果 `ne` 写成「任一候选不等于」，那 branch 是个列表时一个 `main` 就能混过去。
"""

from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from policygate.contract.model import (Condition, Action, Principal, Request,
                                       Resource)
from policygate.engine.ops import evaluate_op, explain_op


def show(candidates, op, values, expect, label):
    got = evaluate_op(op, candidates, values)
    flag = "OK " if got == expect else "FAIL"
    print("  %-4s %-12s %-30s %s %s  -> %s" % (
        flag, label, str(candidates), op, list(values), got))
    assert got == expect, (op, candidates, values, got, expect)


def main() -> None:
    print("== 肯定运算符：任一候选命中即可 ==")
    show(["main"], "eq", ("main",), True, "eq 单值")
    show(["main", "release/1.2"], "in", ("release/*",), True, "in 多值")
    show(["main"], "in", ("release/*",), False, "in 不命中")

    print()
    print("== 否定运算符：所有候选都不命中才成立（全称）==")
    show(["main"], "ne", ("main",), False, "ne 命中")
    show(["main", "dev"], "ne", ("main",), False, "ne 一候选等于")
    show(["dev", "test"], "ne", ("main",), True, "ne 都不等于")
    show(["main", "release/1.2"], "not_in", ("release/*", "main"), False,
         "not_in 混入 main")
    show(["dev"], "not_in", ("release/*", "main"), True, "not_in 全不命中")

    print()
    print("== 数值与字符串 ==")
    show([3], "gt", (2,), True, "gt")
    show([3], "between", (1, 5), True, "between")
    show([3], "between", (4, 5), False, "between 外")
    show(["abc"], "contains", ("b",), True, "contains")
    show(["abc"], "prefix", ("ab",), True, "prefix")
    show(["abc"], "suffix", ("bc",), True, "suffix")

    print()
    print("== exists 与空候选 ==")
    show(["x"], "exists", (True,), True, "exists 有值")
    show([], "exists", (True,), False, "exists 无值")
    show(["x"], "exists", (False,), False, "not exists 有值")

    print()
    print("== 空候选上：肯定为假、否定为真 ==")
    show([], "eq", ("x",), False, "空上 eq")
    show([], "ne", ("x",), True, "空上 ne")

    print()
    print("== 解释串（给 explain 输出用）==")
    cands = ["main", "release/1.2"]
    print("  in  ->", explain_op("in", cands, ("release/*",)))
    print("  ne  ->", explain_op("ne", cands, ("main",)))

    print()
    print("条件运算符全部符合预期（否定 = 全称量化）。")


if __name__ == "__main__":
    main()
