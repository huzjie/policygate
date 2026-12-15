"""自检组：条件运算符语义。"""

from __future__ import annotations

from typing import List, Tuple

from ...engine.ops import evaluate_op
from ._reg import reg


@reg("组: ops")
def run() -> List[Tuple[str, bool, str]]:
    out: List[Tuple[str, bool, str]] = []

    # 肯定：任一个
    out.append(("in 任一个命中", evaluate_op("in", ["admin"], ["admin", "ops"]),
                "admin in [admin,ops]"))
    # 否定：全部不命中才成立（多值属性坑）
    out.append(("not_in 全称语义",
                not evaluate_op("not_in", ["user", "admin"], ["admin"]),
                "user+admin not_in admin -> False"))
    # ne 同理
    out.append(("ne 全称语义",
                not evaluate_op("ne", ["x", "y"], ["y"]),
                "有 y 就不满足 ne y"))
    # 通配 eq
    out.append(("eq 通配", evaluate_op("eq", ["deploy.prod"], ["deploy.*"]),
                "deploy.prod ~ deploy.*"))
    # 数值比较
    out.append(("lte 数值", evaluate_op("lte", [3], [2]) is False
                and evaluate_op("lte", [2], [2]) is True, "3<=2 / 2<=2"))
    # bool 不参与数值比较
    out.append(("bool 不参与数值比较",
                evaluate_op("lte", [True], [5]) is False, "True<=5 -> False"))
    # between
    out.append(("between 闭区间",
                evaluate_op("between", [5], [1, 10])
                and not evaluate_op("between", [11], [1, 10]), "[1,10]"))
    # exists
    out.append(("exists",
                evaluate_op("exists", ["x"], [True])
                and not evaluate_op("exists", [], [True])
                and evaluate_op("exists", [], [False]), "有/无"))
    # prefix 通配
    out.append(("prefix 通配",
                evaluate_op("prefix", ["deploy.prod.api"], ["deploy.*"]),
                "deploy.*"))
    # 空候选的否定
    out.append(("空候选 ne 为真", evaluate_op("ne", [], ["x"]),
                "属性不存在不构成等于"))
    # contains 路径段
    out.append(("contains 段通配",
                evaluate_op("contains", ["/work/a/b.csv"], ["*.csv"]),
                "*.csv"))
    return out
