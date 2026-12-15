"""自检注册表。

为什么用注册表而不是「在 doctor.py 里 import 所有检查」：
doctor 属于 runtime 层，检查项属于 evals 层（更外层）。
runtime 直接 import evals 会造成依赖倒流。注册表把依赖反过来：
evals 模块被导入时向 DOCTOR_REGISTRY 注册自己，runtime 只需遍历注册表。

安全兜底：**注册表为空时 doctor() 必须抛错而不是返回「全部通过」**。
一个没检测到任何东西却报告成功的检查器，是负资产。
"""

from __future__ import annotations

from typing import Callable, Dict, List, Tuple

CheckFn = Callable[[], List[Tuple[str, bool, str]]]

DOCTOR_REGISTRY: Dict[str, CheckFn] = {}


def register(group: str) -> Callable[[CheckFn], CheckFn]:
    """装饰器用法：``@register("组: foo")``。"""
    def deco(fn: CheckFn) -> CheckFn:
        DOCTOR_REGISTRY[group] = fn
        return fn
    return deco


def clear() -> None:
    DOCTOR_REGISTRY.clear()


def run_all() -> Tuple[int, int, List[Tuple[str, str, bool, str]]]:
    """返回 (总数, 通过数, 明细[(group, name, ok, detail)])。
    注册表为空 → 抛 RuntimeError。"""
    if not DOCTOR_REGISTRY:
        raise RuntimeError("DOCTOR_REGISTRY 为空：evals 包没有注册任何检查组")
    rows: List[Tuple[str, str, bool, str]] = []
    for group in sorted(DOCTOR_REGISTRY):
        results = DOCTOR_REGISTRY[group]()
        for name, ok, detail in results:
            rows.append((group, name, bool(ok), detail))
    passed = sum(1 for r in rows if r[2])
    return len(rows), passed, rows
