"""evals：自检组与评测用例执行。运行时禁止依赖本层（check_layers 强制）。"""

from __future__ import annotations

from .registry import DOCTOR_REGISTRY, register, run_all
from .groups import load_all

_loaded = False


def ensure_loaded() -> int:
    global _loaded
    if not _loaded:
        n = load_all()
        _loaded = True
        return n
    return len(DOCTOR_REGISTRY)


def doctor() -> "DoctorReport":
    return DoctorReport()


class DoctorReport:
    def __init__(self) -> None:
        ensure_loaded()
        self.total, self.passed, self.rows = run_all()

    @property
    def ok(self) -> bool:
        return self.total > 0 and self.total == self.passed

    def failures(self):
        return [r for r in self.rows if not r[2]]

    def render(self) -> str:
        lines = []
        for group, name, ok, detail in self.rows:
            lines.append("  [%s] %-26s %s  (%s)" % (
                "PASS" if ok else "FAIL", name, "OK" if ok else "FAIL", detail))
        lines.append("")
        lines.append("自检 %d/%d 通过" % (self.passed, self.total))
        return "\n".join(lines)
