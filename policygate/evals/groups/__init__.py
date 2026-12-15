"""自检组包：每个 g_*.py 模块导入即注册。"""
from __future__ import annotations

import importlib
import pkgutil
import os


def load_all() -> int:
    n = 0
    here = os.path.dirname(os.path.abspath(__file__))
    for m in sorted(pkgutil.iter_modules([here])):
        if m.name.startswith("g_"):
            importlib.import_module("%s.%s" % (__name__, m.name))
            n += 1
    return n
