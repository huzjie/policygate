"""角色层级：只允许向下继承，禁止循环。

``role: admin`` 的子角色 ``ops`` 自动拥有 admin 的权限。
解析时把「继承给我的」和「我自己的」合并成有效角色集合。
危险点：写错成环（a→b→a）会让环上所有角色拿到互相的全部权限——
所以加载时就拒绝环，而不是求值到一半栈溢出。
"""

from __future__ import annotations

from typing import Dict, FrozenSet, Iterable, List, Set, Tuple


def parse_roles(data: Dict[str, Iterable[str]]) -> Dict[str, FrozenSet[str]]:
    graph: Dict[str, FrozenSet[str]] = {}
    for name, parents in (data or {}).items():
        graph[name] = frozenset(parents or ())
    return graph


def find_cycles(graph: Dict[str, FrozenSet[str]]) -> List[List[str]]:
    """返回所有环（每个环从最小字典序节点开始，去重）。"""
    seen: Set[Tuple[str, ...]] = set()
    out: List[List[str]] = []

    def dfs(node: str, stack: List[str], visiting: Set[str]) -> None:
        for parent in graph.get(node, ()):
            if parent in visiting:
                idx = stack.index(parent)
                cycle = stack[idx:]
                start = cycle.index(min(cycle))
                norm = cycle[start:] + cycle[:start]
                key = tuple(norm)
                if key not in seen:
                    seen.add(key)
                    out.append(norm + [norm[0]])
            elif parent in graph:
                visiting.add(parent)
                stack.append(parent)
                dfs(parent, stack, visiting)
                stack.pop()
                visiting.discard(parent)

    for node in sorted(graph):
        dfs(node, [node], {node})
    return out


def expand(graph: Dict[str, FrozenSet[str]], roles: Iterable[str]
           ) -> FrozenSet[str]:
    """把角色集合展开成包含所有祖先的闭包。未知角色原样保留。"""
    out: Set[str] = set()
    queue: List[str] = list(roles)
    while queue:
        cur = queue.pop()
        if cur in out:
            continue
        out.add(cur)
        for parent in graph.get(cur, ()):  # 自己 -> 父角色（权限更多）
            if parent not in out:
                queue.append(parent)
    return frozenset(out)


def subset(low: Iterable[str], high: Iterable[str]) -> bool:
    return set(low) <= set(high)


def validate(graph: Dict[str, FrozenSet[str]]) -> List[str]:
    errs: List[str] = []
    for cyc in find_cycles(graph):
        errs.append("角色继承成环: %s" % " -> ".join(cyc))
    for name, parents in graph.items():
        for p in parents:
            if p in graph and p == name:
                errs.append("角色 %s 继承了自己" % name)
    return errs
