"""示例 04：三层通配语义，以及「不做前缀放宽」这条红线。

段级：
  *   恰好一段
  **  零或多段
值级（条件运算符里的操作数）：
  release/*   前缀
  *.md        后缀
  *secret*    包含
  v?.x        中间通配 —— 不做，按字面
"""

from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from policygate.contract.glob_match import match, value_match
from policygate.contract.model import Action, Principal, Request, Resource
from policygate.engine.matcher import _match_action


def _act(action: str) -> Request:
    return Request(action=Action.parse(action), resource=Resource("repo", "acme/api"),
                   principal=Principal("bot"))


def main() -> None:
    print("== 段级匹配：动作按 . 切段 ==")
    table = [
        ("git.push", "git.push", True),
        ("git.push", "git.push.force", False),   # 不做前缀放宽！
        ("git.*", "git.push", True),
        ("git.**", "git.push.force", True),
        ("*", "single", True),                   # * 只占一段
    ]
    for pattern, value, expect in table:
        got = match(pattern, value)
        flag = "OK " if got == expect else "FAIL"
        print("  %-4s %-14s vs %-18s -> %s" % (flag, pattern, value, got))
        assert got == expect, (pattern, value, got, expect)

    print()
    print("== 段级匹配：资源按 : 切段（kind:rid）==")
    rtable = [
        ("repo:**", "repo:acme/api", True),
        # rid 是「冒号后的整段」，所以 repo:* 的 * 吃下 acme/api 这一段
        ("repo:*", "repo:acme/api", True),
        ("repo:acme/*", "repo:acme/api", True),
        ("repo:acme/api", "repo:acme/api", True),
        ("repo:*", "env:prod", False),
    ]
    for pattern, value, expect in rtable:
        got = match(pattern, value, sep=":")
        flag = "OK " if got == expect else "FAIL"
        print("  %-4s %-14s vs %-18s -> %s" % (flag, pattern, value, got))
        assert got == expect, (pattern, value, got, expect)

    print()
    print("== 动作匹配拒绝前缀放宽（被踩出来的红线）==")
    a = _act("git.push.force")
    print("  git.push 命中 git.push.force ?", _match_action("git.push", a))
    assert _match_action("git.push", a) is False
    print("  git.**   命中 git.push.force ?", _match_action("git.**", a))
    assert _match_action("git.**", a) is True
    print("  **       命中任意动作 ?", _match_action("**", a))
    assert _match_action("**", a) is True

    print()
    print("== 值级通配（只在前/后缀/包含位置生效）==")
    vt = [
        ("release/*", "release/1.2", True),
        ("release/*", "release", False),
        ("*.md", "README.md", True),
        ("*secret*", "my-secret-key", True),
        # 其余含通配的走段内通配（? 匹配单个字符）
        ("v?.x", "v1.x", True),
        ("v?.x", "v1.y", False),
    ]
    for pattern, value, expect in vt:
        got = value_match(pattern, value)
        flag = "OK " if got == expect else "FAIL"
        print("  %-4s %-12s vs %-16s -> %s" % (flag, pattern, value, got))
        assert got == expect

    print()
    print("三层通配语义全部符合预期。")


if __name__ == "__main__":
    main()
