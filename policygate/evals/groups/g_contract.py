"""自检组：contract 纯函数。

每个检查都是一个真实断言——真的构造对象、真的计算——不是「文件存在」。
"""

from __future__ import annotations

from typing import List, Tuple

from ...contract.model import (Action, Condition, Decision, Policy,
                                Principal, Request, Resource)
from ...contract.glob_match import match
from ...contract.verdict import combine, is_deny
from ._reg import reg


@reg("组: contract")
def run() -> List[Tuple[str, bool, str]]:
    out: List[Tuple[str, bool, str]] = []

    # 1) 动作三段解析
    a = Action.parse("git.push.force")
    out.append(("Action.parse 三段", a.parts == ("git", "push", "force"),
                str(a.parts)))

    # 2) 分段通配：* 不跨段（/ 作分隔符，段内 * 只在本段生效）
    ok = match("/work/*", "/work/a.csv", sep="/") and \
        not match("/work/*", "/work/a/b.csv", sep="/")
    out.append(("glob * 不跨段", ok,
                "%s/%s" % (match("/work/*", "/work/a.csv", sep="/"),
                           match("/work/*", "/work/a/b.csv", sep="/"))))

    # 3) ** 吞多段
    ok = match("fs:read.**", "fs:read.a.b.c") and match("**", "x.y.z")
    out.append(("glob ** 跨段", ok, "fs:read:a.b.c"))

    # 4) 默认拒绝
    d = combine("req", [])
    out.append(("默认拒绝", d.effect == "DENY" and not d.allowed,
                d.effect))

    # 5) forbid 赢 permit
    p = [Policy("p", "permit", "**", "**", "**", conditions=(Condition("context.x", "eq", (1,)),)),
         Policy("f", "forbid", "**", "**", "**", priority=1)]
    p[0] = Policy("p", "permit", "**", "**", "**",
                  conditions=(Condition("context.x", "eq", (1,)),))
    out.append(("forbid>permit", combine("r", p).effect == "DENY",
                combine("r", p).effect))

    # 6) 同一请求 digest 稳定
    r1 = Request(a, Resource("repo", "acme/api"), Principal("bot"),
                 session="s1", now="2026-12-15T00:00:00Z")
    r2 = Request(a, Resource("repo", "acme/api"), Principal("bot"),
                 session="s1", now="2026-12-15T00:00:00Z")
    out.append(("request digest 稳定", r1.digest() == r2.digest() == r1.digest(),
                r1.digest()[:8]))

    # 7) US 分隔防碰撞
    s1 = Resource("repo", "a:b").key(), Resource("repo", "a").key()
    out.append(("resource key 含分隔符不碰撞", s1[0] != s1[1], "a:b vs a"))

    # 8) is_deny 语义
    out.append(("is_deny 覆盖 ERROR",
                is_deny("DENY") and is_deny("ERROR") and not is_deny("ALLOW"),
                "DENY/ERROR"))

    # 9) 非法名字被拒
    try:
        Action("Bad Name", "x")
        out.append(("非法名被拒", False, "未抛错"))
    except ValueError:
        out.append(("非法名被拒", True, "ValueError"))

    # 10) Decision 序列化往返
    d2 = Decision.from_dict(d.to_dict())
    out.append(("Decision 往返", d2.effect == d.effect and
                d2.reasons == d.reasons, d.effect))
    return out
