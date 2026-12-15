"""自检组：求值器端到端。"""

from __future__ import annotations

from typing import List, Tuple

from ...contract.model import (Action, Condition, Policy, Principal, Request,
                                Resource)
from ...engine.evaluator import Evaluator
from ._reg import reg

NOW = "2026-12-15T10:00:00Z"


def _req(action, kind="repo", rid="acme/api", pid="bot", roles=(),
         ctx=None, session="", chain=()):
    return Request(Action.parse(action), Resource(kind, rid),
                   Principal(pid, frozenset(roles), {}, tuple(chain)),
                   context=dict(ctx or {}), session=session, now=NOW)


@reg("组: evaluator")
def run() -> List[Tuple[str, bool, str]]:
    out: List[Tuple[str, bool, str]] = []
    pols = [
        Policy("p-read", "permit", "role:viewer", "git.*", "repo:*"),
        Policy("p-push", "permit", "role:ops", "git.push", "repo:acme/*"),
        Policy("f-force", "forbid", "role:ops", "git.push.force", "repo:acme/*",
               priority=10),
        Policy("a-del", "ask", "role:ops", "repo.delete", "repo:acme/*"),
        Policy("p-cond", "permit", "role:ops", "deploy.*", "env:*",
               conditions=(Condition("context.risk", "lte", (2,)),
                           Condition("context.ticket", "prefix", ("CHG-",)))),
    ]
    ev = Evaluator(pols, {"ops": frozenset(), "viewer": frozenset()},
                   env_vars={"env": "prod"}, version="1")

    # viewer 能读
    out.append(("viewer 可读",
                ev.evaluate(_req("git.read", roles=("viewer",))).effect
                == "ALLOW", "git.read"))
    # viewer 的 git.* 读通配不放行子动作 force（精确段匹配，不放大权限）
    out.append(("viewer git.* 不放行 force 子动作",
                ev.evaluate(_req("git.push.force", roles=("viewer",))).effect
                == "DENY", "git.push.force"))
    # force push 被 forbid
    d = ev.evaluate(_req("git.push.force", roles=("ops",)))
    out.append(("force push 被 forbid",
                d.effect == "DENY" and "f-force" in d.matched_forbid, d.effect))
    # 普通 push 被 permit
    out.append(("普通 push 通过",
                ev.evaluate(_req("git.push", roles=("ops",))).effect
                == "ALLOW", "git.push"))
    # 资源边界：acme/api 之外的仓不命中 repo:acme/*
    out.append(("资源边界生效",
                ev.evaluate(_req("git.push", rid="other/api",
                                 roles=("ops",))).effect == "DENY",
                "other/api"))
    # ASK 删除
    out.append(("删除需审批",
                ev.evaluate(_req("repo.delete", roles=("ops",))).effect
                == "ASK", "repo.delete"))
    # 条件：ticket 前缀 + risk
    ok = ev.evaluate(_req("deploy.prod", "env", "prod", roles=("ops",),
                          ctx={"risk": 1, "ticket": "CHG-123"})).effect == "ALLOW"
    out.append(("条件 permit 命中", ok, "CHG-123 risk1"))
    bad = ev.evaluate(_req("deploy.prod", "env", "prod", roles=("ops",),
                           ctx={"risk": 3, "ticket": "CHG-123"})).effect == "DENY"
    out.append(("条件不满足拒绝", bad, "risk3"))
    # 角色继承：ops→admin 的父角色
    ev2 = Evaluator([Policy("p", "permit", "role:admin", "x.y", "**")],
                    {"ops": frozenset({"admin"})})
    out.append(("角色继承", ev2.evaluate(_req("x.y", roles=("ops",))).effect
                == "ALLOW", "ops->admin"))
    # 环被拒
    try:
        Evaluator([], {"a": frozenset({"b"}), "b": frozenset({"a"})})
        out.append(("角色环被拒", False, "未抛错"))
    except ValueError:
        out.append(("角色环被拒", True, "ValueError"))
    # 带子动作不误命中未含子动作的模式
    ev3 = Evaluator([Policy("p", "permit", "**", "git.push", "**")])
    out.append(("git.push 不覆盖 git.push.force",
                ev3.evaluate(_req("git.push.force")).effect == "DENY",
                "精确匹配"))
    # 无子动作权限时精确子动作 forbid 仍生效
    ev4 = Evaluator([Policy("p", "permit", "**", "git.push.force", "**")])
    out.append(("精确子动作不命中普通 push",
                ev4.evaluate(_req("git.push")).effect == "DENY", "精确"))
    # 时间条件
    ev5 = Evaluator([Policy("p", "permit", "**", "deploy.*", "**",
                            conditions=(Condition("time.hour", "between",
                                                  (9, 18)),))])
    out.append(("时间窗口条件",
                ev5.evaluate(_req("deploy.prod")).effect == "ALLOW", "10 点"))
    return out
