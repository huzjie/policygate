"""CLI 参数解析：全部子命令的定义集中在这里。"""

from __future__ import annotations

import argparse
from typing import List, Optional


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="policygate",
        description="PolicyGate —— 智能体工具调用的确定性授权网关")
    p.add_argument("--config", "-c", default="",
                   help="运行时配置文件（JSON）路径")
    p.add_argument("--db", default="",
                   help="覆盖 db_path（默认取配置或 data/policygate.db）")
    p.add_argument("--json", action="store_true", help="以 JSON 输出")
    p.add_argument("--version", dest="show_version", action="store_true",
                   help="打印版本")

    sub = p.add_subparsers(dest="command")

    # init
    s = sub.add_parser("init", help="初始化数据库与配置")
    s.add_argument("--dir", default="data", help="数据目录")
    s.add_argument("--config-out", default="", help="写出配置文件的路径")
    s.add_argument("--policy", default="", help="同时加载的策略文件")

    # policy 子命令
    s = sub.add_parser("policy", help="策略管理")
    psub = s.add_subparsers(dest="policy_cmd")
    sp = psub.add_parser("validate", help="静态校验策略文件")
    sp.add_argument("path")
    sp = psub.add_parser("load", help="加载策略文件为新版本并激活")
    sp.add_argument("path")
    sp.add_argument("--no-activate", action="store_true")
    sp.add_argument("--note", default="")
    sp = psub.add_parser("list", help="列出所有策略版本")
    sp = psub.add_parser("show", help="显示某版本（默认当前）的策略")
    sp.add_argument("--version", type=int, default=0)
    sp = psub.add_parser("activate", help="激活指定版本")
    sp.add_argument("version", type=int)
    sp = psub.add_parser("diff", help="对比两个版本")
    sp.add_argument("a", type=int)
    sp.add_argument("b", type=int)
    sp = psub.add_parser("export", help="导出当前版本为 JSON 文件")
    sp.add_argument("out")

    # check
    s = sub.add_parser("check", help="对一条请求做授权决策")
    s.add_argument("--principal", required=True, help="pid 或 pid=role1,role2")
    s.add_argument("--action", required=True, help="ns.verb[.sub]")
    s.add_argument("--resource", required=True, help="kind:rid")
    s.add_argument("--session", default="")
    s.add_argument("--context", default="{}", help="JSON 对象")
    s.add_argument("--chain", default="", help="逗号分隔的委托链")
    s.add_argument("--now", default="", help="固定时间（重放用）")
    s.add_argument("--no-record", action="store_true", help="不写审计")
    s.add_argument("--explain", action="store_true", help="输出解释")

    # explain
    s = sub.add_parser("explain", help="解释一次决策（同 check --explain）")
    s.add_argument("--principal", required=True)
    s.add_argument("--action", required=True)
    s.add_argument("--resource", required=True)
    s.add_argument("--session", default="")
    s.add_argument("--context", default="{}")
    s.add_argument("--now", default="")

    # approvals
    s = sub.add_parser("approvals", help="人工审批")
    asub = s.add_subparsers(dest="approval_cmd")
    asub.add_parser("list", help="列出待审批")
    sp = asub.add_parser("approve", help="批准")
    sp.add_argument("approval_id")
    sp.add_argument("--by", required=True)
    sp.add_argument("--comment", default="")
    sp = asub.add_parser("deny", help="拒绝")
    sp.add_argument("approval_id")
    sp.add_argument("--by", required=True)
    sp.add_argument("--comment", default="")
    sp = asub.add_parser("show", help="查看审批单")
    sp.add_argument("approval_id")

    # sessions
    s = sub.add_parser("sessions", help="会话管理")
    ssub = s.add_subparsers(dest="session_cmd")
    sp = ssub.add_parser("open", help="开会话")
    sp.add_argument("session_id")
    sp.add_argument("--principal", required=True)
    sp.add_argument("--ttl", type=int, default=0)
    sp.add_argument("--max-calls", type=int, default=0)
    sp.add_argument("--max-risk-sum", type=int, default=0)
    ssub.add_parser("list", help="列出会话")
    sp = ssub.add_parser("revoke", help="吊销")
    sp.add_argument("session_id")
    sp = ssub.add_parser("close", help="删除会话")
    sp.add_argument("session_id")

    # audit
    s = sub.add_parser("audit", help="审计")
    asub2 = s.add_subparsers(dest="audit_cmd")
    sp = asub2.add_parser("recent", help="最近决策")
    sp.add_argument("--limit", type=int, default=20)
    sp.add_argument("--effect", default="")
    sp = asub2.add_parser("history", help="某请求的全部决策")
    sp.add_argument("request_id")
    sp = asub2.add_parser("verify", help="校验 JSONL 链")
    sp.add_argument("--path", default="")
    sp = asub2.add_parser("stats", help="统计")

    # replay
    s = sub.add_parser("replay", help="重放决策")
    s.add_argument("request_id")
    s.add_argument("--version", type=int, default=0)
    sp = sub.add_parser("replay-batch", help="批量重放")
    sp.add_argument("--version", type=int, default=0)
    sp.add_argument("--limit", type=int, default=100)

    # doctor / eval / lint
    sub.add_parser("doctor", help="运行全部自检")
    s = sub.add_parser("lint", help="策略 lint（不阻断）")
    s.add_argument("path")
    s = sub.add_parser("eval", help="运行评测用例文件")
    s.add_argument("--cases", required=True)

    # serve
    s = sub.add_parser("serve", help="启动服务")
    s.add_argument("--transport", choices=("stdio", "http"), default="stdio")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8787)

    # stats
    sub.add_parser("stats", help="决策统计")

    return p


def _add_json_flag(parser: argparse.ArgumentParser) -> None:
    """给每个子解析器都挂上 --json。

    陷阱：argparse 里顶层的 --json 只对「写在子命令之前」的位置有效，
    ``policygate policy show --json`` 这种自然写法会报 unrecognized arguments。
    所以每个叶子命令都要单独补一个；子命令覆盖顶层同名属性，值相同。
    """
    parser.add_argument("--json", action="store_true",
                        help="以 JSON 输出")


def _attach_json_recursive(parser: argparse.ArgumentParser,
                           seen: Optional[set] = None) -> None:
    seen = seen if seen is not None else set()
    if id(parser) in seen:
        return
    seen.add(id(parser))
    has_json = any("--json" in a.option_strings for a in parser._actions)
    if not has_json:
        _add_json_flag(parser)
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for child in action.choices.values():
                _attach_json_recursive(child, seen)


def build_parser_full() -> argparse.ArgumentParser:
    p = build_parser()
    _attach_json_recursive(p)
    return p


def parse(argv: Optional[List[str]] = None) -> argparse.Namespace:
    return build_parser_full().parse_args(argv)
