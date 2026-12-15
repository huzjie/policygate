"""CLI 主入口：把子命令分发到对应实现。

退出码约定：
  0 成功
  1 一般错误（参数、IO、校验不通过）
  2 授权拒绝（check 命令 DENY）
  3 需要审批（check 命令 ASK）
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict, List, Optional

from .. import __version__
from ..contract.model import (ALLOW, ASK, Action, Principal, Resource)
from ..runtime.config import (ConfigError, RuntimeConfig, default_config_dict,
                              load_config, save_config)
from ..runtime.gate import GateContext, PolicyGate
from .parser import parse

EXIT_OK = 0
EXIT_ERR = 1
EXIT_DENY = 2
EXIT_ASK = 3


def _out(obj: Any, as_json: bool) -> None:
    if as_json:
        print(json.dumps(obj, ensure_ascii=False, indent=2))
    elif isinstance(obj, str):
        print(obj)
    else:
        print(json.dumps(obj, ensure_ascii=False, indent=2))


def _load_cfg(args: argparse_namespace) -> RuntimeConfig:
    cfg = load_config(args.config or None)
    if getattr(args, "db", ""):
        cfg = cfg.copy(db_path=args.db)
    return cfg


def _ctx(cfg: RuntimeConfig) -> GateContext:
    return GateContext(cfg)


# ---------------------------------------------------------------------------
# 子命令实现
# ---------------------------------------------------------------------------

def cmd_init(args, cfg: RuntimeConfig) -> int:
    data_dir = args.dir
    os.makedirs(data_dir, exist_ok=True)
    db_path = os.path.join(data_dir, "policygate.db")
    new_cfg = cfg.copy(db_path=db_path,
                       audit_jsonl=os.path.join(data_dir, "audit.jsonl"))
    with _ctx(new_cfg) as gate:
        if args.policy:
            version = gate.load_policy_file(args.policy)
            print("策略已加载：版本 %d" % version)
        else:
            print("数据库已初始化：%s" % db_path)
    if args.config_out:
        save_config(new_cfg, args.config_out)
        print("配置已写出：%s" % args.config_out)
    return EXIT_OK


def cmd_policy(args, cfg: RuntimeConfig) -> int:
    from ..store import jsonfmt, policies, db as dbmod
    sub = args.policy_cmd or "list"
    if sub == "validate":
        bundle = jsonfmt.load_bundle(args.path)
        if bundle["errors"]:
            for e in bundle["errors"]:
                print("ERROR  " + e)
            return EXIT_ERR
        for w in bundle["warnings"]:
            print("WARN   " + w)
        print("OK 策略文件合法：%d 条规则，%d 个角色"
              % (len(bundle["policies"]), len(bundle["roles"])))
        return EXIT_OK
    if sub == "lint":
        bundle = jsonfmt.load_bundle(args.path)
        for w in bundle["warnings"]:
            print("WARN   " + w)
        if bundle["errors"]:
            for e in bundle["errors"]:
                print("ERROR  " + e)
            return EXIT_ERR
        print("lint 完成：%d 条规则，%d 条警告"
              % (len(bundle["policies"]), len(bundle["warnings"])))
        return EXIT_OK
    with _ctx(cfg) as gate:
        conn = gate.conn
        if sub == "load":
            try:
                v = gate.load_policy_file(args.path,
                                          activate_now=not args.no_activate,
                                          note=args.note)
            except Exception as exc:  # noqa: BLE001
                print("加载失败: %s" % exc)
                return EXIT_ERR
            print("已加载策略版本 %d%s" % (v, "" if args.no_activate else "（已激活）"))
            return EXIT_OK
        if sub == "list":
            rows = policies.list_versions(conn)
            if args.json:
                _out(rows, True)
                return EXIT_OK
            print("%-8s %-14s %-8s %-24s %s" % ("版本", "名称", "规则数", "创建时间", "备注"))
            active = policies.active_version(conn)
            for r in rows:
                mark = " *" if r["version"] == active else ""
                print("%-8s %-14s %-8d %-24s %s%s" % (
                    r["version"], r["name"][:14], r["policy_count"],
                    r["created_at"][:19], (r["note"] or "")[:40], mark))
            return EXIT_OK
        if sub == "show":
            ver = args.version or policies.active_version(conn)
            if not ver:
                print("没有激活的策略版本")
                return EXIT_ERR
            pols, meta = policies.get_version(conn, ver)
            if args.json:
                _out({"version": ver, "meta": meta,
                      "policies": [p.to_dict() for p in pols]}, True)
                return EXIT_OK
            print("版本 %d  %s  共 %d 条" % (ver, meta.get("name", ""), len(pols)))
            for p in pols:
                conds = ("  when " + " && ".join(
                    "%s %s %s" % (c.attr, c.op, list(c.values))
                    for c in p.conditions)) if p.conditions else ""
                print("  [%-6s] %-22s  %s  %s -> %s%s"
                      % (p.effect, p.pid, p.principal, p.action,
                         p.resource, conds))
            return EXIT_OK
        if sub == "activate":
            try:
                gate.activate_version(args.version)
            except KeyError as exc:
                print(str(exc))
                return EXIT_ERR
            print("已激活版本 %d" % args.version)
            return EXIT_OK
        if sub == "diff":
            try:
                d = policies.diff_versions(conn, args.a, args.b)
            except KeyError as exc:
                print(str(exc))
                return EXIT_ERR
            _out(d, args.json)
            return EXIT_OK
        if sub == "export":
            ver = policies.active_version(conn)
            pols, meta = policies.get_version(conn, ver)
            roles = {}
            text = jsonfmt.dump_bundle(meta.get("name", ""),
                                       meta.get("note", ""), roles, pols)
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(text)
            print("已导出到 %s" % args.out)
            return EXIT_OK
    return EXIT_ERR


def _parse_principal(text: str) -> Principal:
    pid, _, roles_s = text.partition("=")
    roles = [r.strip() for r in roles_s.split(",") if r.strip()]
    return Principal(pid.strip(), frozenset(roles))


def _parse_context(text: str) -> Dict[str, Any]:
    if not text.strip():
        return {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SystemExit("context 不是合法 JSON: %s" % exc)
    if not isinstance(data, dict):
        raise SystemExit("context 必须是 JSON 对象")
    return data


def _make_request(args, gate: PolicyGate):
    principal = _parse_principal(args.principal)
    if getattr(args, "chain", ""):
        principal = Principal(principal.pid, principal.roles, principal.attrs,
                              tuple(c.strip() for c in args.chain.split(",")
                                    if c.strip()))
    action = Action.parse(args.action)
    kind, _, rid = args.resource.partition(":")
    if not _:
        raise SystemExit("resource 必须是 kind:rid")
    resource = Resource(kind, rid)
    return gate.build_request(principal, action, resource,
                              context=_parse_context(args.context),
                              session=getattr(args, "session", ""),
                              now=getattr(args, "now", "") or None)


def cmd_check(args, cfg: RuntimeConfig, explain_only: bool) -> int:
    from ..engine.explain import render_text
    with _ctx(cfg) as gate:
        try:
            request = _make_request(args, gate)
        except (ValueError, SystemExit) as exc:
            print("参数错误: %s" % exc)
            return EXIT_ERR
        if explain_only:
            report = gate._get_evaluator().explain(request)
            _out(report, args.json) if args.json else print(render_text(report))
            return EXIT_OK
        no_record = getattr(args, "no_record", False)
        decision = gate.check(request, record=not no_record)
        if args.explain or args.json:
            if args.json:
                _out(decision.to_dict(), True)
            else:
                report = gate._get_evaluator().explain(request)
                print(render_text(report))
        else:
            print("%s %s  %s" % (decision.effect, request.request_id,
                                 decision.explanation()))
        if decision.effect == ALLOW:
            return EXIT_OK
        if decision.effect == ASK:
            return EXIT_ASK
        return EXIT_DENY


def cmd_approvals(args, cfg: RuntimeConfig) -> int:
    from ..runtime.approvals import ApprovalManager
    with _ctx(cfg) as gate:
        mgr = ApprovalManager(gate.store.approvals)
        sub = args.approval_cmd or "list"
        if sub == "list":
            rows = mgr.pending()
            if args.json:
                _out(rows, True)
                return EXIT_OK
            if not rows:
                print("没有待审批项")
                return EXIT_OK
            for r in rows:
                print("%s  req=%s  %s" % (r["approval_id"], r["request_id"],
                                          r["created_at"][:19]))
            return EXIT_OK
        if sub == "show":
            item = mgr.get(args.approval_id)
            if item is None:
                print("不存在: %s" % args.approval_id)
                return EXIT_ERR
            _out(item, args.json)
            return EXIT_OK
        try:
            if sub == "approve":
                item = mgr.approve(args.approval_id, args.by, args.comment)
            else:
                item = mgr.deny(args.approval_id, args.by, args.comment)
        except (KeyError, ValueError) as exc:
            print("操作失败: %s" % exc)
            return EXIT_ERR
        print("%s -> %s（by %s）" % (args.approval_id, item["status"], args.by))
        return EXIT_OK


def cmd_sessions(args, cfg: RuntimeConfig) -> int:
    from ..runtime.sessions import SessionManager
    with _ctx(cfg) as gate:
        mgr = SessionManager(gate.store.sessions, cfg)
        sub = args.session_cmd or "list"
        try:
            if sub == "open":
                budget = {"max_calls": args.max_calls,
                          "max_risk_sum": args.max_risk_sum, "max_deny": 0}
                item = mgr.open(args.session_id, args.principal,
                                args.ttl or None, budget)
                _out(item, args.json)
                return EXIT_OK
            if sub == "list":
                rows = mgr.list()
                if args.json:
                    _out(rows, True)
                else:
                    for r in rows:
                        print("%-20s %-12s used=%d revoked=%s"
                              % (r["session_id"], r["principal"],
                                 r["calls_used"], r["revoked"]))
                return EXIT_OK
            if sub == "revoke":
                ok = mgr.revoke(args.session_id)
                print("已吊销" if ok else "会话不存在")
                return EXIT_OK if ok else EXIT_ERR
            if sub == "close":
                ok = mgr.close(args.session_id)
                print("已删除" if ok else "会话不存在")
                return EXIT_OK if ok else EXIT_ERR
        except ValueError as exc:
            print("操作失败: %s" % exc)
            return EXIT_ERR
    return EXIT_ERR


def cmd_audit(args, cfg: RuntimeConfig) -> int:
    from ..store.audit import verify_chain
    from ..runtime import stats as st
    sub = args.audit_cmd or "recent"
    with _ctx(cfg) as gate:
        if sub == "recent":
            rows = gate.store.audit.recent(args.limit, args.effect or None)
            _out(rows, args.json) if args.json else [
                print("%6d  %-6s %-28s %s" % (r["seq"], r["effect"],
                                              r["request_id"], r["created_at"]))
                for r in rows]
            return EXIT_OK
        if sub == "history":
            rows = gate.store.audit.history(args.request_id)
            if not rows:
                print("无记录: %s" % args.request_id)
                return EXIT_ERR
            _out(rows, args.json)
            return EXIT_OK
        if sub == "verify":
            path = args.path or cfg.audit_jsonl
            if not path:
                print("没有审计文件（audit_jsonl 未配置）")
                return EXIT_ERR
            ok, probs = verify_chain(path)
            if args.json:
                _out({"ok": ok, "problems": probs}, True)
            else:
                print("链校验 %s %s" % ("通过" if ok else "失败", path))
                for p in probs:
                    print("  - " + p)
            return EXIT_OK if ok else EXIT_ERR
        if sub == "stats":
            _out(st.summary(gate.conn, gate.store.audit), args.json)
            return EXIT_OK
    return EXIT_ERR


def cmd_replay(args, cfg: RuntimeConfig) -> int:
    from ..runtime.replay import replay_one, replay_batch
    with _ctx(cfg) as gate:
        if args.command == "replay":
            res = replay_one(gate.conn, args.request_id,
                             args.version or None)
            if not res.get("found"):
                print("没有这条决策: %s" % args.request_id)
                return EXIT_ERR
            if args.json:
                _out(res, True)
            else:
                print("原决策: %s" % res["original"]["effect"])
                print("重放:   %s" % res["replayed"]["effect"])
                print("一致:   %s" % res["consistent"])
            return EXIT_OK if res["consistent"] else EXIT_ERR
        res = replay_batch(gate.conn, args.version or None, args.limit)
        if args.json:
            _out(res, True)
        else:
            print("重放 %d 条，不一致 %d 条" % (res["total"], res["mismatch"]))
        return EXIT_OK if res["consistent"] else EXIT_ERR


def cmd_doctor(args, cfg: RuntimeConfig) -> int:
    from ..evals import doctor
    report = doctor()
    if args.json:
        _out({"ok": report.ok, "passed": report.passed, "total": report.total},
             True)
    else:
        print(report.render())
    return EXIT_OK if report.ok else EXIT_ERR


def cmd_eval(args, cfg: RuntimeConfig) -> int:
    from ..evals.cases import run_cases
    result = run_cases(args.cases)
    if args.json:
        _out(result, True)
    else:
        print("评测用例 %d/%d 通过" % (result["passed"], result["total"]))
        for item in result["details"]:
            if not item["ok"]:
                print("  FAIL %s: %s" % (item["name"], item.get("detail", "")))
    return EXIT_OK if result["ok"] else EXIT_ERR


def cmd_serve(args, cfg: RuntimeConfig) -> int:
    from ..bridges.mcp import McpServer
    from ..bridges.http_server import serve as http_serve
    with _ctx(cfg) as gate:
        if args.transport == "stdio":
            return McpServer(gate).serve(sys.stdin, sys.stdout)
        return http_serve(gate, args.host, args.port)


def cmd_stats(args, cfg: RuntimeConfig) -> int:
    from ..runtime import stats as st
    with _ctx(cfg) as gate:
        _out(st.summary(gate.conn, gate.store.audit), args.json)
        return EXIT_OK


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------

def main(argv: Optional[List[str]] = None) -> int:
    args = parse(argv)
    if getattr(args, "show_version", False):
        print("policygate %s" % __version__)
        return EXIT_OK
    if not getattr(args, "command", None):
        print("用法: policygate <command>，见 --help")
        return EXIT_ERR
    try:
        cfg = _load_cfg(args)
    except ConfigError as exc:
        print("配置错误: %s" % exc)
        return EXIT_ERR

    handlers = {
        "init": cmd_init,
        "policy": cmd_policy,
        "approvals": cmd_approvals,
        "sessions": cmd_sessions,
        "audit": cmd_audit,
        "replay": cmd_replay,
        "replay-batch": cmd_replay,
        "doctor": cmd_doctor,
        "eval": cmd_eval,
        "serve": cmd_serve,
        "stats": cmd_stats,
    }
    if args.command == "check":
        return cmd_check(args, cfg, explain_only=False)
    if args.command == "explain":
        return cmd_check(args, cfg, explain_only=True)
    if args.command == "lint":
        return cmd_policy(argparse_namespace(policy_cmd="lint", path=args.path,
                                              json=args.json), cfg)
    fn = handlers.get(args.command)
    if fn is None:
        print("未知命令: %s" % args.command)
        return EXIT_ERR
    return fn(args, cfg)


def argparse_namespace(**kw: Any) -> Any:
    class NS:
        pass
    ns = NS()
    for k, v in kw.items():
        setattr(ns, k, v)
    return ns


if __name__ == "__main__":
    raise SystemExit(main())
