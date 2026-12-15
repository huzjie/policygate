"""CLI 测试：子命令端到端（通过 main(argv) 直接调用）。"""
from __future__ import annotations

import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout

from policygate.cli.main import main

BUNDLE = {
    "name": "cli-test",
    "roles": {"ops": [], "viewer": []},
    "policies": [
        {"pid": "p-read", "effect": "permit", "principal": "role:viewer",
         "action": "git.read", "resource": "repo:**"},
        {"pid": "p-push", "effect": "permit", "principal": "role:ops",
         "action": "git.push", "resource": "repo:acme/*"},
        {"pid": "f-force", "effect": "forbid", "principal": "role:ops",
         "action": "git.push.force", "resource": "repo:acme/*",
         "priority": 10},
        {"pid": "a-del", "effect": "ask", "principal": "role:ops",
         "action": "repo.delete", "resource": "repo:acme/*"},
    ],
}


class CliCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pg-cli-")
        self.cfg_path = os.path.join(self.tmp, "cfg.json")
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            json.dump({"db_path": os.path.join(self.tmp, "pg.db"),
                       "audit_jsonl": os.path.join(self.tmp, "audit.jsonl")},
                      fh)
        self.policy_path = os.path.join(self.tmp, "policy.json")
        with open(self.policy_path, "w", encoding="utf-8") as fh:
            json.dump(BUNDLE, fh)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, *argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--config", self.cfg_path] + list(argv))
        return code, buf.getvalue()

    def test_version(self):
        code, out = self.run_cli("--version")
        self.assertEqual(code, 0)
        self.assertIn("policygate", out)

    def test_no_command(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--config", self.cfg_path])
        self.assertEqual(code, 1)

    def test_policy_validate_ok(self):
        code, out = self.run_cli("policy", "validate", self.policy_path)
        self.assertEqual(code, 0)
        self.assertIn("OK", out)

    def test_policy_validate_bad(self):
        bad = os.path.join(self.tmp, "bad.json")
        with open(bad, "w", encoding="utf-8") as fh:
            json.dump({"name": "x", "policies": [
                {"pid": "p", "effect": "permit", "principal": "**",
                 "action": "**", "resource": "**"}]}, fh)
        code, out = self.run_cli("policy", "validate", bad)
        self.assertEqual(code, 1)

    def test_policy_load_and_list(self):
        code, out = self.run_cli("policy", "load", self.policy_path)
        self.assertEqual(code, 0)
        self.assertIn("版本 1", out)
        code, out = self.run_cli("policy", "list")
        self.assertEqual(code, 0)
        self.assertIn("cli-test", out)

    def test_policy_show(self):
        self.run_cli("policy", "load", self.policy_path)
        code, out = self.run_cli("policy", "show")
        self.assertEqual(code, 0)
        self.assertIn("p-read", out)

    def test_policy_show_json(self):
        self.run_cli("policy", "load", self.policy_path)
        code, out = self.run_cli("policy", "show", "--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["version"], 1)

    def test_policy_load_no_activate(self):
        code, out = self.run_cli("policy", "load", self.policy_path,
                                 "--no-activate")
        self.assertEqual(code, 0)
        code, out = self.run_cli("policy", "show")
        self.assertNotEqual(code, 0)

    def test_policy_activate(self):
        self.run_cli("policy", "load", self.policy_path)
        code, out = self.run_cli("policy", "activate", "1")
        self.assertEqual(code, 0)

    def test_policy_activate_missing(self):
        code, out = self.run_cli("policy", "activate", "99")
        self.assertEqual(code, 1)

    def test_policy_diff(self):
        self.run_cli("policy", "load", self.policy_path)
        p2 = os.path.join(self.tmp, "p2.json")
        with open(p2, "w", encoding="utf-8") as fh:
            json.dump({"name": "x2", "policies": [
                {"pid": "p-only", "effect": "permit", "principal": "**",
                 "action": "x.y", "resource": "**"}]}, fh)
        self.run_cli("policy", "load", p2)
        code, out = self.run_cli("policy", "diff", "1", "2")
        self.assertEqual(code, 0)
        self.assertIn("p-only", out)

    def test_policy_export(self):
        self.run_cli("policy", "load", self.policy_path)
        out_path = os.path.join(self.tmp, "export.json")
        code, out = self.run_cli("policy", "export", out_path)
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(out_path))

    def test_check_allow(self):
        self.run_cli("policy", "load", self.policy_path)
        code, out = self.run_cli("check", "--principal", "bot=viewer",
                                 "--action", "git.read",
                                 "--resource", "repo:acme/api")
        self.assertEqual(code, 0)
        self.assertIn("ALLOW", out)

    def test_check_deny(self):
        self.run_cli("policy", "load", self.policy_path)
        code, out = self.run_cli("check", "--principal", "codex=ops",
                                 "--action", "git.push.force",
                                 "--resource", "repo:acme/api")
        self.assertEqual(code, 2)

    def test_check_ask(self):
        self.run_cli("policy", "load", self.policy_path)
        code, out = self.run_cli("check", "--principal", "codex=ops",
                                 "--action", "repo.delete",
                                 "--resource", "repo:acme/api")
        self.assertEqual(code, 3)

    def test_check_explain(self):
        self.run_cli("policy", "load", self.policy_path)
        code, out = self.run_cli("check", "--principal", "codex=ops",
                                 "--action", "git.push.force",
                                 "--resource", "repo:acme/api", "--explain")
        self.assertEqual(code, 2)
        self.assertIn("f-force", out)

    def test_check_json(self):
        self.run_cli("policy", "load", self.policy_path)
        code, out = self.run_cli("check", "--principal", "bot=viewer",
                                 "--action", "git.read",
                                 "--resource", "repo:acme/api", "--json")
        data = json.loads(out)
        self.assertEqual(data["effect"], "ALLOW")

    def test_check_bad_resource(self):
        self.run_cli("policy", "load", self.policy_path)
        code, out = self.run_cli("check", "--principal", "bot",
                                 "--action", "git.read", "--resource", "nocolon")
        self.assertEqual(code, 1)

    def test_check_bad_action(self):
        self.run_cli("policy", "load", self.policy_path)
        code, out = self.run_cli("check", "--principal", "bot",
                                 "--action", "bad",
                                 "--resource", "repo:acme/api")
        self.assertEqual(code, 1)

    def test_explain_command(self):
        self.run_cli("policy", "load", self.policy_path)
        code, out = self.run_cli("explain", "--principal", "codex=ops",
                                 "--action", "git.push.force",
                                 "--resource", "repo:acme/api")
        self.assertEqual(code, 0)
        self.assertIn("DENY", out)

    def test_check_no_record(self):
        self.run_cli("policy", "load", self.policy_path)
        self.run_cli("check", "--principal", "bot=viewer", "--action",
                     "git.read", "--resource", "repo:acme/api", "--no-record")
        code, out = self.run_cli("audit", "recent")
        self.assertNotIn("ALLOW", out)

    def test_audit_flow(self):
        self.run_cli("policy", "load", self.policy_path)
        code, out = self.run_cli("check", "--principal", "bot=viewer",
                                 "--action", "git.read",
                                 "--resource", "repo:acme/api", "--json")
        rid = json.loads(out)["request_id"]
        code, out = self.run_cli("audit", "recent")
        self.assertEqual(code, 0)
        self.assertIn("ALLOW", out)
        code, out = self.run_cli("audit", "history", rid)
        self.assertEqual(code, 0)
        code, out = self.run_cli("audit", "verify")
        self.assertEqual(code, 0)
        self.assertIn("通过", out)
        code, out = self.run_cli("audit", "stats")
        self.assertEqual(code, 0)

    def test_audit_history_missing(self):
        code, out = self.run_cli("audit", "history", "req_missing")
        self.assertEqual(code, 1)

    def test_stats(self):
        self.run_cli("policy", "load", self.policy_path)
        code, out = self.run_cli("stats")
        self.assertEqual(code, 0)

    def test_sessions_flow(self):
        code, out = self.run_cli("sessions", "open", "sess-1",
                                 "--principal", "codex", "--max-calls", "3")
        self.assertEqual(code, 0)
        code, out = self.run_cli("sessions", "list")
        self.assertIn("sess-1", out)
        code, out = self.run_cli("sessions", "revoke", "sess-1")
        self.assertEqual(code, 0)
        code, out = self.run_cli("sessions", "close", "sess-1")
        self.assertEqual(code, 0)

    def test_sessions_open_duplicate(self):
        self.run_cli("sessions", "open", "sess-1", "--principal", "codex")
        code, out = self.run_cli("sessions", "open", "sess-1",
                                 "--principal", "codex")
        self.assertEqual(code, 1)

    def test_approvals_flow(self):
        self.run_cli("policy", "load", self.policy_path)
        code, out = self.run_cli("check", "--principal", "codex=ops",
                                 "--action", "repo.delete",
                                 "--resource", "repo:acme/api")
        self.assertEqual(code, 3)
        # 从 audit 找 approval id
        code, out = self.run_cli("audit", "recent", "--json")
        rows = json.loads(out)
        # 拿第一条的 decision 里的 approval id
        code, out2 = self.run_cli("approvals", "list")
        self.assertEqual(code, 0)
        aid = [ln.split()[0] for ln in out2.splitlines() if ln.startswith("apr_")]
        self.assertTrue(aid)
        code, out = self.run_cli("approvals", "approve", aid[0], "--by", "alice")
        self.assertEqual(code, 0)
        self.assertIn("APPROVED", out)

    def test_approvals_show_unknown(self):
        code, out = self.run_cli("approvals", "show", "apr_nope")
        self.assertEqual(code, 1)

    def test_approvals_approve_unknown(self):
        code, out = self.run_cli("approvals", "approve", "apr_nope",
                                 "--by", "alice")
        self.assertEqual(code, 1)

    def test_doctor(self):
        code, out = self.run_cli("doctor")
        self.assertEqual(code, 0)

    def test_eval(self):
        eval_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "configs", "eval-cases.json")
        code, out = self.run_cli("eval", "--cases", eval_path)
        self.assertEqual(code, 0)

    def test_replay_consistent(self):
        self.run_cli("policy", "load", self.policy_path)
        code, out = self.run_cli("check", "--principal", "bot=viewer",
                                 "--action", "git.read",
                                 "--resource", "repo:acme/api", "--json")
        rid = json.loads(out)["request_id"]
        code, out = self.run_cli("replay", rid, "--version", "1")
        self.assertEqual(code, 0)
        self.assertIn("一致:   True", out)

    def test_replay_missing(self):
        code, out = self.run_cli("replay", "req_missing")
        self.assertEqual(code, 1)

    def test_replay_batch(self):
        self.run_cli("policy", "load", self.policy_path)
        self.run_cli("check", "--principal", "bot=viewer", "--action",
                     "git.read", "--resource", "repo:acme/api")
        code, out = self.run_cli("replay-batch", "--version", "1")
        self.assertEqual(code, 0)

    def test_lint(self):
        code, out = self.run_cli("lint", self.policy_path)
        self.assertEqual(code, 0)

    def test_init(self):
        d = os.path.join(self.tmp, "initdir")
        out_cfg = os.path.join(self.tmp, "init.json")
        code, out = self.run_cli("init", "--dir", d,
                                 "--config-out", out_cfg,
                                 "--policy", self.policy_path)
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(out_cfg))

    def test_unknown_command(self):
        # argparse 对未知子命令会 SystemExit(2)；这是我们期望的「拒绝运行」
        with self.assertRaises(SystemExit) as ctx:
            self.run_cli("nope")
        self.assertEqual(ctx.exception.code, 2)

    def test_bad_config(self):
        bad = os.path.join(self.tmp, "badcfg.json")
        with open(bad, "w", encoding="utf-8") as fh:
            fh.write("{oops")
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--config", bad, "doctor"])
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
