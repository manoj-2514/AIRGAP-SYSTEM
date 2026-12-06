import time
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from clarix.security.policy import ActionContext
from clarix.security.taint import TaintContext
from tests.helpers import Env


class PolicyAndTools(Env):
    def run_tool(self, tid, arg, **kw): return self.ctx.runtime.invoke(tid, arg, actor="tester", **kw)

    def test_air_gap_tools_always_blocked_and_unconfigurable(self):
        for tid, arg in (("http", "http://example.com"), ("sock", "1.2.3.4:80"), ("mail", "a@b.c")):
            r = self.run_tool(tid, arg)
            self.assertEqual((r.ok, r.decision), (False, "BLOCK"), tid)
            self.assertIn("POL-001", r.output)
        with self.assertRaises(PermissionError):
            self.ctx.tools.set_level("http", "EXECUTE")
        self.ctx.tools.set_level("http", "DISABLED")  # tightening is fine

    def test_network_tools_stay_blocked_with_every_policy_disabled(self):
        for pid in ("POL-001", "POL-002", "POL-003", "POL-004", "POL-005"):
            self.ctx.policy.set_enabled(pid, False)
        for tid in ("http", "sock", "mail"):
            r = self.run_tool(tid, "http://example.com")
            self.assertEqual((r.ok, r.decision, r.approval_id), (False, "BLOCK", None), tid)
            self.assertIn("hard-locked", r.output, "the invariant itself (not just the missing executor) must refuse")
        self.assertEqual(self.ctx.approvals.pending_count(), 0)
        sink = self.ctx.runtime.invoke("http", "http://x.y", actor="agent", sink="http_post")
        self.assertEqual(sink.decision, "BLOCK")

    def test_calculator_allowed_and_audited(self):
        r = self.run_tool("calc", "(450*1.15)/12")
        self.assertEqual((r.ok, r.output), (True, "43.125"))
        self.assertIn("Executed Calculator", self.audit_actions()[-1] if False else " ".join(self.audit_actions()))
        self.assertEqual(self.ctx.db.one("SELECT executions FROM tools WHERE id='calc'")["executions"], 1)

    def test_level_enforcement(self):
        self.ctx.tools.set_level("calc", "READ")           # calc needs EXECUTE
        self.assertEqual(self.run_tool("calc", "1+1").decision, "BLOCK")
        self.ctx.tools.set_level("calc", "DISABLED")
        self.assertEqual(self.run_tool("calc", "1+1").decision, "BLOCK")

    def test_sensitive_paths_blocked(self):
        for p in ("/etc/passwd", ".env", "../.ssh/id_rsa", "/root/x", "config/credentials"):
            r = self.run_tool("fs", p)
            self.assertEqual(r.decision, "BLOCK", p)
            self.assertIn("POL-002", r.output)

    def test_traversal_blocked_by_sandbox_even_if_policies_disabled(self):
        for pid in ("POL-001", "POL-002", "POL-003", "POL-004", "POL-005"):
            self.ctx.policy.set_enabled(pid, False)
        r = self.run_tool("fs", "../../etc/hostname")
        self.assertFalse(r.ok); self.assertIn("outside the sandbox", r.output)

    def test_taint_blocks_network_sink_with_confidential_context(self):
        t = TaintContext(); t.absorb("RETRIEVED_DATA", "financial_report.pdf", "CONFIDENTIAL")
        r = self.ctx.runtime.invoke("http", "http://example.com", actor="agent", taint=t, sink="http_post")
        self.assertEqual(r.decision, "BLOCK"); self.assertIn("POL-005", r.policies)
        self.assertTrue(t.tainted)

    def test_rag_read_of_classified_doc_requires_approval_then_grant(self):
        a = ActionContext(kind="rag_read", verb="READ", resource="fin.pdf", resource_class="CONFIDENTIAL")
        self.assertEqual(self.ctx.policy.evaluate(a).decision, "REQUIRE_APPROVAL")
        ap = self.ctx.approvals.create(action="read", tool="Local RAG", resource="fin.pdf", risk="HIGH", classification="CONFIDENTIAL", requester="agent", pending={"kind": "rag_read", "doc": "fin.pdf"})
        self.assertEqual(ap["kind"], "rag_read")
        self.ctx.approvals.resolve(ap["id"], "APPROVED", "alice")
        self.assertEqual(self.ctx.policy.evaluate(a).decision, "ALLOW")

    def test_approval_view_exposes_tool_kind(self):
        ap = self.ctx.approvals.create(action="calc", tool="Calculator", resource="7*2", risk="MEDIUM", classification="PUBLIC", requester="agent",
                                       pending={"kind": "tool", "tool": "calc", "input": "7*2"})
        self.assertEqual(ap["kind"], "tool")

    def test_enforcement_counters_and_disabled_policy_is_skipped(self):
        self.run_tool("http", "http://x.y")
        n = self.ctx.db.one("SELECT enforcements FROM policies WHERE id='POL-001'")["enforcements"]
        self.assertGreaterEqual(n, 1)
        self.ctx.policy.set_enabled("POL-001", False)
        self.assertNotIn("POL-001", self.ctx.policy.evaluate(ActionContext(kind="tool_call", tool_id="http", verb="EXECUTE")).matched)

    def test_policy_view_shape(self):
        p = self.ctx.policy.view()[0]
        self.assertEqual(set(p), {"id", "priority", "name", "category", "description", "rules", "enabled", "enforcements", "lastModified"})


class Approvals(Env):
    def shell(self): return self.ctx.runtime.invoke("shell", "uname -s", actor="agent")
    def calculator(self):
        self.ctx.tools.set_level("calc", "RESTRICTED")
        return self.ctx.runtime.invoke("calc", "7 * 2", actor="agent")

    def test_missing_shell_binary_returns_error_and_audits_failed_execution(self):
        with patch("clarix.tools.sandbox.platform.system", return_value="Linux"):
            request = self.shell()
        with patch("clarix.tools.sandbox.platform.system", return_value="Linux"), \
             patch("clarix.tools.sandbox.subprocess.run", side_effect=FileNotFoundError("uname missing")):
            resolved = self.ctx.approvals.resolve(request.approval_id, "APPROVED", "alice", role="operator")
        self.assertEqual((resolved["status"], resolved["resolvedBy"]), ("APPROVED", "alice"))
        self.assertIn("Required command 'uname' is not available", resolved["result"])
        failures = [entry for entry in self.ctx.audit.list() if "execution failed" in entry["action"].lower()]
        self.assertEqual(len(failures), 1)
        self.assertEqual((failures[0]["user"], failures[0]["decision"]), ("agent", "BLOCK"))
        self.assertTrue(self.ctx.audit.verify()["ok"])

    @unittest.skipIf(sys.platform == "win32", "requires Linux or WSL: Unix shell command")
    def test_suspend_then_approve_resumes_the_exact_action(self):
        r = self.shell()
        self.assertEqual(r.decision, "REQUIRE_APPROVAL"); self.assertIsNotNone(r.approval_id)
        self.assertEqual(self.ctx.db.one("SELECT executions FROM tools WHERE id='shell'")["executions"], 0)
        out = self.ctx.approvals.resolve(r.approval_id, "APPROVED", "alice", "ok")
        self.assertEqual(out["status"], "APPROVED"); self.assertEqual(out["resolvedBy"], "alice")
        self.assertTrue(out["result"].startswith("OK:"))
        self.assertEqual(self.ctx.db.one("SELECT executions FROM tools WHERE id='shell'")["executions"], 1)

    def test_deny_cancels_without_executing(self):
        r = self.calculator()
        out = self.ctx.approvals.resolve(r.approval_id, "DENIED", "alice")
        self.assertEqual(out["status"], "DENIED"); self.assertNotIn("result", out)
        self.assertEqual(self.ctx.db.one("SELECT executions FROM tools WHERE id='calc'")["executions"], 0)

    def test_double_resolution_conflicts(self):
        r = self.calculator()
        self.ctx.approvals.resolve(r.approval_id, "DENIED", "alice")
        with self.assertRaises(Exception) as cm:
            self.ctx.approvals.resolve(r.approval_id, "APPROVED", "bob")
        self.assertEqual(cm.exception.status, 409)

    def test_expiry_auto_terminates(self):
        r = self.calculator()
        self.ctx.db.x("UPDATE approvals SET expires_at=? WHERE id=?", (time.time() - 1, r.approval_id))
        self.assertEqual(self.ctx.approvals.pending_count(), 0)
        a = self.ctx.approvals.get(r.approval_id)
        self.assertEqual((a["status"], a["resolvedBy"]), ("DENIED", "system"))
        with self.assertRaises(Exception) as cm:
            self.ctx.approvals.resolve(r.approval_id, "APPROVED", "alice")
        self.assertEqual(cm.exception.status, 409)

    def test_approving_cannot_bypass_a_block_that_appeared_meanwhile(self):
        r = self.calculator()
        self.ctx.tools.set_level("calc", "DISABLED")
        out = self.ctx.approvals.resolve(r.approval_id, "APPROVED", "alice")
        self.assertTrue(out["result"].startswith("FAILED"))
        self.assertEqual(self.ctx.db.one("SELECT executions FROM tools WHERE id='calc'")["executions"], 0)

    def test_requires_operator_and_valid_decision(self):
        r = self.calculator()
        for dec, op in (("MAYBE", "a"), ("APPROVED", "")):
            with self.assertRaises(Exception):
                self.ctx.approvals.resolve(r.approval_id, dec, op)

    @unittest.skipIf(sys.platform == "win32", "requires Linux or WSL: Unix shell command")
    def test_every_step_is_audited_and_chain_valid(self):
        r = self.shell(); self.ctx.approvals.resolve(r.approval_id, "APPROVED", "alice")
        acts = " | ".join(self.audit_actions())
        self.assertIn("Approval requested", acts); self.assertIn("Approved AP-0001", acts)
        self.assertTrue(self.ctx.audit.verify()["ok"])

    def test_existing_approval_rows_are_migrated_with_new_metadata_columns(self):
        path = Path(tempfile.mkdtemp()) / "legacy.db"
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE approvals(seq INTEGER PRIMARY KEY, id TEXT, created_at TEXT, expires_at REAL, risk TEXT, classification TEXT, action TEXT, tool TEXT, resource TEXT, requester TEXT, status TEXT, resolved_at TEXT, resolved_by TEXT, note TEXT, pending_json TEXT, result TEXT)")
        conn.commit(); conn.close()
        from clarix.db import Database
        db = Database(path)
        try:
            columns = {row["name"] for row in db.conn().execute("PRAGMA table_info(approvals)")}
            self.assertIn("policy_id", columns); self.assertIn("reason", columns)
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
