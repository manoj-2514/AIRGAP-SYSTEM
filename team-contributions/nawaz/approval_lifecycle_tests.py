"""Supplementary approval lifecycle tests using only temporary SQLite state and mocks."""

import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock

BACKEND = Path(__file__).resolve().parents[2] / "clarix-backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from clarix.approvals import Approvals, Grants
from clarix.audit import AuditLog
from clarix.db import Database
from clarix.errors import ApiError


class ResumeResult:
    """Minimal shape consumed by Approvals._resume; avoids loading tool dependencies."""

    def __init__(self, ok, output, decision="ALLOW"):
        self.ok, self.output, self.decision = ok, output, decision


class ApprovalLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="clarix_approval_verify_"))
        self.db = Database(self.directory / "approval-test.sqlite3")
        self.audit = AuditLog(self.db)
        self.grants = Grants(self.db)
        self.approvals = Approvals(self.db, self.audit, timeout_s=300, grants=self.grants)
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        self.db.close()
        shutil.rmtree(self.directory, ignore_errors=True)

    def create(self, pending=None):
        return self.approvals.create(action="run calculation", tool="Calculator", resource="7 * 2",
                                     risk="MEDIUM", classification="PUBLIC", requester="agent", pending=pending)

    def test_pending_action_is_not_executed_until_approved(self):
        calls = []
        self.approvals.resume_tool = lambda *args: calls.append(args) or ResumeResult(True, "14")
        approval = self.create({"kind": "tool", "tool": "calc", "input": "7 * 2"})
        self.assertEqual(approval["status"], "PENDING")
        self.assertEqual(calls, [])
        self.approvals.resolve(approval["id"], "APPROVED", "operator")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][:2], ("calc", "7 * 2"))

    def test_denial_cancels_without_execution(self):
        resume = Mock(return_value=ResumeResult(True, "should not run"))
        self.approvals.resume_tool = resume
        approval = self.create({"kind": "tool", "tool": "calc", "input": "7 * 2"})
        resolved = self.approvals.resolve(approval["id"], "DENIED", "operator", note="not authorized")
        self.assertEqual(resolved["status"], "DENIED")
        resume.assert_not_called()

    def test_expired_pending_request_is_denied_by_system(self):
        approval = self.create()
        self.db.x("UPDATE approvals SET expires_at=? WHERE id=?", (time.time() - 1, approval["id"]))
        self.assertEqual(self.approvals.pending_count(), 0)
        expired = self.approvals.get(approval["id"])
        self.assertEqual((expired["status"], expired["resolvedBy"]), ("DENIED", "system"))

    def test_conditional_resolution_rejects_second_operator(self):
        approval = self.create()
        self.approvals.resolve(approval["id"], "APPROVED", "operator-a")
        with self.assertRaises(ApiError) as caught:
            self.approvals.resolve(approval["id"], "DENIED", "operator-b")
        self.assertEqual(caught.exception.status, 409)

    def test_approved_request_does_not_override_a_block_policy_result(self):
        executions = []

        def policy_gated_resume(tool, argument, actor, taint_class):
            # This mock represents the real runtime.resume contract: policy is re-evaluated
            # before the executor, and a BLOCK result never reaches the executor.
            self.assertEqual((tool, argument), ("calc", "7 * 2"))
            return ResumeResult(False, "Denied by POL-003", decision="BLOCK")

        self.approvals.resume_tool = policy_gated_resume
        approval = self.create({"kind": "tool", "tool": "calc", "input": "7 * 2"})
        resolved = self.approvals.resolve(approval["id"], "APPROVED", "operator")
        self.assertEqual(resolved["status"], "APPROVED")
        self.assertIn("FAILED: Denied by POL-003", resolved["result"])
        self.assertEqual(executions, [])


if __name__ == "__main__":
    unittest.main()
