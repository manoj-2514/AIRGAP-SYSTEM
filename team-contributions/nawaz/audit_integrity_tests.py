"""Supplementary audit tests; every test uses a disposable SQLite database."""

import hashlib
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2] / "clarix-backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from clarix.audit import GENESIS, AuditLog, canonical_of
from clarix.db import Database


class AuditIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="clarix_audit_verify_"))
        self.db = Database(self.directory / "audit-test.sqlite3")
        self.audit = AuditLog(self.db)
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        self.db.close()
        shutil.rmtree(self.directory, ignore_errors=True)

    def add(self, **overrides):
        event = {"user": "tester", "action": "test action", "component": "verification",
                 "risk": "LOW", "decision": "ALLOW", "classification": "PUBLIC", "payload": "test"}
        event.update(overrides)
        return self.audit.append(**event)

    @staticmethod
    def checkpoint(event):
        return {"sequence": int(event["id"][4:]), "eventId": event["id"], "hash": event["hash"],
                "checkpointTime": event["timestamp"], "formatVersion": 1}

    def _unsafe_db_edit(self, statement, params=()):
        # Deliberately limited to this disposable database; production DB is never opened.
        connection = self.db.conn()
        connection.execute("DROP TRIGGER audit_no_update")
        connection.execute("DROP TRIGGER audit_no_delete")
        connection.execute(statement, params)

    def test_valid_chain_recomputes_independently(self):
        first, second = self.add(), self.add(action="second")
        self.assertEqual(first["prevHash"], GENESIS)
        self.assertEqual(second["prevHash"], first["hash"])
        record = {key: second[key] for key in ("id", "timestamp", "user", "action", "component", "risk", "decision", "classification", "payload")}
        expected = hashlib.sha256((second["prevHash"] + canonical_of(record)).encode("utf-8")).hexdigest()
        self.assertEqual(second["hash"], expected)
        self.assertEqual(self.audit.verify()["ok"], True)

    def test_modified_audit_record_is_detected(self):
        self.add(); self.add(action="second")
        self._unsafe_db_edit("UPDATE audit_events SET action=? WHERE seq=1", ("forged",))
        result = self.audit.verify()
        self.assertFalse(result["ok"])
        self.assertTrue(any("Record contents" in p["reason"] for p in result["problems"]))

    def test_sequence_and_parent_mismatch_is_detected(self):
        self.add(); self.add(action="second"); self.add(action="third")
        self._unsafe_db_edit("UPDATE audit_events SET seq=? WHERE seq=?", (4, 2))
        result = self.audit.verify()
        self.assertFalse(result["ok"])
        self.assertTrue(any("Sequence" in p["reason"] or "Parent hash" in p["reason"] for p in result["problems"]))

    def test_checkpoint_matches_and_rejects_event_or_hash_mismatch(self):
        checkpoint = self.checkpoint(self.add())
        self.add(action="later")
        self.assertTrue(self.audit.verify_checkpoint(checkpoint)["ok"])
        wrong_id = {**checkpoint, "eventId": "EVT-000002"}
        wrong_hash = {**checkpoint, "hash": "f" * 64}
        self.assertEqual(self.audit.verify_checkpoint(wrong_id)["reasonCode"], "checkpoint_event_mismatch")
        self.assertEqual(self.audit.verify_checkpoint(wrong_hash)["reasonCode"], "checkpoint_hash_mismatch")

    def test_checkpoint_detects_short_log_and_malformed_checkpoint(self):
        checkpoint = self.checkpoint(self.add()); self.add(action="second")
        self._unsafe_db_edit("DELETE FROM audit_events WHERE seq=2")
        self.assertEqual(self.audit.verify_checkpoint(checkpoint)["reasonCode"], "checkpoint_matches")
        ahead = {**checkpoint, "sequence": 2, "eventId": "EVT-000002"}
        self.assertEqual(self.audit.verify_checkpoint(ahead)["reasonCode"], "checkpoint_ahead_of_log")
        self.assertEqual(self.audit.verify_checkpoint("not an object")["reasonCode"], "checkpoint_malformed")

    def test_append_only_triggers_reject_normal_mutation(self):
        self.add()
        with self.assertRaises(sqlite3.DatabaseError):
            self.db.x("UPDATE audit_events SET action='changed'")
        with self.assertRaises(sqlite3.DatabaseError):
            self.db.x("DELETE FROM audit_events")


if __name__ == "__main__":
    unittest.main()

