import hashlib
import sqlite3
import threading
import unittest

from clarix.audit import GENESIS, canonical_of
from tests.helpers import Env


class AuditTests(Env):
    def add(self, n=1, **kw):
        d = dict(user="u", action="act", component="C", risk="LOW", decision="ALLOW", classification="PUBLIC", payload="p")
        d.update(kw)
        return [self.ctx.audit.append(**d) for _ in range(n)]

    def test_chain_links_and_independent_hash(self):
        a, b = self.add(2)
        self.assertEqual(a["prevHash"], GENESIS)
        self.assertEqual(b["prevHash"], a["hash"])
        rec = {k: b[k] for k in ("id", "timestamp", "user", "action", "component", "risk", "decision", "classification", "payload")}
        self.assertEqual(b["hash"], hashlib.sha256((b["prevHash"] + canonical_of(rec)).encode()).hexdigest())
        self.assertTrue(self.ctx.audit.verify()["ok"])

    def test_append_only_triggers(self):
        self.add(2)
        for sql in ("UPDATE audit_events SET action='x'", "DELETE FROM audit_events"):
            with self.assertRaises(sqlite3.DatabaseError):
                self.ctx.db.x(sql)
        self.assertEqual(self.ctx.audit.count(), 2)

    def _tamper(self, sql):
        c = self.ctx.db.conn()
        c.execute("DROP TRIGGER audit_no_update"); c.execute("DROP TRIGGER audit_no_delete")  # attacker with DB write access
        c.execute(sql)

    @staticmethod
    def _checkpoint(entry):
        return {"sequence": int(entry["id"][4:]), "eventId": entry["id"], "hash": entry["hash"],
                "checkpointTime": entry["timestamp"], "formatVersion": 1}

    def test_checkpoint_still_matches_after_new_entries_are_appended(self):
        checkpoint = self._checkpoint(self.add(2)[-1])
        self.add()
        result = self.ctx.audit.verify_checkpoint(checkpoint)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["reasonCode"], "checkpoint_matches")

    def test_checkpoint_fails_when_normal_chain_verification_fails(self):
        checkpoint = self._checkpoint(self.add(2)[-1])
        self._tamper("UPDATE audit_events SET action='forged' WHERE seq=1")
        result = self.ctx.audit.verify_checkpoint(checkpoint)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reasonCode"], "audit_chain_invalid")

    def test_checkpoint_fails_when_log_is_shorter_than_checkpoint(self):
        checkpoint = self._checkpoint(self.add(3)[-1])
        self._tamper("DELETE FROM audit_events WHERE seq=3")
        self.assertTrue(self.ctx.audit.verify()["ok"])  # removing only the tail leaves a valid shorter chain
        result = self.ctx.audit.verify_checkpoint(checkpoint)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reasonCode"], "checkpoint_ahead_of_log")

    def test_checkpoint_fails_when_event_id_or_hash_at_sequence_differs(self):
        checkpoint = self._checkpoint(self.add(2)[-1])
        wrong_id = {**checkpoint, "eventId": "EVT-000001"}
        wrong_hash = {**checkpoint, "hash": "f" * 64}
        self.assertEqual(self.ctx.audit.verify_checkpoint(wrong_id)["reasonCode"], "checkpoint_event_mismatch")
        self.assertEqual(self.ctx.audit.verify_checkpoint(wrong_hash)["reasonCode"], "checkpoint_hash_mismatch")

    def test_checkpoint_rejects_malformed_missing_and_wrong_version_files(self):
        checkpoint = self._checkpoint(self.add()[-1])
        cases = [
            ("not an object", "checkpoint_malformed"),
            ({k: v for k, v in checkpoint.items() if k != "hash"}, "checkpoint_missing_fields"),
            ({**checkpoint, "formatVersion": 2}, "checkpoint_version_unsupported"),
            ({**checkpoint, "hash": "bad"}, "checkpoint_malformed"),
        ]
        for value, expected in cases:
            with self.subTest(expected=expected):
                result = self.ctx.audit.verify_checkpoint(value)
                self.assertFalse(result["ok"])
                self.assertEqual(result["reasonCode"], expected)
                self.assertTrue(result["message"])

    def test_detects_edited_field_even_when_canonical_and_hash_untouched(self):
        self.add(4)
        self._tamper("UPDATE audit_events SET decision='ALLOW', action='harmless' WHERE seq=2")
        r = self.ctx.audit.verify()
        self.assertFalse(r["ok"]); self.assertEqual(r["problems"][0]["id"], "EVT-000002")

    def test_detects_recomputed_single_row_hash(self):
        self.add(3)
        row = self.ctx.db.one("SELECT * FROM audit_events WHERE seq=2")
        rec = {k: row[k] for k in ("id", "timestamp", "user", "action", "component", "risk", "decision", "classification", "payload")}
        rec["action"] = "forged"
        canon = canonical_of(rec)
        h = hashlib.sha256((row["prev_hash"] + canon).encode()).hexdigest()
        self._tamper(f"UPDATE audit_events SET action='forged', canonical='{canon.replace(chr(39), chr(39) * 2)}', hash='{h}' WHERE seq=2")
        r = self.ctx.audit.verify()
        self.assertFalse(r["ok"])  # block 3's prev_hash no longer matches

    def test_detects_deleted_event(self):
        self.add(4)
        self._tamper("DELETE FROM audit_events WHERE seq=2")
        self.assertFalse(self.ctx.audit.verify()["ok"])

    def test_rejects_invalid_enums_and_strips_control_chars(self):
        with self.assertRaises(ValueError):
            self.add(risk="EXTREME")
        e = self.add(action="a\x00b\x1bc")[0]
        self.assertEqual(e["action"], "abc")

    def test_concurrent_appends_keep_a_single_valid_chain(self):
        ts = [threading.Thread(target=lambda: self.add(15)) for _ in range(6)]
        [t.start() for t in ts]; [t.join() for t in ts]
        r = self.ctx.audit.verify()
        self.assertTrue(r["ok"], r["problems"][:2]); self.assertEqual(r["count"], 90)


if __name__ == "__main__":
    unittest.main()
