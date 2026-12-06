"""Append-only, hash-chained audit ledger.

hash = SHA-256( prev_hash + canonical_record ), genesis prev_hash = 64 zeros.
`canonical` is a compact, key-sorted JSON of EVERY field, so editing any field breaks the chain.
Append-only is enforced by SQLite triggers; tamper-EVIDENCE (not prevention) comes from the chain,
and is only as strong as an externally anchored head hash (see GET /api/audit/head and the README).
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
from datetime import datetime

from .classification import CLASSES, RISKS
from .db import Database
from .util import utcstamp

GENESIS = "0" * 64
DECISIONS = ("ALLOW", "BLOCK", "REQUIRE_APPROVAL")
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
FIELDS = ("id", "timestamp", "user", "action", "component", "risk", "decision", "classification", "payload")
CHECKPOINT_FIELDS = {"sequence", "eventId", "hash", "checkpointTime", "formatVersion"}
_CHECKPOINT_ID = re.compile(r"^EVT-\d{6,}$")
_CHECKPOINT_HASH = re.compile(r"^[0-9a-f]{64}$")


def canonical_of(rec: dict) -> str:
    return json.dumps({k: rec[k] for k in FIELDS}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def chain_hash(prev_hash: str, canonical: str) -> str:
    return hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()


def _clean(s: str, n: int) -> str:
    return _CTRL.sub("", str(s))[:n]


class AuditLog:
    def __init__(self, db: Database):
        self.db = db
        self._lock = threading.RLock()  # reentrant so approval audit entries can join an outer transaction

    def append(self, *, user: str, action: str, component: str, risk: str, decision: str,
               classification: str, payload: str = "") -> dict:
        if risk not in RISKS or decision not in DECISIONS or classification not in CLASSES:
            raise ValueError("invalid risk/decision/classification for audit event")
        with self._lock:
            connection = self.db.conn()
            if connection.in_transaction:
                return self._append(connection, user, action, component, risk, decision, classification, payload)
            with self.db.tx() as connection:
                return self._append(connection, user, action, component, risk, decision, classification, payload)

    @staticmethod
    def _append(c, user: str, action: str, component: str, risk: str, decision: str,
                classification: str, payload: str) -> dict:
        last = c.execute("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
        seq = (last["seq"] if last else 0) + 1
        prev = last["hash"] if last else GENESIS
        rec = {"id": f"EVT-{seq:06d}", "timestamp": utcstamp(), "user": _clean(user, 80), "action": _clean(action, 300),
               "component": _clean(component, 60), "risk": risk, "decision": decision,
               "classification": classification, "payload": _clean(payload, 2000)}
        canon = canonical_of(rec)
        h = chain_hash(prev, canon)
        c.execute(
            "INSERT INTO audit_events(seq,id,timestamp,user,action,component,risk,decision,classification,payload,canonical,prev_hash,hash)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (seq, rec["id"], rec["timestamp"], rec["user"], rec["action"], rec["component"], risk, decision,
             classification, rec["payload"], canon, prev, h))
        return {**rec, "canonical": canon, "hash": h, "prevHash": prev}

    @staticmethod
    def _row(r) -> dict:
        return {"id": r["id"], "timestamp": r["timestamp"], "user": r["user"], "action": r["action"],
                "component": r["component"], "risk": r["risk"], "decision": r["decision"],
                "classification": r["classification"], "payload": r["payload"], "canonical": r["canonical"],
                "hash": r["hash"], "prevHash": r["prev_hash"]}

    def list(self, limit: int = 1000) -> list[dict]:
        rows = self.db.q("SELECT * FROM (SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?) ORDER BY seq ASC", (limit,))
        return [self._row(r) for r in rows]

    def count(self) -> int:
        return self.db.one("SELECT COUNT(*) n FROM audit_events")["n"]

    def head(self) -> dict:
        r = self.db.one("SELECT seq, id, hash FROM audit_events ORDER BY seq DESC LIMIT 1")
        return {"count": self.count(), "id": r["id"] if r else None, "hash": r["hash"] if r else GENESIS}

    def verify(self) -> dict:
        """Recompute every hash from the stored FIELDS (never trusting stored canonical/hash)."""
        problems: list[dict] = []
        prev, expected_seq, n = GENESIS, 1, 0
        for r in self.db.q("SELECT * FROM audit_events ORDER BY seq ASC"):
            n += 1
            rec = {k: r[k] for k in FIELDS}
            if r["seq"] != expected_seq or r["id"] != f"EVT-{r['seq']:06d}":
                problems.append({"id": r["id"], "reason": "Sequence gap or id mismatch (event removed or inserted)"})
            if r["prev_hash"] != prev:
                problems.append({"id": r["id"], "reason": "Parent hash does not match previous block"})
            canon = canonical_of(rec)
            if canon != r["canonical"] or chain_hash(r["prev_hash"], canon) != r["hash"]:
                problems.append({"id": r["id"], "reason": "Record contents no longer match the stored hash"})
            prev, expected_seq = r["hash"], r["seq"] + 1
        return {"ok": not problems, "count": n, "problems": problems, "head": prev}

    def verify_checkpoint(self, checkpoint: object) -> dict:
        """Compare a small externally stored checkpoint with its event in the ledger."""
        if not isinstance(checkpoint, dict):
            return {"ok": False, "reasonCode": "checkpoint_malformed", "message": "Checkpoint must be a JSON object."}
        missing = CHECKPOINT_FIELDS - checkpoint.keys()
        if missing:
            return {"ok": False, "reasonCode": "checkpoint_missing_fields", "message": "Checkpoint is missing one or more required fields."}
        if checkpoint.keys() != CHECKPOINT_FIELDS:
            return {"ok": False, "reasonCode": "checkpoint_unexpected_fields", "message": "Checkpoint contains fields that are not allowed."}
        version = checkpoint.get("formatVersion")
        if type(version) is not int or version != 1:
            return {"ok": False, "reasonCode": "checkpoint_version_unsupported", "message": "This checkpoint format version is not supported."}
        sequence = checkpoint.get("sequence")
        event_id = checkpoint.get("eventId")
        digest = checkpoint.get("hash")
        stamp = checkpoint.get("checkpointTime")
        if type(sequence) is not int or sequence < 1:
            return {"ok": False, "reasonCode": "checkpoint_malformed", "message": "Checkpoint sequence must be a positive integer."}
        if not isinstance(event_id, str) or not _CHECKPOINT_ID.fullmatch(event_id):
            return {"ok": False, "reasonCode": "checkpoint_malformed", "message": "Checkpoint eventId has an invalid format."}
        if not isinstance(digest, str) or not _CHECKPOINT_HASH.fullmatch(digest):
            return {"ok": False, "reasonCode": "checkpoint_malformed", "message": "Checkpoint hash must be 64 lowercase hexadecimal characters."}
        if not isinstance(stamp, str):
            return {"ok": False, "reasonCode": "checkpoint_malformed", "message": "Checkpoint time is missing or invalid."}
        try:
            datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return {"ok": False, "reasonCode": "checkpoint_malformed", "message": "Checkpoint time must use UTC format YYYY-MM-DD HH:MM:SS."}

        chain = self.verify()
        if not chain["ok"]:
            return {"ok": False, "reasonCode": "audit_chain_invalid", "message": "The audit log failed its normal hash-chain verification."}
        if chain["count"] < sequence:
            return {"ok": False, "reasonCode": "checkpoint_ahead_of_log", "message": "The audit log is shorter than this checkpoint."}
        row = self.db.one("SELECT id, hash FROM audit_events WHERE seq=?", (sequence,))
        if not row:
            return {"ok": False, "reasonCode": "checkpoint_ahead_of_log", "message": "The checkpoint sequence is not present in the audit log."}
        if row["id"] != event_id:
            return {"ok": False, "reasonCode": "checkpoint_event_mismatch", "message": "The event ID at this checkpoint sequence does not match."}
        if row["hash"] != digest:
            return {"ok": False, "reasonCode": "checkpoint_hash_mismatch", "message": "The hash at this checkpoint sequence does not match."}
        return {"ok": True, "reasonCode": "checkpoint_matches", "message": f"Checkpoint matches the audit log through entry {sequence}.", "sequence": sequence}
