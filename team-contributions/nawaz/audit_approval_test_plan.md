# Audit and approval verification test plan

This package supplements the existing Clarix tests. It imports the current implementation but creates its own temporary SQLite database for every test. It does not open, alter, or verify the configured production database.

## Approval lifecycle

An approval request is created when policy returns `REQUIRE_APPROVAL`. The request stores the exact action metadata and, when applicable, a serialized pending action. Its initial state is `PENDING`; the action is suspended and must not execute while it remains pending.

An operator resolves a pending request with either `APPROVED` or `DENIED`. Approval records the operator, time, optional note, and an audit event. If a pending action exists, approval resumes that action through the normal runtime entry point. Denial cancels the request and does not resume it.

The configured default approval timeout is 300 seconds. `expire_stale()` finds pending rows whose `expires_at` is in the past and changes them to `DENIED`, with `resolved_by='system'` and an expiry note. Expiry is cancellation, not approval, and a later resolution attempt must fail.

Resolution is a conditional database update: `UPDATE approvals ... WHERE id=? AND status='PENDING'`. The implementation checks the affected-row count, so two concurrent operators cannot both resolve the same request. A second resolution receives a conflict instead of changing the already terminal state.

Approval is not a policy bypass. Resumption calls the runtime with `approved=True`, but the runtime evaluates policy before execution. A policy result of `BLOCK` remains a block, so the tool executor and execution counter must not be reached.

## Audit ledger integrity

Each audit record has a sequence, event ID, canonical JSON representation of all security-relevant fields, a previous hash, and a SHA-256 hash calculated as:

`SHA256(previous_hash + canonical_record)`

The first record uses a 64-zero genesis value. Verification reads the stored security fields, recomputes canonical JSON and hashes, checks sequence/event-ID continuity, and checks every parent link. Tests cover a valid chain, edited fields, deleted or missing sequence entries, and a recomputed single-row hash that breaks the successor's parent link.

SQLite triggers make the audit table append-only during normal operation. The tamper tests deliberately remove those triggers only inside the temporary test database to model an attacker with database write access; production data is never used.

## Independent checkpoints

A checkpoint is a small externally retained object containing `sequence`, `eventId`, `hash`, `checkpointTime`, and `formatVersion=1`. `verify_checkpoint()` first verifies the entire current chain, then confirms that the recorded event ID and hash still match the recorded sequence. Appending later valid events does not invalidate an earlier checkpoint. A shortened log, event-ID mismatch, hash mismatch, malformed object, or unsupported format is rejected.

The checkpoint is independent only if it is stored outside the database and its authenticity/integrity is protected. It is an anchor for a known point in the ledger, not a replacement for chain verification.

## Limitations of tamper-evident logging

Hash chaining detects many edits, deletions, insertions, and reorderings, but it does not prevent an attacker from changing the database. It cannot establish truth about an event that was never logged, protect an unanchored head hash from an attacker who can rewrite the database and checkpoint, or provide non-repudiation by itself. Database administrators, the host, application code, clocks, and external checkpoint storage remain trust dependencies. It also does not provide physical air-gap isolation; network containment must be enforced separately at the operating-system or infrastructure layer.

## Running the tests

From the repository root:

```bash
python3 -m unittest discover -s team-contributions/nawaz -p '*_tests.py'
```

Equivalently, from `clarix-backend` after the package files are available on `PYTHONPATH`:

```bash
PYTHONPATH=. python3 -m unittest discover -s ../team-contributions/nawaz -p '*_tests.py'
```
