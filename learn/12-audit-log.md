# 12. Audit log

## 1. The idea in 3 lines

The audit log is a sequence of recorded security and system events.
Each record is linked to the previous one with a SHA-256 hash.
Verification detects changed links, but the log is not tamper-proof against full database replacement.

## 2. How it is built

- `clarix-backend/clarix/audit.py`: `AuditLog.append`, `_canonical`, `chain_hash`, `list`, `head`, and `verify`.
- `clarix-backend/clarix/db.py`: `audit_events` table and `audit_no_update` / `audit_no_delete` triggers.
- `clarix-backend/clarix/web/routes.py`: API routes for audit events, chain, head and verification.
- `frontend/js/pages/activity.js`: displays events, requests verification/head, and builds CSV in the browser.
- `scripts/demo/tamper-demo.py`: edits a temporary database copy for the tamper demonstration; does not need to modify the live database.

## 3. Step-by-step workflow

1. `AuditLog.append` accepts event fields and validates risk, decision and classification. Decisions are `ALLOW`, `BLOCK`, and `REQUIRE_APPROVAL`.
2. It takes a thread lock and opens a serialized write transaction. `Database.tx` uses `BEGIN IMMEDIATE`.
3. The first previous hash is `GENESIS`, a string of 64 zeroes. IDs are `EVT-{seq:06d}`.
4. Canonical JSON uses these exact fields in this order: `id`, `timestamp`, `user`, `action`, `component`, `risk`, `decision`, `classification`, `payload`. JSON keys are sorted, separators compact, and Unicode retained.
5. It computes `SHA256((previous_hash + canonical_json).encode("utf-8"))`. The database row stores sequence, fields, canonical JSON, previous hash and current hash.
6. SQLite triggers reject ordinary row updates and deletions. `verify` recomputes canonical JSON from the fields (not trusting stored canonical/hash), checks sequential IDs, previous-hash links and each digest, then reports count/problems/head.
7. `GET /api/audit` and `/api/audit/chain` list records; `/api/audit/head` returns the current count/ID/hash; `/api/audit/verify` checks the chain.
8. The Activity page's CSV export is assembled in the browser. CSV cells beginning with `=`, `+`, `-`, or `@` are prefixed with a single quote to reduce spreadsheet formula execution risk. It is not a server-side audit export endpoint.
9. `scripts/demo/tamper-demo.py` copies the configured database to a temporary file, alters a row in the copy, verifies that copy and removes it. The real database must not be used as the tamper target.

## 4. Flow diagram

```text
event fields -> canonical JSON
                     |
previous hash -------+
                     v
            SHA-256(previous + JSON)
                     |
      SQLite row: fields + prev hash + hash
                     |
        next record links to this hash

verify = recompute all records -> intact OR mismatch report
```

## 5. Worked example

For sequence 1, the previous hash is 64 zeroes and the ID is `EVT-000001`. The code canonicalizes the event fields, then hashes the zero string followed by that canonical JSON. Sequence 2 uses sequence 1's hash as its `prev_hash`. If someone changes sequence 1's action text but leaves the hashes untouched, recomputing its digest produces a different value, and verification reports a problem. A sample screenshot's hash cannot be confirmed as the current head without querying that running project instance.

## 6. Why this design

Linking each record to its predecessor makes edits detectable by recomputation. The lock and immediate transaction serialize concurrent writers so they cannot race the sequence/head. Triggers make routine SQL update/delete attempts fail. A separately stored trusted checkpoint would help detect a complete replacement/recomputed chain; **Alternative (not in our code)**, because no external checkpoint mechanism was found.

## 7. Limits and weak points

- The digest proves consistency of the data being verified, not that every real-world event was recorded.
- Since the log and hashes are in the same SQLite database, an attacker with sufficient access could replace or rewrite the database and recompute the chain.
- The chain is tamper-evident, not tamper-proof.
- No audit-log export API was found; the visible CSV export is frontend-generated from fetched rows.
- No database content was read while preparing this guide.

## 8. How it is tested

`clarix-backend/tests/test_audit.py` covers `test_chain_links_and_independent_hash`, `test_append_only_triggers`, edited fields, recomputed single-row hashes, deleted events, invalid enums/control characters, and `test_concurrent_appends_keep_a_single_valid_chain`. `clarix-backend/tests/test_api.py` includes `DevMode.test_audit_endpoints`. A dedicated unit test for `scripts/demo/tamper-demo.py` is **NOT FOUND IN CODE** in the inspected tests.

## 9. Five viva questions

1. **What does the latest hash represent?** The digest for the latest event, linked to the preceding digest.
2. **What does “Log is intact” mean?** The verifier found no broken sequence, canonical record or hash link in the checked rows.
3. **Can a hash chain prevent all tampering?** No. It detects inconsistency but cannot independently prove the database was never replaced.
4. **Why use a lock around append?** To serialize concurrent event creation and maintain one valid order.
5. **What is the first event linked to?** `GENESIS`, which is 64 zeroes.

### Check yourself

- Which fields are used to form the canonical audit record?
- What is the difference between tamper-evident and tamper-proof?
- Why should a tamper demonstration use a copy of the database?
