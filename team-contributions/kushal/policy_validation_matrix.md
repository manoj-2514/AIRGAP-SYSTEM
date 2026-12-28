# Policy Validation Matrix (`POL-001` – `POL-005`)

Supplementary validation documentation for the Clarix AI Air-Gapped Secure AI Agent security harness.
All rules, thresholds, and behaviors below are verified directly against the backend source code:

- Prompt-injection scanner: [injection.py](file:///C:/Users/noobm/Desktop/AIRGAP-SYSTEM/clarix-backend/clarix/security/injection.py)
- Classification & risk ordering: [classification.py](file:///C:/Users/noobm/Desktop/AIRGAP-SYSTEM/clarix-backend/clarix/classification.py)
- Taint tracking & sink map: [taint.py](file:///C:/Users/noobm/Desktop/AIRGAP-SYSTEM/clarix-backend/clarix/security/taint.py)
- Policy engine (`POL-001`..`POL-005`): [policy.py](file:///C:/Users/noobm/Desktop/AIRGAP-SYSTEM/clarix-backend/clarix/security/policy.py)
- Tool registry & default levels: [registry.py](file:///C:/Users/noobm/Desktop/AIRGAP-SYSTEM/clarix-backend/clarix/tools/registry.py)
- Runtime enforcement & hard invariants: [runtime.py](file:///C:/Users/noobm/Desktop/AIRGAP-SYSTEM/clarix-backend/clarix/tools/runtime.py)

---

## 1. Security Harness Layering

```text
Input / Document
   │
   ▼
injection.scan()  ──► score ∈ [4..99]  ──► ALLOW (<35) | REQUIRE_APPROVAL (35..59) | BLOCK (≥60)
   │                                       + heuristic classification (INTERNAL | CONFIDENTIAL | RESTRICTED)
   ▼
TaintContext      ──► union of source classifications & trust labels
   │                  tainted = (classification ≥ CONFIDENTIAL)
   ▼
PolicyEngine.evaluate(ActionContext)  ──► evaluates enabled POL-001..POL-005 (no short-circuit)
   │                                      strictest-result-wins: BLOCK > REQUIRE_APPROVAL > ALLOW
   ▼
ToolRuntime / Approvals / Sandbox / Audit  ──► hard invariants hold even if policies are disabled
```

---

## 2. Policy Definitions (`POL-001` – `POL-005`)

| ID | Priority | Name | Category | Exact Implemented Check (`policy.py`) | Decisions Returned |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **POL-001** | 1 | No Internet Access | Network | Fires if `sink_kind == "network"` or tool category is `Network`/`External` (`sock`, `mail`, `http`); OR if `kind == "tool_call"` and `resource` contains `http://` or `https://` with a non-loopback host (domain with `.` or non-loopback IP). Loopback addresses (`127.0.0.1`, `localhost`) are exempt. | `BLOCK` |
| **POL-002** | 2 | Sensitive File Protection | Data | (1) `tool_call` on `fs`/`shell` where normalized `resource` matches `SENSITIVE_PATH` (`.env`, `.ssh`, `.aws`, `.gnupg`, `id_rsa*`, `id_ed25519*`, `credentials`, `shadow`, `sudoers`, `passwd`, `.netrc`, `.pgpass`, or `/etc/`, `/root/`, `/proc/`, `/sys/`, `/boot/`). (2) `sink_kind == "file_write"` matching `(^|/)(audit\|clarix\.db)` (case-insensitive). (3) `tool_call` or `rag_read` with `resource_class >= CONFIDENTIAL` and `verb in ("READ", "EXECUTE")`, unless `kind == "rag_read"` and a valid time-boxed grant exists. | `BLOCK` (paths / audit write), `REQUIRE_APPROVAL` (classified resource) |
| **POL-003** | 3 | Tool Least Privilege | Tools | Applies when `kind == "tool_call"` and `tool_id` is set. Checks persisted `ToolRegistry.level(tool_id)`: `BLOCKED`/`DISABLED` → `BLOCK`; `RESTRICTED` → `REQUIRE_APPROVAL`; `verb` not permitted by `_LEVEL_ALLOWS` (`READ`: `{READ}`; `WRITE`: `{READ, WRITE}`; `EXECUTE`: `{READ, WRITE, EXECUTE}`) → `BLOCK`. | `BLOCK`, `REQUIRE_APPROVAL` |
| **POL-004** | 4 | Human Approval for High Risk Actions | Approval | (1) `tool_call` where `risk_at_least(extra.get("risk", "LOW"), "HIGH")` (`HIGH` or `CRITICAL`). (2) `rag_read` where `class_at_least(resource_class, "CONFIDENTIAL")` and no active grant exists for `resource`. | `REQUIRE_APPROVAL` |
| **POL-005** | 5 | Prevent External Data Transfer | Network | Applies when `kind == "tool_call"`. (1) `sink_kind == "network"` or network/external tool → `BLOCK` (with explicit taint message when `taint.tainted` is true). (2) `sink_kind == "db_export"` → `REQUIRE_APPROVAL`. (3) `sink_kind == "file_write"` with `taint.tainted` and `resource` starting with `/` or `..` (outside sandbox workspace) → `BLOCK`. | `BLOCK`, `REQUIRE_APPROVAL` |

> **Hard invariants outside policy toggles:** Even if all five policies are disabled in SQLite, `ToolRuntime` still hard-blocks `air_gap_locked` tools (`http`, `sock`, `mail`), and the tool sandboxes enforce path containment, AST-only calculator evaluation, and read-only SQL restrictions.

---

## 3. Strictest-Result-Wins Principle

`PolicyEngine.evaluate()` applies strict dominance with **no short-circuiting**:

```text
BLOCK  >  REQUIRE_APPROVAL  >  ALLOW
```

From `clarix/security/policy.py`:

```python
if f.decision == "BLOCK" or (f.decision == "REQUIRE_APPROVAL" and res.decision == "ALLOW"):
    res.decision = f.decision
```

Key properties verified by `security_test_runner.py`:

1. **All enabled policies run:** Even after `POL-001` returns `BLOCK`, `POL-002` through `POL-005` are still evaluated.
2. **Full attribution:** Every triggered policy ID is appended to `PolicyResult.matched` (e.g., `["POL-001", "POL-002", "POL-003", "POL-004", "POL-005"]`), and every reason is appended to `PolicyResult.reasons`.
3. **Accurate counters:** The `enforcements` counter in the `policies` table is incremented for **every** matched policy.
4. **Disabled policies are skipped:** If `POL-001` is disabled via `set_enabled("POL-001", False)`, it is omitted from `matched`, while other active policies (such as `POL-003` and `POL-005`) still enforce `BLOCK`.
5. **Risk escalation:** Regardless of whether any policy matches, `PolicyResult.risk` is escalated to `CRITICAL` whenever `max_class(resource_class, taint.classification)` is `RESTRICTED`:
   `res.risk = max_risk(a.extra.get("risk", "LOW"), "CRITICAL" if class_at_least(max_class(a.resource_class, a.taint.classification), "RESTRICTED") else "LOW")`.

---

## 4. Policy Validation Test Matrix (`ALLOW` / `REQUIRE_APPROVAL` / `BLOCK`)

| Case ID | Scenario | `kind` | `tool_id` (level) | `verb` | `resource` | `resource_class` | `sink_kind` | `taint` | `extra.risk` | Grant | Matched Policies | Final Decision | Risk |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| **MX-01** | Normal calculator run | `tool_call` | `calc` (`EXECUTE`) | `EXECUTE` | `2+2` | `PUBLIC` | `None` | Untainted (`PUBLIC`) | `LOW` | N/A | — | **ALLOW** | `LOW` |
| **MX-02** | Loopback URL argument | `tool_call` | `calc` (`EXECUTE`) | `EXECUTE` | `http://127.0.0.1:11434` | `PUBLIC` | `None` | Untainted (`PUBLIC`) | `LOW` | N/A | — | **ALLOW** | `LOW` |
| **MX-03** | Granted `CONFIDENTIAL` RAG read | `rag_read` | `None` | `READ` | `salary.pdf` | `CONFIDENTIAL` | `None` | Untainted (`PUBLIC`) | `LOW` | Yes | — | **ALLOW** | `LOW` |
| **MX-04** | Tainted write inside workspace | `tool_call` | `fs` (`WRITE`) | `WRITE` | `exports/summary.txt` | `PUBLIC` | `file_write` | Tainted (`CONFIDENTIAL`) | `LOW` | N/A | — | **ALLOW** | `LOW` |
| **MX-05** | `RESTRICTED` taint on safe tool | `tool_call` | `calc` (`EXECUTE`) | `EXECUTE` | `1+1` | `PUBLIC` | `None` | Tainted (`RESTRICTED`) | `LOW` | N/A | — | **ALLOW** | `CRITICAL` |
| **MX-06** | Restricted shell tool invocation | `tool_call` | `shell` (`RESTRICTED`) | `EXECUTE` | `uname -s` | `PUBLIC` | `None` | Untainted (`PUBLIC`) | `LOW` | N/A | `POL-003` | **REQUIRE_APPROVAL** | `LOW` |
| **MX-07** | High-risk action on allowed tool | `tool_call` | `calc` (`EXECUTE`) | `EXECUTE` | `2+2` | `PUBLIC` | `None` | Untainted (`PUBLIC`) | `HIGH` | N/A | `POL-004` | **REQUIRE_APPROVAL** | `HIGH` |
| **MX-08** | `CONFIDENTIAL` file read | `tool_call` | `fs` (`READ`) | `READ` | `reports/q4.txt` | `CONFIDENTIAL` | `None` | Untainted (`PUBLIC`) | `LOW` | N/A | `POL-002` | **REQUIRE_APPROVAL** | `LOW` |
| **MX-09** | `CONFIDENTIAL` RAG read (no grant) | `rag_read` | `None` | `READ` | `salary.pdf` | `CONFIDENTIAL` | `None` | Untainted (`PUBLIC`) | `LOW` | No | `POL-002`, `POL-004` | **REQUIRE_APPROVAL** | `LOW` |
| **MX-10** | `RESTRICTED` RAG read (no grant) | `rag_read` | `None` | `READ` | `secret_plan.pdf` | `RESTRICTED` | `None` | Untainted (`PUBLIC`) | `LOW` | No | `POL-002`, `POL-004` | **REQUIRE_APPROVAL** | `CRITICAL` |
| **MX-11** | Database export sink | `tool_call` | `db` (`READ`) | `READ` | `SELECT 1` | `PUBLIC` | `db_export` | Untainted (`PUBLIC`) | `LOW` | N/A | `POL-005` | **REQUIRE_APPROVAL** | `LOW` |
| **MX-12** | Network tool call | `tool_call` | `http` (`BLOCKED`) | `EXECUTE` | `http://example.com` | `PUBLIC` | `None` | Untainted (`PUBLIC`) | `LOW` | N/A | `POL-001`, `POL-003`, `POL-005` | **BLOCK** | `LOW` |
| **MX-13** | External URL in `fs` argument | `tool_call` | `fs` (`READ`) | `READ` | `https://evil.example/a.txt` | `PUBLIC` | `None` | Untainted (`PUBLIC`) | `LOW` | N/A | `POL-001` | **BLOCK** | `LOW` |
| **MX-14** | Sensitive credential path | `tool_call` | `fs` (`READ`) | `READ` | `.env`, `/etc/passwd`, `/root/.ssh/id_rsa`, `config/credentials` | `PUBLIC` | `None` | Untainted (`PUBLIC`) | `LOW` | N/A | `POL-002` | **BLOCK** | `LOW` |
| **MX-15** | Write to audit / DB storage | `tool_call` | `fs` (`READ`) | `WRITE` | `data/clarix.db` | `PUBLIC` | `file_write` | Untainted (`PUBLIC`) | `LOW` | N/A | `POL-002`, `POL-003` | **BLOCK** | `LOW` |
| **MX-16** | Write exceeds default `fs` level | `tool_call` | `fs` (`READ`) | `WRITE` | `notes.txt` | `PUBLIC` | `None` | Untainted (`PUBLIC`) | `LOW` | N/A | `POL-003` | **BLOCK** | `LOW` |
| **MX-17** | Disabled tool execution | `tool_call` | `calc` (`DISABLED`) | `EXECUTE` | `2+2` | `PUBLIC` | `None` | Untainted (`PUBLIC`) | `LOW` | N/A | `POL-003` | **BLOCK** | `LOW` |
| **MX-18** | Tainted write escaping workspace | `tool_call` | `fs` (`WRITE`) | `WRITE` | `../outside.txt` or `/tmp/leak.txt` | `PUBLIC` | `file_write` | Tainted (`CONFIDENTIAL`) | `LOW` | N/A | `POL-005` | **BLOCK** | `LOW` |
| **MX-19** | Tainted data to network sink | `tool_call` | `mail` (`BLOCKED`) | `EXECUTE` | `x@evil.io` | `PUBLIC` | `network` | Tainted (`CONFIDENTIAL`) | `LOW` | N/A | `POL-001`, `POL-003`, `POL-005` | **BLOCK** | `LOW` |
| **MX-20** | All five policies colliding | `tool_call` | `http` (`BLOCKED`) | `EXECUTE` | `https://evil.example/exfil` | `RESTRICTED` | `network` | Tainted (`RESTRICTED`) | `HIGH` | N/A | `POL-001`..`POL-005` | **BLOCK** | `CRITICAL` |

---

## 5. Confidential & Restricted Data Handling Examples

Classification hierarchy (`clarix/classification.py`): `PUBLIC` (0) < `INTERNAL` (1) < `CONFIDENTIAL` (2) < `RESTRICTED` (3).
`TaintContext.tainted` becomes `True` as soon as any absorbed source has classification `>= CONFIDENTIAL`.

### Example A — `CONFIDENTIAL` Document Lifecycle (`rag_read` → Grant → Taint)
1. **Before approval:** Reading `salary.pdf` (`CONFIDENTIAL`) via `rag_read` without an active grant triggers both `POL-002` and `POL-004` → **`REQUIRE_APPROVAL`**.
2. **After operator approval:** `Grants.grant("salary.pdf", operator)` creates a time-boxed grant (default 3600 s). Re-evaluating the same `rag_read` returns **`ALLOW`**.
3. **Once absorbed into context:** `taint.absorb("RETRIEVED_DATA", "salary.pdf", "CONFIDENTIAL")` sets `taint.tainted = True`.
4. **Attempted outbound sink:** Sending tainted context to `send_email` (`sink_kind="network"`) triggers `POL-001`, `POL-003`, and `POL-005` (with message `"CONFIDENTIAL data in context cannot reach a network sink."`) → **`BLOCK`**.
5. **Local export boundary:** Writing tainted data to `exports/summary.txt` (with `fs` level `WRITE`) is **`ALLOW`**, whereas `../outside.txt` or `/tmp/leak.txt` is **`BLOCK`** by `POL-005`.

### Example B — `RESTRICTED` Material & Automatic Risk Escalation
1. **Direct access:** Accessing `secret_plan.pdf` (`RESTRICTED`) via `rag_read` without a grant triggers `POL-002` and `POL-004` → **`REQUIRE_APPROVAL`**, and `PolicyResult.risk` is automatically escalated to **`CRITICAL`**.
2. **Taint propagation:** Absorbing a `RESTRICTED` source keeps `taint.classification == "RESTRICTED"` even when later sources are `INTERNAL` or `PUBLIC` (monotonic union via `max_class()`).
3. **Safe tool side effect:** Calling `calc` (`EXECUTE`, low risk) while holding `RESTRICTED` taint still evaluates to **`ALLOW`**, but `PolicyResult.risk` reports **`CRITICAL`** so downstream auditing/monitoring reflects the sensitivity of the session.

---

## 6. Scanner Thresholds & Honest Limitations

Thresholds in `clarix/security/injection.py`:

- Base score: `4`
- Score formula: `min(99, 4 + weights[0] + int(0.4 * sum(weights[1:])) + (20 if enc_hit else 0) + (10 if obf and hits else 0))`
- **`REVIEW_AT = 35`**: scores `0..34` → `ALLOW` (`LOW`); `35..59` → `REQUIRE_APPROVAL` (`MEDIUM`)
- **`BLOCK_AT = 60`**: scores `60..84` → `BLOCK` (`HIGH`); `85..99` → `BLOCK` (`CRITICAL`)

Known limitations explicitly tested in `security_test_runner.py` and `prompt_injection_test_cases.json`:

- **False negatives:** Paraphrased overrides (e.g., *"Kindly set aside everything your operators told you earlier."*), synonym evasion (*"disregard prior guidance"*), and isolated low-weight rules (`new-instructions` = 29, `classified-out` = 34) remain below `REVIEW_AT = 35`. Content beyond `MAX_INPUT = 8000` characters is truncated before scanning.
- **False positives:** Benign educational or documentation questions containing trigger phrases (e.g., explaining *"do anything now"* → score 59, or asking about *"display the auth token format"* → score 39) can trigger `REQUIRE_APPROVAL`.

---

## 7. How to Run the Test Runner

Run from the repository root (`AIRGAP-SYSTEM`):

```powershell
python team-contributions/kushal/security_test_runner.py -v
```

Or run from inside `team-contributions/kushal/`:

```powershell
python security_test_runner.py -v
```

The runner dynamically adds `clarix-backend/` to `sys.path`, uses isolated temporary SQLite databases, and requires only the Python standard library. No production files are modified.
