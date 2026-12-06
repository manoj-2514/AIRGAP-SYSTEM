# Clarix AI — backend

Policy-enforced, air-gap-oriented backend for the Clarix console: prompt-injection screening, taint tracking,
policy engine, tool permissions with sandboxed execution, human approval with real suspend/resume, tamper-evident
SHA-256 audit ledger, local RAG, Ollama integration, host air-gap monitoring and telemetry.

Python 3.10+ · stdlib SQLite · `psutil` · FastAPI/uvicorn for serving. Ollama is reached over loopback only.

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
cp .env.example .env            # then export the variables (or use a systemd EnvironmentFile)
python3 -m clarix --check       # config, host air-gap posture, Ollama reachability, ledger check
python3 -m clarix               # http://127.0.0.1:8000  (docs at /docs when no token is configured)
python3 -m unittest discover -s tests -t . -v
```
`python3 -m clarix --server stdlib` runs the same routes on a dependency-free server (development fallback).

The plain HTML/CSS/JavaScript frontend lives in the project-level `frontend/` directory. Both the FastAPI and stdlib servers serve it from `/` on the same origin as the API; use `run-clarix.ps1` for the Windows launcher or `python -m clarix --server stdlib` for the dependency-free server.

## What enforces what (read this before trusting it)

| Property | Enforced by | Strength | Limit |
|---|---|---|---|
| Server reachable only from this host | Refuses to start on a non-loopback `CLARIX_HOST` | Config check | `CLARIX_ALLOW_NON_LOOPBACK=1` overrides it deliberately |
| Ollama is local | Refuses a non-loopback `CLARIX_OLLAMA_URL`; client re-checks | Config check | |
| No outbound connections from this process | In-process guard on `socket.connect/connect_ex/sendto/getaddrinfo/gethostbyname`; refuses **before** any DNS query or packet, logs + audits every attempt | Stops the agent, tools and any Python library it calls | Not a firewall: native code, other processes and root bypass it |
| Host really is isolated | **OS only**: `deploy/nftables-airgap.conf`, `iptables-airgap.sh`, `pf-airgap.conf`, systemd `IPAddressDeny=any`, or a physical disconnect | Kernel | Untested here (see below). The app only *observes* and reports posture |
| Network tools can never run | Hard lock in `ToolRuntime` (independent of policy toggles) + no executor exists | Code invariant | |
| File reads stay in the workspace | `realpath` containment (symlink + `..` safe) in the executor | Code invariant, independent of POL-002 | Not a chroot/container |
| Calculator is safe | `ast` allow-list evaluator, size/exponent caps (no `eval`) | Code invariant | |
| DB tool is read-only | Separate read-only connection + `query_only` + SQLite authorizer allow-list of tables/columns (embeddings hidden) | Code invariant | |
| Shell tool | Allow-list of inspection commands, `shell=False`, metacharacters rejected, always needs approval | Code invariant | |
| Confidential data can't reach sinks | Taint context + POL-005, evaluated for every proposed tool call | Policy | A disabled policy stops enforcing: network sinks stay blocked by the hard lock regardless |
| Risky actions need a human | `REQUIRE_APPROVAL` suspends the exact action; approve resumes it (re-checked against policy); deny/expiry (300 s) cancels; atomic compare-and-set prevents double resolution | Code | Identity is only as strong as your tokens (`CLARIX_OPERATOR_TOKENS`); dev mode has none |
| Audit can't be silently edited | Append-only triggers + hash chain over **every** field (`SHA-256(prev + canonical)`); `/api/audit/verify` recomputes from fields; external checkpoints can be compared to their event | Tamper-**evident**, not prevention | A checkpoint detects changes only if stored somewhere the person who can edit the database cannot also edit (for example, a USB drive). It does not prevent tampering. |
| Prompt injection detection | Normalising pattern detector (unicode/zero-width/spaced letters/base64) | **Weak by nature** | Paraphrases evade it (there is a test documenting that). It is one layer; the gates above are the real protection |
| Indirect injection in documents | Chunks scanned at ingest (quarantined, never retrieved) and again at retrieval; tool output scanned before the model sees it | Heuristic | Same limits as above |

## API (all JSON; errors are `{"error":{"code","message"}}`)

`GET /health` (public) · `GET /api/overview` · `POST /api/agent/chat` · `GET /api/security/threats` · `POST /api/security/analyze` ·
`GET /api/security/monitor` · `GET /api/airgap` · `POST /api/airgap/probe` · `POST /api/taint/scenario` · `GET /api/policies` ·
`PATCH /api/policies/{id}` · `GET /api/tools` · `PUT /api/tools/{id}/permission` · `POST /api/tools/{id}/execute` ·
`GET /api/approvals` · `POST /api/approvals/{id}/resolve` · `POST /api/approvals/simulate` (demo flag) ·
`GET /api/rag/documents` · `POST /api/rag/ingest` (multipart `file` + `classification`) · `DELETE /api/rag/documents/{name}` (admin only; removes indexed text and pending read approvals, keeps audit history) · `POST /api/rag/query` ·
`GET /api/ollama/status` · `POST /api/ollama/benchmark` · `GET /api/audit` (`/chain`, `/verify`, `/head`) · `POST /api/audit/checkpoint` (operator/admin) · `POST /api/audit/checkpoint/verify` (viewer allowed, 4 KB max) · `GET /api/health`

### External audit checkpoints

On the Activity page, an operator or admin can download a small JSON checkpoint containing only the sequence number, event ID, hash, UTC checkpoint time, and format version. Keep that file somewhere the person who can edit the database cannot also edit, such as a separately controlled USB drive. A viewer may select a saved checkpoint to check it; the file is read in the browser and is not written to the server. The check first verifies the normal chain, then compares the checkpoint to the event at its saved sequence, so later appended events are allowed. A checkpoint detects changes only up to its saved event, only while the checkpoint stays outside the database editor's control, and does not prevent tampering.

Responses use JSON shapes consumed by the plain frontend. Timestamps are **UTC**.

## Agent chat commands: `/rag`

Type these in the AI Agent chat (or pick them from the menu that opens when you type `/`). They use your existing Local RAG; there is no second
RAG system and no separate chatbot.

| Command | What it does |
|---|---|
| `/rag list` | Documents indexed locally, with classification, page count and whether access is open, needs approval, or approved until a time |
| `/rag search <query>` | Matching passages with document name, location, classification and score. No model is called |
| `/rag ask <question>` | An answer written by your local model from your documents only, with `[n]` citations, a "Sources used" list, and an attribution summary |
| `/rag sources` | The sources behind your last `/rag search` or `/rag ask` in this chat tab |

**Locations:** PDFs show real page numbers (`p. 4`). `.txt`, `.md` and `.docx` have no real pages, so they show `section 3/12` instead of an invented page.

**Security is the same path as normal chat, not a bypass.** Commands are parsed on the server. Each one goes through: injection scan -> taint context ->
policy-gated retrieval (CONFIDENTIAL/RESTRICTED documents are withheld and a Human Approval request is opened; approving grants one hour of access) ->
local Ollama only -> secret redaction -> audit ledger (the question text is not written to the audit log). `/rag ask` has **no tool loop**, so a document or
the model cannot trigger tools through it. `/rag sources` re-checks access at view time, so a passage you could see earlier is hidden if the document was
reclassified or the approval expired. Sources are bound to the operator and the chat-tab session id.

**Evidence handling.** The model must cite numbered sources. The backend removes citations that point at sources that do not exist, counts how many sentences
carry a citation, retries once if the model ignored the format, and flags cited sentences that share little wording with their source (a lexical heuristic,
not a proof of support). If nothing relevant is retrieved, or the model answers `INSUFFICIENT_EVIDENCE`, the reply says so and no answer is invented.
Passages scoring under a floor, or under half of the best candidate's score, are not sent to the model.

**Tuning.** `CLARIX_RAG_MIN_SCORE_NEURAL` (default 0.30) and `CLARIX_RAG_MIN_SCORE_LEXICAL` (default 0.10) are starting points, **not calibrated** for your
embedding model. If good answers are being refused, lower them; if weak passages get through, raise them. The word-overlap fallback (`hash-lexical-v1`) finds
shared words only, so install `nomic-embed-text` for meaningful semantic search.

## Agent pipeline

ingress scan → block (no model call) or continue → taint context → policy-gated RAG (CONFIDENTIAL+ documents are *withheld* and an
approval is opened; approving grants one hour of access) → local LLM → tool-call loop (max 3; every call goes through permission → policy →
approval → sandbox → audit) → secret redaction → audit. A prompt scoring 35–59 runs in *restricted mode* (tools disabled).
Tool-call protocol: the model replies with one line `TOOL_CALL {"tool": "...", "input": "..."}`.

## Configuration

### Optional Slack alerts

Slack Incoming Webhook alerts are disabled by default. To enable them, set `CLARIX_SLACK_WEBHOOK_URL` in the backend process environment to an HTTPS Incoming Webhook URL whose host is exactly `hooks.slack.com` and whose path starts with `/services/`. The URL must not contain user information, a custom port, a query, or a fragment. Set `CLARIX_SLACK_ENABLED=false` to disable alerts even when a URL is configured. No API endpoint can change this configuration, turn alerts on, or select events. The backend never returns the URL, and it is masked from Settings representations and omitted from log and error messages.

For a PowerShell session, set the value without writing it into project files (PowerShell may retain command history): `$env:CLARIX_SLACK_WEBHOOK_URL = Read-Host 'Paste Slack webhook URL'`. Then start Clarix in that same session. To keep a deployment truly air-gapped, do not set this variable and leave `CLARIX_SLACK_ENABLED` unset or `false`.

The notifier uses only Python's standard library, ignores proxy environment variables, verifies TLS certificates, rejects redirects, and uses a three-second timeout. It sends generic event type, severity, approval/policy identifiers when applicable, time, and a fixed “Open the Clarix console” hint. It never sends prompt, document, tool, username, or file contents. Repeated failed logins are aggregated into a count for one minute and sent at most once per minute. Queue/rate limits also prevent repeated alerts from flooding Slack.

**Air-gap trade-off:** enabling Slack alerts is an explicit opt-in exception for the notifier thread to resolve `hooks.slack.com` and connect to only the resolved addresses on TCP 443. The agent and tools remain blocked. This still means the host is not fully isolated while the feature is enabled; the air-gap posture and Overview report the exception, and notifier sends/failures are audited without the URL. The in-process socket guard is defense in depth, not a firewall. Real isolation still requires the operating-system firewall, network controls, or physical disconnection. Do not enable Slack in a deployment that must remain fully air-gapped.

The admin-only endpoints are `GET /api/integrations/slack` (status only) and `POST /api/integrations/slack/test` (queues one fixed generic test alert; limited to one every 30 seconds). The Settings card is read-only apart from this test action.

See `.env.example`. Dev mode (no token) is single-user and loopback-only and logs a warning. Set `CLARIX_API_TOKEN` or
`CLARIX_OPERATOR_TOKENS=alice:<token>,bob:<token>` for anything shared: the approving operator is taken from the token, never from a header.

## Models in an air-gapped host

Pull models on a connected staging machine (`ollama pull llama3`, `ollama pull nomic-embed-text`) and copy `~/.ollama/models`
onto the host. Run Ollama with `OLLAMA_HOST=127.0.0.1:11434`. Without the embedding model, ingestion falls back to a **lexical** hash
embedder and labels the document `hash-lexical-v1` (it is not semantic search).

## Tests and what they do and do not prove

The shell tool and full, unskipped test suite require Linux or WSL because shell tests exercise Unix commands and symlink checks require symlink privileges. On Windows, symlink checks skip cleanly when creating symlinks is not permitted. Demonstrate approvals on Windows with a non-shell tool.

The shell tool and the full test suite require Linux or WSL: shell tests exercise Unix commands, and symlink security checks may require symlink privileges. On Windows, symlink-dependent checks skip cleanly when creating symlinks is not permitted, and Unix-only tests are marked skipped. Demonstrate approval flows on Windows with a non-shell tool.

`python -m unittest discover -s tests -t .` — tests cover the audit chain & tamper detection, injection corpus (attacks + benign controls),
sandboxes (traversal, symlinks, SQL, shell, calculator abuse), policy/taint/approval semantics, the egress guard, RAG, the agent
pipeline against a fake Ollama, and the full HTTP API over real sockets including auth, CORS, limits and multipart upload. A contract test
extracts API paths from `frontend/js/api.js` and `frontend/js/pages/*.js` and fails clearly if the stdlib or FastAPI route table lacks one. Eight security properties were
mutation-tested (each deliberately broken once; the suite caught all eight).

Not exercised in the build environment: the **FastAPI adapter itself** (FastAPI is not installable there; it is a thin layer over the same
dispatcher the stdlib server tests cover, and was desk-checked against the FastAPI API), a **real Ollama** (a fake speaking the same HTTP
shapes was used), the **firewall/systemd files**, PDF text extraction, and non-Linux hosts. Do a first-run `python3 -m clarix --check`
and `deploy/verify_airgap.sh` on the target machine.

## Phase 4a: same-origin frontend, roles, and approvals

Run the project-level `run-clarix.ps1` from PowerShell to serve the plain frontend and API together at `http://127.0.0.1:8000/` using the dependency-free stdlib server. It sets the frontend directory, loopback host, port, data directory, and loopback Ollama defaults. FastAPI serves the same frontend when launched with `python -m clarix --server fastapi`.

The bearer token remains in browser memory. Configure credentials outside source files with `CLARIX_ADMIN_TOKENS=name:<token>`, `CLARIX_OPERATOR_TOKENS=name:<token>`, or `CLARIX_VIEWER_TOKENS=name:<token>` (multiple comma-separated entries are supported; each token must have at least 16 characters). The legacy `CLARIX_API_TOKEN` continues to map to the operator role. The launcher creates a random admin token on first run, protects its saved copy with Windows DPAPI in the user's Local AppData, and prints the token only when it is created. Save that first-run value to sign in. Optional operator/viewer tokens can be configured in the environment before launching.

`GET /api/session` returns the authenticated `{ "role", "name" }`. Viewers can use read endpoints; operators can chat, resolve approvals, ingest documents, and run permitted tools; admins can also change policies and tool permissions. The loopback-only unauthenticated development mode maps to a local admin identity and should not be exposed beyond the machine. Five failed `/api/session` attempts from one client address within 10 minutes trigger a 5-minute lockout. Failed attempts and requests refused during the lockout are written to the audit ledger without recording the submitted token.

The frontend is mounted at `/` in both server adapters. Responses include a same-origin CSP, `X-Content-Type-Options`, `X-Frame-Options`, and `Referrer-Policy`; API responses are `no-store`. CORS remains restricted to the configured exact origins; do not set wildcard origins. Approval views include `policyId`, `reason`, and `requestedAt`. Resolving audit events record the authenticated name as the audit user and include the role in the event action and payload.

The project launcher uses `--server stdlib`, so it does not require FastAPI or Uvicorn. To use FastAPI instead, both packages must already be installed in the Python environment; the project does not install them automatically.
