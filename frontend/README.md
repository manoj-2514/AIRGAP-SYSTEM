# Clarix AI frontend — phases 1 and 2

This standalone frontend uses plain HTML, CSS, and JavaScript modules. It has no React, Tailwind, Node/npm, build step, CDN, remote font, or online image dependency. The Overview charts are local SVG. Text returned by the backend, model, and user is added as text nodes; no `innerHTML` rendering is used.

## Run locally

From this directory, start Python's static file server:

```powershell
python -m http.server 5500
```

Open `http://127.0.0.1:5500/index.html`. Choose **Open console**, then **Use demo mode** on the login page. Demo mode works without the backend, and its values are examples, not actual system telemetry.

## Run with the backend

From the project root, run `.\run-clarix.ps1` in PowerShell. It starts the stdlib backend at `http://127.0.0.1:8000/` and serves this frontend from the same origin. On first run it creates and prints an admin bearer token once; save it for sign-in. Its DPAPI-protected copy is stored at `.clarix-secrets\admin-token.dpapi` (Windows DPAPI). The token is shown only through `run-clarix.ps1`. The standalone `python -m http.server` command above is still useful for demo mode, but it does not proxy live API requests. If PowerShell blocks script execution, use `powershell -ExecutionPolicy Bypass -File .\run-clarix.ps1` for this invocation.

In live mode, `login.html` validates the bearer token with `GET /api/session`. The token stays in JavaScript memory only and is cleared when the page reloads or the user signs out. To configure other accounts, set `CLARIX_OPERATOR_TOKENS=name:<token>` and/or `CLARIX_VIEWER_TOKENS=name:<token>` before starting the backend. The legacy `CLARIX_API_TOKEN` maps to operator. The loopback development mode without configured tokens is an admin identity and must remain local.

## Implemented screens and endpoints

- **Overview:** `GET /api/overview`.
- **Rules:** `GET /api/policies`, `PATCH /api/policies/{id}`.
- **AI Chat:** `GET /api/ollama/status`, `POST /api/agent/chat` with `{ message, model, sessionId }`. Slash commands stay on the same chat endpoint. The tab session ID is stored in `sessionStorage`; it is not a token.
- **Approvals:** `GET /api/approvals`, `POST /api/approvals/{id}/resolve` with `{ decision, note }`. Demo mode also simulates `POST /api/approvals/simulate` locally.
- **Activity:** `GET /api/audit?limit=500`, `GET /api/audit/verify`, `GET /api/audit/head`, `POST /api/audit/checkpoint` (operator/admin), and `POST /api/audit/checkpoint/verify` (viewer can check, 4 KB maximum). Checkpoints contain only sequence, event ID, hash, UTC checkpoint time, and format version. Store one somewhere the person who can edit the database cannot also edit (for example, a USB drive); this detects changes up to the checkpoint but does not prevent tampering. Live verification is performed by the backend. Demo verification uses browser SubtleCrypto SHA-256 and is labelled demo; external checkpoints require Live mode.
- **Documents:** `GET /api/rag/documents`, multipart `POST /api/rag/ingest` (`file` and `classification`), and `POST /api/rag/query` with `{ q }`. The browser limits uploads to `.txt`, `.md`, `.pdf`, or `.docx`, up to 10 MB, as a convenience; the server remains responsible for validation.
- **Settings**, **Health**, Security Monitor, Prompt Injection, Data Taint, Air-Gap, Tool Permissions, Local Tools, AI Model, and Architecture are implemented as phase 3 screens.

Mock fixtures for the implemented screens are in `js/mock/data.js`. In mock mode, chat, approvals, audit verification, document ingest, and search are illustrative only.

## Known contract gap

The backend approval response now includes `policyId`, `reason`, and `requestedAt`, in addition to its action, risk, classification, tool, resource, requester, status, and expiry fields.

## Security notes

- Each page uses a restrictive CSP meta policy and external same-origin scripts/styles. For production, set equivalent HTTP security headers too.
- The API token is never written to local or session storage. Session storage is used only for a per-tab chat ID and non-sensitive UI flags.
- CSV export prefixes cells beginning with `=`, `+`, `-`, or `@` with a single quote to reduce spreadsheet formula injection risk.
- Local-only deployment still needs operating-system network isolation; a browser UI cannot enforce an air gap.

## Phase 4a: serving, sign-in, and roles

The backend serves this folder at `/` from both its FastAPI and stdlib adapters. Frontend API calls use same-origin relative paths, so no proxy or CORS wildcard is needed. Live login sends the token to `GET /api/session`; the response provides the user's name and role. The UI hides restricted navigation and disables write controls, while the backend independently enforces roles on every protected route.

Roles: **admin** can change rules and tool permissions; **operator** can chat, resolve approvals, upload documents, and use permitted tools; **viewer** has read-only access. The server is authoritative. Approval records include the triggering policy, reason, and request time; approval-resolution audit events include the operator's name and role. Security headers are also sent as HTTP response headers by the backend, in addition to the page CSP meta tags.

## Phase 3 screens

The sidebar now groups the security and system screens. All use same-origin API calls through `js/api.js`; with `USE_MOCKS = true` in `js/config.js`, `js/mock/data.js` supplies demo fixtures (the prompt check uses `js/mock/demo-classifier.js`, a clearly labelled heuristic and not the backend scanner).

- **Security Monitor:** `GET /api/security/monitor`.
- **Prompt Injection:** `GET /api/security/threats`, `POST /api/security/analyze` with `{ input }`.
- **Data Taint:** `POST /api/taint/scenario` with `{}`.
- **Air-Gap:** `GET /api/airgap`, `POST /api/airgap/probe` with `{ host, port }`. The probe tests the server guard and does not connect from the browser.
- **Tool Permissions:** `GET /api/tools`, `PUT /api/tools/{id}/permission` with `{ level }`.
- **Local Tools:** `GET /api/tools`, `POST /api/tools/{id}/execute` with `{ input }`.
- **AI Model:** `GET /api/ollama/status`, `POST /api/ollama/benchmark` with `{ model, temperature, topP }`.
- **Health:** `GET /api/health`.
- **Settings:** public `GET /health` and `GET /api/ollama/status`; UI preferences only. No API or Ollama URL setting is exposed, and the browser never calls Ollama directly.
- **Architecture:** explanatory diagram based on the current backend dispatcher and components.

Phase 3 preferences (reduced motion, notifications, presentation controls, and the last-refreshed indicator) are local UI settings stored in browser local storage. The indicator labels whether the page is using demo data or live backend status. They contain no credentials. Demo/live selection is a per-tab session setting; switching to live mode opens the login screen, and the bearer token remains in JavaScript memory only. The architecture diagram includes the FastAPI and standard-library server adapters leading to the shared dispatcher. Air-gap guarantees still depend on operating-system controls.

Static pages include same-origin CSP restrictions. To use live endpoints, serve the frontend from the same origin as the backend or configure a same-origin reverse proxy. The Python static server alone serves files and does not proxy API requests.
