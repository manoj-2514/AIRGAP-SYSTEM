# 16. Plain HTML frontend

## 1. The idea in 3 lines

The frontend is the browser-based control panel for Clarix.
It has 16 routed screens and talks to the backend through same-origin HTTP requests.
Demo mode uses sample data; Live mode uses backend APIs.

## 2. How it is built

- `frontend/login.html` and `frontend/console.html`: login/demo entry and the console shell.
- `frontend/js/config.js`: `USE_MOCKS`, same-origin `API_BASE_URL`, and mode switching.
- `frontend/js/api.js`: `api` adds bearer authorization, calls `fetch`, maps errors, and exports page-specific API helpers.
- `frontend/js/auth.js`: keeps the token in a JavaScript variable, calls `getSession`, handles demo entry and logout.
- `frontend/js/router.js`: maps the 16 route names to page renderer functions and applies role visibility.
- `frontend/js/pages/*.js`: one renderer per console screen; `shared.js` and `tool-shared.js` hold common page/tool UI.
- `frontend/js/mock/data.js` and `demo-classifier.js`: sample responses when Demo mode is on.
- `frontend/js/help-text.js`, `tour.js`, `preferences.js`, `time.js`, `ui.js`, and `charts.js`: help copy, first-visit guide, local display settings, time formatting, safe DOM helpers and SVG charts.
- `frontend/css/` and page HTML provide the Calibri/light pastel styling and document structure; modules are loaded as JavaScript modules rather than inline scripts.

## 3. Step-by-step workflow

1. `config.js` defaults to Demo mode unless `sessionStorage` says `live`. `API_BASE_URL` is empty, so live calls go to the same origin that served the page.
2. In Live mode, the login form in `auth.js` holds the entered token in memory, calls `GET /api/session`, then loads the console shell. The token is not persisted in localStorage/sessionStorage. A session marker is stored in `sessionStorage`; demo/live mode is stored there too. Preferences and tour completion use localStorage.
3. The router reads `location.hash`, for example `#/overview`, imports the matching renderer, and renders it inside `#page`. It applies help text and calls the five-step first-visit tour when appropriate.
4. Page renderers call named functions from `api.js`. In Demo mode those functions import mock data; in Live mode they use same-origin `fetch` with a bearer token where needed.
5. On HTTP 401, `api.js` invokes the unauthorized handler, clears in-memory auth state, and returns the user to sign-in. It maps 403/429 and server failures to friendly text. Selected 400/409/413/415/422 responses may show a bounded safe server `message`.
6. Page code uses `textContent`/DOM node creation for dynamic text. `activity.js` builds CSV in-browser and prefixes formula-leading cells.
7. The renderer returns a response message or UI state. Errors become friendly state cards/toasts instead of raw response HTML.

The current route gate sets Chat and Local Tools to operator-and-above, and Tool Permissions to admin-only. Other controls may also be hidden based on `data-min-role`; the backend remains authoritative for every protected request.

### The 16 screens and their API calls

| Route / page | Purpose | Live API calls |
|---|---|---|
| `#/overview` - Overview | Summarizes counters, events and threats. | `GET /api/overview` |
| `#/policies` - Rules | Lists and toggles policies. | `GET /api/policies`; `PATCH /api/policies/{id}` |
| `#/chat` - AI Chat | Sends a message and shows model/approval state. | `GET /api/ollama/status`; `GET /api/approvals` (approval polling); `POST /api/agent/chat` |
| `#/approvals` - Approvals | Reviews and resolves pending actions. | `GET /api/approvals`; `POST /api/approvals/{id}/resolve`; `POST /api/approvals/simulate` (button shown in Demo mode) |
| `#/activity` - Activity | Searches events, exports CSV and verifies audit. | `GET /api/audit?limit=...`; `GET /api/audit/head`; `GET /api/audit/verify` |
| `#/documents` - Documents | Uploads and searches local documents. | `GET /api/rag/documents`; `POST /api/rag/ingest`; `POST /api/rag/query` |
| `#/security-monitor` - Security Monitor | Shows hourly allowed/blocked activity. | `GET /api/security/monitor` |
| `#/prompt-injection` - Prompt Injection | Lists threats and checks input. | `GET /api/security/threats`; `POST /api/security/analyze` |
| `#/taint` - Data Taint | Demonstrates how labels affect an action. | `POST /api/taint/scenario` |
| `#/air-gap` - Air-Gap | Reports posture and checks a rule for an address. | `GET /api/airgap`; `POST /api/airgap/probe` |
| `#/tool-permissions` - Tool Permissions | Lists tools and changes levels. | `GET /api/tools`; `PUT /api/tools/{id}/permission` |
| `#/local-tools` - Local Tools | Runs an available local helper. | `GET /api/tools`; `POST /api/tools/{id}/execute` |
| `#/model` - AI Model | Shows model status and runs a benchmark. | `GET /api/ollama/status`; `POST /api/ollama/benchmark` |
| `#/health` - Health | Shows measured/reported services and series. | `GET /api/health`; most component labels are backend status values, while Ollama reachability is actively checked. |
| `#/settings` - Settings | Changes browser preferences and checks backend/model/Slack state. | `GET /health`; `GET /api/ollama/status`; `GET /api/integrations/slack`; admin `POST /api/integrations/slack/test` |
| `#/architecture` - Architecture | Shows a static SVG request diagram. | No API call in the page renderer. |

## 4. Flow diagram

```text
login.html -> token in memory -> GET /api/session
                           |
                   console.html shell
                           |
URL hash -> router -> page module -> api.js
                              |          |
                           Demo mock   Live fetch + bearer
                              \          /
                         DOM/textContent UI
```

## 5. Worked example

Open `login.html`, enter a valid live token and submit. `auth.js` stores it in memory and calls `GET /api/session`; a successful response provides `{role, name}`. It fetches `console.html`, inserts the shell nodes, records a session marker, and imports `router.js`. The router reads `#/overview`; `overview.js` calls `getOverview()`. With `USE_MOCKS=false`, `api.js` sends `GET /api/overview` with an Authorization bearer header and renders the returned information as DOM text.

## 6. Why this design

One same-origin API base avoids a separate browser API URL in normal use. Mock/live branching lets the interface be demonstrated without backend calls. Role checks hide or block selected controls in the UI, while backend route checks remain necessary because browser controls are not a security boundary. Plain DOM construction avoids inserting model/user/backend text as HTML.

## 7. Limits and weak points

- A localStorage value can mark the tour complete; it is not an authentication store.
- The token exists in page memory while signed in; browser extensions or compromised same-origin scripts remain risks.
- UI role gating improves usability but the backend must remain the authority.
- Demo mode values are fixtures/classifier output, not measurements from the user's host.
- On Health, `Telemetry.health` checks the Ollama version and measures some process/database values; several other cards are status labels for components within the same backend process. The page itself says a reported status does not guarantee every feature was tested.
- The backend route calls listed above are confirmed from `frontend/js/api.js`; any direct URL used in HTML assets is outside this endpoint table.

## 8. How it is tested

`clarix-backend/tests/test_api.py` includes `test_frontend_and_security_headers_are_served_same_origin`, `test_static_path_traversal_is_not_served`, role/session checks, and `test_every_endpoint_the_frontend_calls_exists`. `clarix-backend/tests/test_asgi.py` has `test_frontend_and_security_headers_are_served`. Frontend JavaScript test files are **NOT FOUND IN CODE** among the inspected backend test files.

## 9. Five viva questions

1. **What does `#/chat` mean?** It is the hash route the client-side router maps to the Chat screen.
2. **Where is the live bearer token stored?** In memory in `auth.js` and `api.js`, not browser storage.
3. **What differs between Demo and Live mode?** Demo imports sample functions; Live sends same-origin API requests.
4. **Can UI role hiding enforce security alone?** No. The backend also checks roles.
5. **How does the app avoid interpreting model output as markup?** Dynamic content is added as text/DOM nodes, not HTML strings.

### Check yourself

- Trace a login from token entry to the Overview API call.
- Name three values stored in sessionStorage/localStorage and distinguish them from the token.
- Which page has no API call?
