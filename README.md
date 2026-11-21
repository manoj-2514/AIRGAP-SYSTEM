# Clarix AI, Air-Gapped Secure AI Agent (BCS506 mini project, BMSIT&M)

## What it is

Clarix is a local AI assistant with a security layer around requests and tool use. It is designed to keep model inference and document search on the local machine. The backend checks requests against security rules and can pause risky actions for a person to review. It also keeps a hash-chained record of system events in SQLite.

## Architecture

Browser (plain HTML/CSS/JavaScript) → FastAPI or stdlib server → security harness (injection scan, taint labels, policy engine POL-001 to POL-005, tool allowlist, human approval, hash-chained audit log in SQLite) → local Ollama, local RAG, and sandboxed tools.

## Quick start on Windows

Open PowerShell in the project folder and run:

```powershell
Set-Location -LiteralPath '.\clarix-backend'
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Set-Location ..
.\run-clarix.ps1
```

Open [http://127.0.0.1:8000/login.html](http://127.0.0.1:8000/login.html). On first launch, the launcher generates the admin token and shows it once. Its protected copy is stored at `.clarix-secrets\admin-token.dpapi` using Windows DPAPI. Use `.\run-clarix.ps1 -NewToken` to rotate it.

## Optional Slack alerts

Slack alerts are off by default. To enable them, configure `CLARIX_SLACK_WEBHOOK_URL` in the environment and set `CLARIX_SLACK_ENABLED` to `true`. Messages use generic event details and identifiers only; they do not include prompts, documents, tool input or output, or user names. Enabling alerts creates an explicit outbound network exception for the notifier, so this mode is not fully air-gapped.

## Tests

Activate the backend virtual environment, then run:

```powershell
Set-Location -LiteralPath '.\clarix-backend'
.\.venv\Scripts\Activate.ps1
python -m unittest discover -s tests -t .
```

## Project folders

| Folder | Purpose |
|---|---|
| `frontend/` | Plain HTML, CSS, and JavaScript interface served by the backend. |
| `clarix-backend/` | Python API, security harness, local data, model integration, and tests. |
| `requirements/` | Project requirements, user stories, and scope materials. |
| `planning/` | Planning process, schedule, work breakdown, and risk materials. |
| `diagrams/` | System flow, architecture, and data reference diagrams. |
| `report/` | SEPM report and ethics table. |
| `presentation/` | Final presentation slides. |

## Team

- Member 1: &lt;name&gt; (&lt;modules&gt;)
- Member 2: &lt;name&gt; (&lt;modules&gt;)
- Member 3: &lt;name&gt; (&lt;modules&gt;)
- Member 4: &lt;name&gt; (&lt;modules&gt;)

## Acknowledgements

Initial codebase based on maxi0xroot/Clarix-AI.
