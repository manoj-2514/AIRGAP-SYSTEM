# Clarix AI, Air-Gapped Secure AI Agent (BCS506 mini project, BMSIT&M)

## What it is

Clarix is a local AI assistant with a security layer around requests and tool use. It is designed to keep model inference and document search on the local machine. The backend checks requests against security rules and can pause risky actions for a person to review. It also keeps a hash-chained record of system events in SQLite.

## Architecture

Browser (plain HTML/CSS/JavaScript) → FastAPI or stdlib server → security harness (injection scan, taint labels, policy engine POL-001 to POL-005, tool allowlist, human approval, hash-chained audit log in SQLite) → local Ollama, local RAG, and sandboxed tools.

Administrators can delete indexed documents and their pending read approvals; the audit history is retained.

## Quick start on Windows

Install Ollama first, then pull both required models. `CLARIX_DEFAULT_MODEL` must match the chat model you pull. In PowerShell, from the project folder:

```powershell
Set-Location -LiteralPath '.\clarix-backend'
python -m venv .venv
.\.venv\Scripts\Activate.ps1
ollama pull llama3.2:3b
ollama pull nomic-embed-text
pip install -r requirements.txt
$env:CLARIX_DEFAULT_MODEL = 'llama3.2:3b'
Set-Location ..
.\run-clarix.ps1
```

For Windows PowerShell, activate the environment with `.\.venv\Scripts\Activate.ps1`. On Linux or macOS, use `source .venv/bin/activate` instead. The `pypdf` package is included in `requirements.txt` for PDF text extraction. Open [http://127.0.0.1:8000/login.html](http://127.0.0.1:8000/login.html). The launcher creates and displays the admin token once on first run; its protected copy is stored with Windows DPAPI at `.clarix-secrets\admin-token.dpapi`. To rotate it, stop the server and run `..\run-clarix.ps1 -NewToken` from the `clarix-backend` folder, or `.\run-clarix.ps1 -NewToken` from the project root.

Run tests from `clarix-backend` with its virtual environment active:

```powershell
python -m unittest discover -s tests -t .
```

## Known limits

- The air-gap guard is software-only. Real isolation depends on the firewall scripts in `deploy/` for Linux/BSD systems.
- The prompt-injection scanner is rule-based and can miss new or disguised attacks.
- The audit log is tamper-evident, not tamper-proof.
- Four shell-related tests are skipped on Windows because they require Linux/WSL behavior.
- The current installation model supports one organization per install.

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
