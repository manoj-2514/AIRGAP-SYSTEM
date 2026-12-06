# Clarix AI Learning Guide — Index

## 1. The idea in 3 lines
Clarix is a local AI chat application with a backend security layer.  
This guide follows the real request path and explains the main safeguards.  
Read it in order to build enough understanding for a project review.

## 2. How it is built
The backend package is `clarix-backend/clarix/`; its command starts in `clarix/__main__.py:main`. `clarix/app.py:create_context` assembles the components. The plain website lives in `frontend/`; `frontend/js/router.js` selects pages and `frontend/js/api.js` calls the backend. Detailed lessons: `01-prerequisites.md` defines concepts; `02-request-lifecycle.md` traces a chat; `03-web-server-and-auth.md` covers adapters and identity; `04-injection-scanner.md` explains text scanning; `05-trust-labels-and-taint.md` explains data labels; `06-policy-engine.md` explains policy decisions.

### One-page system map
```text
Browser: frontend/login.html, console.html, js/router.js
                  | same-origin HTTP + optional Bearer token
                  v
stdlib or FastAPI adapter -> Dispatcher -> routes.py -> services.py
                                                   |
                                                   v
      Agent -> injection scan -> taint -> RAG gate -> policy -> tools
        |                                               |
        +-------------- Ollama on loopback -------------+
                                                        v
                                      SQLite / audit hash chain
```
The code also has an in-process network guard, telemetry, approvals, and optional Slack alerts. The security guard is software enforcement; real isolation still depends on the host firewall. See `context.py:Context` and `airgap/guard.py`.

## 3. Step-by-step workflow
1. Read `01-prerequisites.md` for the vocabulary.
2. Follow one request through `02-request-lifecycle.md`.
3. Learn the server and token boundary in `03-web-server-and-auth.md`.
4. Learn how text is scored in `04-injection-scanner.md`.
5. Learn how labels travel in `05-trust-labels-and-taint.md`.
6. Finish with actual policy checks in `06-policy-engine.md`.

## 4. A flow diagram in ASCII
```text
Start server -> browser login -> page API request -> Dispatcher/auth
     -> service handler -> security checks -> local model/tool/data store
     -> JSON response -> page renders text/charts
```

## 5. A worked example with real values
Entering `2+2` in AI Chat uses the calculator path in `agent.py:Agent.chat`; `tools/sandbox.py:calculate` evaluates the expression without calling the model, and the response is `4` if permitted. The request still passes through the web route and policy/runtime checks.

## 6. Why it was designed this way
The FastAPI adapter and stdlib adapter both send requests through the same `Dispatcher` and route table (`web/asgi.py:create_fastapi_app`, `web/stdlib_server.py:make_server`, `web/routes.py:ROUTES`). This keeps the application rules shared between server modes. `context.py:Context` wires shared services in one place.

## 7. Limits and weak points
The prompt scanner is pattern-based and can miss new attacks or flag ordinary text (`security/injection.py` module comment). The software guard is not an operating-system firewall. Some project claims or detailed deployment behavior are not covered in this Phase 1 guide; later phases are separate and are not written yet.

## 8. How it is tested
The backend tests are in `clarix-backend/tests/`. Core Phase 1 coverage includes `test_injection.py:InjectionTests`, `test_policy_approvals.py:PolicyAndTools`, and `test_api.py:DevMode` / `RoleMode`. Tests are not run as part of writing this guide.

## 9. Five viva questions
1. **Where does the backend start?** `clarix/__main__.py:main`.
2. **What checks a request route?** `web/core.py:Dispatcher.__call__`.
3. **What happens if a policy blocks?** The tool is not executed and the runtime returns a block result.
4. **Is the scanner a machine-learning classifier?** No; it is a weighted text-pattern heuristic.
5. **What is the most important distinction in the map?** API adapters handle HTTP; `Dispatcher` and service modules hold the shared application flow.

### Check yourself
- Explain the request direction from browser to backend and back.
- Name the six lessons and their reading order.
- Point to the command entry point and the shared request dispatcher.
