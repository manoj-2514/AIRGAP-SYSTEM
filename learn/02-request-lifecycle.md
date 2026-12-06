# One Chat Request, From Browser to Answer

## 1. The idea in 3 lines
A chat request crosses the browser, HTTP server, security checks, and response renderer.  
The same backend dispatcher is used by both server adapters.  
The result can be an answer, a block, an approval notice, or an error.

## 2. How it is built
- `clarix-backend/clarix/__main__.py:main` reads settings and starts the chosen server.
- `clarix-backend/clarix/app.py:create_context` builds `Context`; `context.py:Context.__init__` connects agent, database, audit, policy, tools, Ollama, and RAG.
- `web/stdlib_server.py:make_server` or `web/asgi.py:create_fastapi_app` receives HTTP and builds a framework-neutral `Request`.
- `web/core.py:Dispatcher.__call__` resolves and authenticates the request, then invokes its handler.
- `web/routes.py:ROUTES` maps `POST /api/agent/chat` to `services.agent_chat`.
- `services.py:agent_chat` checks message length and calls `Agent.chat`.
- `frontend/js/pages/chat.js:renderChat` sends the message through `frontend/js/api.js:sendChat` and renders the response using DOM text nodes.

## 3. Step-by-step workflow
1. Start command `python -m clarix --server stdlib` invokes `__main__.py:main`; it loads `Settings.from_env`, constructs context, starts telemetry, and starts the stdlib server. FastAPI mode is the default when `--server` is omitted.
2. The user enters text in Chat. `chat.js:renderChat` validates that the input is not blank, limits it to 2,000 characters in the page, and sends `{message, model, sessionId}` using `api.js:sendChat`.
3. The server adapter reads the request body. The stdlib adapter calls `build_request`; the FastAPI adapter also calls `build_request`. Both use the same `Dispatcher` and `ROUTES`.
4. `Dispatcher.__call__` finds `POST /api/agent/chat`, checks bearer token and route role, and applies the `chat` rate limit. The shared rate limiter defaults to 60 requests per minute (`config.py:Settings`).
5. `services.agent_chat` accepts a message up to 4,000 characters server-side and validates an optional session ID against 8–64 letters, digits, `_`, or `-`. The page limit is lower at 2,000 characters.
6. `Agent.chat` strips surrounding whitespace, rejects empty or over-4,000-character messages, parses `/rag` commands, and scans normal chat with `injection.scan`.
7. A BLOCK result records a threat and audit event and returns before model inference. A qualifying approval result can disable model tool use. Otherwise the agent creates `TaintContext` and performs retrieval if there are indexed chunks.
8. `RagGate.retrieve` embeds and searches the question, checks the classification of candidate documents using policy, withholds documents needing approval, scans retrieved passages again, and adds allowed passages as untrusted reference text.
9. For a plain math expression, `Agent.chat` uses `_calculator_expression` and `ToolRuntime.invoke`; otherwise it builds a local model message, calls Ollama through `OllamaClient.chat`, strips hidden `<think>` sections, and checks for a `TOOL_CALL` line.
10. Each tool call goes through `Agent._run_tool` and `ToolRuntime.invoke`; the runtime checks policy/permission before invoking a sandbox function. A requested approval pauses the turn and returns an approval ID.
11. `Agent._finish` writes the request to audit and metrics, then `_msg` creates the response shape `{id, role, text, time, meta}`. The dispatcher returns JSON; `chat.js` renders text, citations, decision and check details.

## 4. A flow diagram in ASCII
```text
Chat form -> api.js -> HTTP adapter -> Dispatcher/auth/rate limit
    -> services.agent_chat -> Agent.chat -> scan + taint
    -> RAG gate / model / checked tool -> audit + response JSON
    -> chat.js renders text and safety metadata
```

## 5. A worked example with real values
Input: `2+2`. `Agent.chat` scans it, then `_calculator_expression` recognizes the arithmetic expression. `ToolRuntime.invoke("calc", "2+2")` checks policy and permission; the calculator returns `4`. The agent records an audit event and returns the answer. This arithmetic path does not need an Ollama generation call.

## 6. Why it was designed this way
Both server adapters share one route table and dispatcher (`web/asgi.py:create_fastapi_app`, `web/stdlib_server.py:make_server`). The agent’s module docstring describes the intended order as ingress scan, taint, gated RAG, local LLM, tool-call loop, sanitise, audit. Every proposed tool operation is sent through `ToolRuntime` rather than executed directly in the model client.

## 7. Limits and weak points
Chat page limit (2,000) and server route limit (4,000) differ; the page currently sends the shorter limit. A user sees an approval notice while the backend pauses the requested operation. The model may be unavailable, and local model output can still be wrong. The scanner is heuristic, not a guarantee. This guide does not claim a browser refresh preserves the in-memory conversation.

## 8. How it is tested
`tests/test_api.py:DevMode.test_chat_round_trip_and_block`, `tests/test_api.py:DevMode.test_approvals_flow`, `tests/test_policy_approvals.py:Approvals.test_suspend_then_approve_resumes_the_exact_action`, `tests/test_rag_commands.py:Commands.test_confidential_documents_withheld_until_approved`, and `tests/test_rag_commands.py:Commands.test_poisoned_document_cannot_inject_through_ask` cover important branches. These names are read from the test files; the suite was not run for this guide.

## 9. Five viva questions
1. **What is the backend entry point?** `clarix/__main__.py:main`.
2. **Do FastAPI and stdlib use separate business logic?** No; they share `Dispatcher` and the route table.
3. **What happens when the prompt scanner blocks?** Agent records threat/audit data and returns before model inference.
4. **Can the model directly run a command?** No; tool calls are passed through runtime policy and sandbox checks.
5. **Where is a normal completed request recorded?** `Agent._finish` appends an AI Agent audit event and logs metrics.

### Check yourself
- Name the main functions in order from route to response.
- Explain why approval pauses a tool operation.
- Explain why `2+2` can avoid Ollama while still using the security runtime.
