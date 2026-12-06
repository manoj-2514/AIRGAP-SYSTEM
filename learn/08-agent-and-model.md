# 08. Agent and local model

## 1. Idea in 3 lines

The agent coordinates safety checks, document retrieval, tools and the model.
The model proposes words or a structured tool request; backend code decides what may run.
Ollama is contacted locally through the backend client.

## 2. How it is built

- `clarix-backend/clarix/agent.py`: `Agent.chat`, `_run_tool`, `_finish`, `_msg`, tool-call parser `_CALL`, and `SYSTEM_PROMPT`.
- `clarix-backend/clarix/llm/ollama.py`: `OllamaClient`, `pick_chat_model`, `chat`, embeddings and status methods.
- `clarix-backend/clarix/security/sanitize.py`: `strip_thinking` and `sanitize`.
- `clarix-backend/clarix/rag/commands.py`: `RagCommands.handle` routes `/rag` commands separately from the normal tool loop.
- `clarix-backend/clarix/tools/runtime.py`: checks and executes each proposed tool request.

## 3. Workflow

1. `Agent.chat` trims the message and rejects empty input or text over `MAX_MESSAGE = 4000` characters.
2. A recognized `/rag` command goes to `RagCommands`; it does not use the normal tool-call loop. Other input is checked by `injection.scan`. A blocked prompt is recorded and returned without model inference.
3. The agent builds a taint context, recording the user input's trust and classification. It may use a direct calculator path for recognized arithmetic.
4. Otherwise, the agent obtains a chat model using `OllamaClient.pick_chat_model`, then sends the system and conversation messages to local Ollama.
5. `MAX_TOOL_STEPS = 3` limits accepted tool actions. A response matching `_CALL` is parsed as a structured request and passed to `_run_tool`; `ToolRuntime` applies policy, permission, taint and approval rules before sandbox execution.
6. If execution needs an operator, the agent returns the fixed text `This action needs operator approval (AP-ID). Nothing has been run yet.` Model-written answer text is not shown for that paused turn.
7. The model may be called again with tool results. `strip_thinking` runs before tool-call parsing; final text is passed through `sanitize` and `_finish` records request metrics and audit details.
8. The chat response is a message object with `id`, `role`, `text`, `time`, and `meta` fields. Exact optional metadata varies by outcome.

## 4. Diagram

```text
User message
    |
injection scan -> BLOCK? -> audit + safe block response
    |
taint context + optional policy-gated RAG
    |
local Ollama chat
    |
tool request? --no--> redact/sanitize -> response + audit
    |
   yes
    v
ToolRuntime -> allow / block / approval -> sandbox result
    |                                      |
    +------------ model continues --------+
```

## 5. Worked example

For `3+3*4`, the direct calculator route evaluates multiplication before addition and returns `15`. The screenshot showing `4` for a different arithmetic prompt cannot be diagnosed from source alone; the relevant direct calculator implementation is deterministic, but that particular session's model/route and exact input are **unclear** without its request trace.

## 6. Why this design

Tool requests are treated as proposals and passed through `ToolRuntime`, instead of allowing model output to execute directly. The system prompt documents the tool-call format, but the runtime and sandbox enforce the actual controls. Model selection prefers a requested installed chat model, then configured default, then another installed non-embedding model. Streaming responses are disabled (`stream: false`); an alternative streaming UI is **not found in code**.

## 7. Limitations

- The model can return inaccurate text; `sanitize` redacts selected secret-like patterns but does not prove all output is safe or correct.
- Model availability depends on the local Ollama service and installed models.
- Tool-loop limits do not by themselves validate every natural-language claim.
- System prompt instructions are not a security boundary; backend checks are the boundary.

## 8. Tests

`clarix-backend/tests/test_api.py` includes `DevMode.test_chat_round_trip_and_block`. `clarix-backend/tests/test_rag_commands.py` covers command routing, injection blocking, citation behavior, model-down behavior, and `test_normal_chat_is_unaffected_and_paths_are_not_commands`. Tool approval and exact-action resumption are covered in `clarix-backend/tests/test_policy_approvals.py`.

## 9. Viva questions

1. **Does the model execute tools directly?** No. It requests a tool; `ToolRuntime` checks it.
2. **What does the injection scanner do first?** It checks user text before inference and may block it.
3. **Why use a local model?** This design sends chat through the local Ollama client; it avoids a hosted-model API in this path.
4. **What happens while approval is pending?** A fixed waiting notice is shown, not model-written answer text.
5. **What limits tool use?** The agent's step limit plus runtime policy, permissions and sandbox checks.

### Check yourself

- What is the difference between a model suggestion and a tool execution?
- Where are final model words sanitized?
- What happens if no suitable Ollama model is installed?
