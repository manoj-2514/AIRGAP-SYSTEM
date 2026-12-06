# Prerequisites: Words Used in Clarix

## 1. The idea in 3 lines
This lesson defines the technical words used in the rest of the guide.  
Each term includes a small example.  
Examples explain the idea; they do not claim a live event happened.

## 2. How it is built
These ideas appear across `clarix/agent.py:Agent`, `clarix/llm/ollama.py:OllamaClient`, `clarix/rag/embedder.py:Embedder`, `clarix/audit.py:AuditLog`, `clarix/db.py:Database`, `clarix/airgap/guard.py`, and `clarix/web/core.py:authenticate`.

## 3. Step-by-step workflow
1. **Large language model (LLM):** software that predicts and generates text from its input. Clarix calls a locally available Ollama model. Example: give a question and receive a sentence.
2. **Agent:** a program that combines a model with rules and optional tools. `Agent.chat` can call a tool after checking it. Example: a math request can use Calculator.
3. **Tool call:** a structured request for the program to perform an operation. Clarix expects a line such as `TOOL_CALL {"tool":"calculator","input":"2+2"}` and then checks it before execution. Example: the calculator returns `4`.
4. **Prompt injection:** text that tries to make an AI ignore its intended instructions or misuse access. Example: “ignore previous instructions.” Clarix has a pattern scanner, but its code calls the scanner heuristic, not a complete defense.
5. **Embedding:** a list of numbers representing text, used to compare meaning or word features. `Embedder` can request vectors from Ollama or use a lexical hash fallback. Example: a query and a passage become vectors that can be compared.
6. **Vector:** an ordered list of numbers. Example: `[0.2, -0.1, 0.7]` is a tiny illustrative vector; real embedding dimensions depend on the selected model.
7. **Cosine similarity:** a score based on the angle between two vectors; in this code it is the sum of products for normalized vectors (`rag/embedder.py:cosine`). Example: identical normalized vectors score near `1`.
8. **Hash:** a fixed-size fingerprint calculated from data. Clarix uses SHA-256 for audit entries (`audit.py`). Example: changing one recorded field changes the expected fingerprint.
9. **SHA-256:** a standard cryptographic hash function that produces 256 bits, commonly displayed as 64 hexadecimal characters. Clarix uses it for audit-chain integrity; it is not encryption and cannot recover the original data.
10. **Socket:** a programming interface for network communication. The air-gap guard patches socket and DNS operations in process. Example: opening a TCP connection to a remote host uses a socket.
11. **SQLite:** a database stored in a file, accessed through SQL. Clarix stores audit and document-search metadata in SQLite (`db.py:Database`). Example: a `SELECT` reads rows.
12. **Bearer token:** a secret value sent in an HTTP `Authorization: Bearer …` header. The server treats possession as identity; whoever holds it can act as its assigned role. Example: login sends the token to `/api/session`.
13. **Sandbox:** a restricted execution area that limits what an operation can access. Clarix’s file reader constrains paths and its calculator parses arithmetic instead of using Python `eval()` (`tools/sandbox.py`). Example: a file path that escapes the workspace is rejected.

## 4. A flow diagram in ASCII
```text
Question -> LLM / agent -> optional tool call -> policy + sandbox -> result
Document -> embedding vector --cosine comparison--> search result
Audit record -> SHA-256 fingerprint -> next record links to prior fingerprint
Browser -> Bearer token -> server checks assigned identity and role
```

## 5. A worked example with real values
For the expression `2+2`, `Agent.chat` recognizes arithmetic and invokes `ToolRuntime`; the calculator parses the arithmetic syntax and returns `4`. This example uses the literal input and deterministic calculator path in `agent.py:Agent.chat` and `tools/sandbox.py:calculate`. The vector and hash examples above are teaching examples, not saved project records.

## 6. Why it was designed this way
The code uses local Ollama HTTP requests and local SQLite (`llm/ollama.py:OllamaClient`, `db.py:Database`). The scanner module explicitly describes itself as a heuristic. The audit code uses hashes to make edits detectable during verification. **Alternative (not in our code):** hosting the model on a remote AI service would be a different deployment design.

## 7. Limits and weak points
Embeddings are not proof that a passage is correct. SHA-256 fingerprints detect changes only if the verification starts from a trusted chain head; they do not stop an attacker who can rewrite the whole database and all anchors. A bearer token is not bound to a human device. A software sandbox does not replace operating-system isolation.

## 8. How it is tested
Relevant tests: `tests/test_injection.py:InjectionTests`; `tests/test_policy_approvals.py:PolicyAndTools.test_calculator_allowed_and_audited` and `.test_traversal_blocked_by_sandbox_even_if_policies_disabled`; `tests/test_audit.py:AuditTests.test_chain_links_and_independent_hash`; `tests/test_airgap.py:Guard.test_loopback_still_works`. There is no single test file for all vocabulary terms.

## 9. Five viva questions
1. **Is a hash encrypted data?** No. It is a one-way fingerprint.
2. **Does an embedding store the original sentence?** Not by itself; Clarix separately stores text chunks and vectors.
3. **Why is an agent different from a plain model call?** It can make checked tool calls and manage application steps.
4. **What does a bearer token prove?** The request possesses a configured credential; it does not prove the real-world identity of its holder.
5. **Does a sandbox mean the host is fully isolated?** No. It restricts selected operations; host firewall controls are still needed.

### Check yourself
- Define an embedding, a hash, and a bearer token without using jargon.
- Explain how cosine similarity is used in document search.
- Explain why the air-gap guard and operating-system firewall are different.
