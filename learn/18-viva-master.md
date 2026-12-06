# 18. Viva master questions

## 1. The idea in 3 lines

This file helps you explain Clarix as one connected system.
The answers summarize choices that appear in code and tests.
Honest limits are part of a good technical explanation.

## 2. How it is built

The questions draw on `clarix-backend/clarix/agent.py`, `security/policy.py`, `tools/runtime.py`, `tools/sandbox.py`, the RAG, audit, air-gap and Slack modules, and `frontend/js/`. Backend test evidence is under `clarix-backend/tests/`.

## 3. Step-by-step workflow

1. A browser sends a request to the backend adapter and route.
2. The route authenticates and checks the role where required.
3. The agent scans input, tracks labels, retrieves local evidence if needed, and asks the model for a response or proposed tool call.
4. A proposed action passes policy, permission and sandbox checks; an approval may pause it.
5. The backend sanitizes/structures the response, writes applicable audit events, and returns data to the browser.

## 4. Flow diagram

```text
Browser -> server/auth -> Agent -> scan + taint + policy
                                    |
                         RAG / approval / tool sandbox
                                    |
                               local Ollama
                                    |
                   response + audit event -> browser
```

## 5. Worked example

The user asks `/rag ask summarize this policy`. The command parser recognizes `rag ask`; the scanner checks the question; retrieval ranks chunks; the gate checks classification and may withhold a confidential passage. If allowed passages remain, the model receives numbered untrusted sources. Citation verification removes invalid source numbers and checks support. If evidence is missing it abstains; the final answer and decision are returned to the browser and relevant activity is audited.

## 6. Why it was designed this way

The project separates proposal generation (the model) from enforcement (policy/runtime/sandbox). It uses multiple layers because a pattern scanner can miss attacks. The same local database stores application data and chained audit events, which is simple to run but does not provide an independent tamper-resistant checkpoint. When answering a reviewer, state exactly what a test verifies and do not turn a heuristic result into a guarantee.

## 7. Limits and weak points

- Pattern matching is not a complete prompt-injection defense.
- Software socket guards are not equivalent to OS-enforced isolation.
- Embedding/search/citation scores depend on selected model and extracted text.
- Health cards report checks/measurements; an `ACTIVE` label does not prove every function has been exercised.
- Backend tests do not replace real deployment testing; firewall examples are marked untested in their comments.

## 8. How it is tested and 40 viva questions

Tests are mapped in `clarix-backend/tests/`. The source contains 175 `def test_...` method definitions across 13 test files, counted for `learn/17-tests-map.md`. This is a source count, not a test result; the suite was not run during Phase 3.

### A. Architecture and agent

1. **What problem does Clarix address?** It places policy, permissions, approvals and audit checks around a local AI assistant.
2. **What is the request entry point for chat?** The web route dispatches to `Agent.chat` in `clarix-backend/clarix/agent.py`.
3. **Does the model directly execute a tool?** No. It proposes a structured tool call; `ToolRuntime.invoke` checks it before sandbox execution.
4. **What happens when the prompt scanner blocks?** The agent records a threat/audit event and returns before model inference.
5. **What does the agent do when a tool is paused?** It returns fixed approval text with the approval ID and says nothing has run yet.

### B. Scanner, labels and policies

6. **How many scanner rules are configured?** Nineteen regex rule entries in `security/injection.py`.
7. **What are the scanner decision thresholds?** Score below 35 allows; 35 to 59 requires review; 60 or more blocks. Risk becomes critical at 85.
8. **Does the scanner prove a prompt is malicious?** No. It is a weighted pattern heuristic with false positives and misses.
9. **What is the difference between trust and classification?** Trust describes source (such as USER or RETRIEVED_DATA); classification describes sensitivity (PUBLIC through RESTRICTED).
10. **How does taint classification combine?** `TaintContext` keeps the highest sensitivity among absorbed sources.
11. **What is the policy decision precedence?** `BLOCK` overrides `REQUIRE_APPROVAL`, which overrides `ALLOW`.
12. **What does POL-003 do?** It enforces the selected tool permission level; RESTRICTED requires approval each time.
13. **Can policy toggles unlock network tools?** No. Registry `air_gap_locked` and `ToolRuntime` enforce a hard block.

### C. Tools and approvals

14. **How does the calculator avoid general code execution?** It parses an AST (an abstract syntax tree, or structured representation of an expression) and permits arithmetic nodes rather than using Python `eval`.
15. **How is file access contained?** `resolve_in_workspace` resolves the path and requires it to remain below the workspace.
16. **What makes sandbox SQL read-only?** It uses SQLite read-only/query-only settings, a SELECT-only check and an authorizer for allowed tables, columns and functions.
17. **Why does the shell tool not run on Windows?** Its allowlisted command environment uses Unix tools and reports that Linux or WSL is needed.
18. **What does `AP-0001` identify?** An approval request; IDs use `AP-` plus a four-digit sequence.
19. **What is the default approval-request timeout?** 300 seconds, configurable by `CLARIX_APPROVAL_TIMEOUT_S` with a minimum of 10 seconds.
20. **Does approval bypass later policy checks?** No. Resume rechecks the saved action; a current hard block still blocks it.
21. **What happens if two operators resolve one pending request at once?** Only one conditional pending-state update wins; the other receives a conflict.

### D. Documents and RAG

22. **What does RAG stand for?** Retrieval-augmented generation: retrieve passages and give them to the model as evidence.
23. **Which document types does the backend accept?** TXT, Markdown, PDF and DOCX.
24. **What are the chunk target and overlap?** 900 characters and 120 characters.
25. **What is the hash-lexical embedding?** A 384-dimensional signed feature hash over words and adjacent word pairs; it is lexical, not semantic.
26. **What happens to a CONFIDENTIAL passage without a grant?** The RAG gate withholds it and may create a human approval.
27. **How does `/rag search` differ from `/rag ask`?** Search lists matching passages; ask sends numbered passages to the model and checks citation markers.
28. **Do citations prove an answer is correct?** No. The checker validates reference numbers and lexical overlap heuristically.
29. **What does `INSUFFICIENT_EVIDENCE` mean?** The evidence is not enough, so the RAG answer path abstains instead of guessing.

### E. Audit, air-gap and Slack

30. **What is the first audit record linked to?** A 64-character all-zero `GENESIS` hash.
31. **How is each audit hash made?** SHA-256 of the previous hash concatenated with canonical JSON for the event fields.
32. **Is the audit log tamper-proof?** No. It is tamper-evident; a full database replacement/rewrite is outside what the stored chain alone can disprove.
33. **What does the in-process guard patch?** Python socket connection, send and DNS-resolution functions.
34. **Does the guard equal a true air-gap?** No. It cannot constrain other processes or native code; OS firewall/physical isolation is needed.
35. **What does `UNKNOWN` posture mean?** The monitor cannot determine isolation from its available observations.
36. **Why is Slack opt-in?** Sending alerts requires an outside connection and means the host is not fully isolated.
37. **What is sent to Slack?** Fixed event/severity/time/hint fields, limited safe IDs and an aggregate login-failure count; not prompts or file/tool content.

### F. Configuration, frontend and testing

38. **Which roles exist?** Admin, operator and viewer; the backend identifies them from configured bearer tokens and enforces route permissions.
39. **Where does the frontend store the live token?** In memory only; sessionStorage holds a session marker, not the token.
40. **What does the test count of 175 mean?** It is the number of `def test_...` methods counted in the 13 test files, not a claim that they were run or all passed in this phase.

### Ten difficult reviewer questions

1. **Can an attacker bypass the scanner?** Yes, pattern rules can be evaded. The scanner is one layer; policy, permissions, taint, approval and sandbox checks still matter.
2. **Can an operator approve an action blocked by POL-001?** No. Approval does not override a hard block; resume rechecks policy.
3. **Does a clean audit verification prove no event was omitted?** No. It proves consistency of recorded rows, not completeness of real-world events.
4. **Can the same database protect its own hash chain against a full rewrite?** No. A trusted external checkpoint would be needed; one is NOT FOUND IN CODE.
5. **Is this genuinely air-gapped when Slack is enabled?** No. Slack is an explicit network exception; the UI reports the host is not fully isolated.
6. **What happens if `psutil` cannot read sockets?** Monitor methods may return unknown/null readings; they should not fabricate an isolation claim.
7. **Why can the model produce a wrong answer despite citations?** Citations are checked by IDs and lexical overlap, not formal entailment or fact verification.
8. **Why are shell approvals not a Windows demo path?** The shell runner requires Unix utilities/Linux or WSL; use a supported non-shell action.
9. **Does hiding an admin button protect the API?** No. Server-side role checks are required and are separately implemented/tested.
10. **What is the most important deployment limitation?** The in-process guard cannot replace an OS firewall, network namespace or physical isolation.

## 9. Five additional viva questions

1. **What is the trust label for retrieved document text?** `RETRIEVED_DATA`.
2. **What tool permission forces every use to wait for review?** `RESTRICTED`.
3. **How long is the default approval request pending?** 300 seconds unless configuration changes it.
4. **What does the hash-chain verifier recompute?** Canonical event fields, sequence/link checks and each SHA-256 digest.
5. **What should you say if you have not tested a deployment script?** Say it is present in the repository but not verified as applied or working on the target host.

### Check yourself

- Explain one safety layer and one limit of that layer.
- Trace an approval or RAG question through the relevant modules.
- Give an honest answer to a reviewer asking whether Clarix is fully air-gapped.
