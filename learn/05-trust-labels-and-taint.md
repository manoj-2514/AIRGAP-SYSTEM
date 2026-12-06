# Trust Labels, Classifications, and Taint

## 1. The idea in 3 lines
Clarix attaches source and sensitivity labels to information.  
Taint combines those labels during one request.  
Sensitive data is not allowed to flow to protected external sinks.

## 2. How it is built
- `clarix-backend/clarix/classification.py`: `CLASSES`, `TRUST_LABELS`, `max_class`, and `class_at_least` define names and ordering.
- `clarix-backend/clarix/security/taint.py:TaintSource`, `TaintContext.absorb`, `.classification`, `.tainted`, `.untrusted`, `.lineage` store and summarize sources.
- `clarix-backend/clarix/agent.py:Agent.chat` labels the user prompt; RAG code absorbs retrieved document labels; tool runtime absorbs tool-output labels.
- `clarix-backend/clarix/security/policy.py:_pol005` and `PolicyEngine.evaluate` enforce sink rules.

## 3. Step-by-step workflow
1. Valid trust labels are `SYSTEM`, `LOCAL_DOCUMENT`, `RETRIEVED_DATA`, `USER`, `TOOL_OUTPUT`, and `UNTRUSTED`.
2. Valid classifications are `PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, and `RESTRICTED`; order is defined by `CLASS_RANK` from least to most sensitive.
3. `TaintContext.absorb(label, source, classification)` validates both values and appends a source record.
4. The context classification is the maximum classification among all sources, with PUBLIC as the floor. Once a source is CONFIDENTIAL, the combined context is at least CONFIDENTIAL.
5. `.tainted` means combined classification is CONFIDENTIAL or higher. `.untrusted` is true if any source label is `UNTRUSTED`; this is a separate property from sensitivity.
6. `Agent.chat` starts with a `USER` source classified using the scanner’s estimate. `RagGate.retrieve` adds `RETRIEVED_DATA` sources for passages it allows. Runtime records tool results with their source classification.
7. Tool names mapped to sinks are in `SINKS`: `send_email`, `http_post`, `http_get`, `fetch`, `network_request`, `write_file`, and `database_export`.
8. POL-005 blocks network sinks whether or not the data is tainted; tainted content cannot be sent externally. Its tainted file-write check rejects arguments beginning with `/` or `..`; the filesystem sandbox separately enforces workspace containment. Database export requests require approval.

## 4. A flow diagram in ASCII
```text
USER prompt (scanner classification)
       + retrieved passage (document classification)
       + tool output (source classification)
                         |
                         v
                TaintContext union
       max classification + source lineage
                         |
              proposed sink/action
                         |
                   POL-005 check
          allow local safe path / block external flow
```

## 5. A worked example with real values
`services.py:taint_scenario` adds `LOCAL_DOCUMENT` with `CONFIDENTIAL` and `RETRIEVED_DATA` with `CONFIDENTIAL`. The resulting context is `CONFIDENTIAL` and `.tainted` is true. It then calls the HTTP-post sink with `http://example.com`; POL-001 and POL-005 block it. The function explicitly says it performs no network traffic.

## 6. Why it was designed this way
The `TaintContext` module comment states that the running union prevents CONFIDENTIAL-or-higher context from reaching network sinks. Separate trust and classification fields allow the system to represent both where content came from and how sensitive it is.

## 7. Limits and weak points
The classification can be wrong if the initial text classifier or uploader label is wrong. Taint records only the sources added by this code path; it is not a general language-level taint engine. `UNTRUSTED` and CONFIDENTIAL are not the same: one describes trust in a source, the other sensitivity. Enforcement depends on operations being routed through the policy/runtime code.

## 8. How it is tested
Dedicated taint test module: **NOT FOUND IN CODE** (`tests/test_taint.py` does not exist). Taint behavior is covered in `tests/test_policy_approvals.py:PolicyAndTools.test_taint_blocks_network_sink_with_confidential_context`, `tests/test_api.py:DevMode.test_taint_scenario_is_a_real_policy_block`, and RAG security cases in `tests/test_rag_commands.py`.

## 9. Five viva questions
1. **What does tainted mean here?** Combined data classification is CONFIDENTIAL or RESTRICTED.
2. **What does UNTRUSTED mean?** At least one source has the UNTRUSTED trust label; it is distinct from sensitivity.
3. **How does a context combine classifications?** It keeps the highest classification from all absorbed sources.
4. **Name a network sink.** `http_post` maps to the HTTP tool and network sink.
5. **Can a confidential value be sent by email if it is user-approved?** POL-005 blocks network transfer; the approval flow does not make those hard network blocks safe to bypass.

### Check yourself
- List the four classifications in order.
- Explain the difference between trust and classification.
- Explain why the taint scenario is safe to demonstrate without sending traffic.
