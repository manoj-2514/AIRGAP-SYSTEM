# Policy Engine and Tool Permissions

## 1. The idea in 3 lines
Policies are deterministic checks on proposed actions.  
Tool permission levels restrict what each registered tool may do.  
The runtime checks before execution and records decisions.

## 2. How it is built
- `clarix-backend/clarix/security/policy.py:ActionContext`, `PolicyDef`, `PolicyResult`, `_pol001`–`_pol005`, `PolicyEngine.evaluate`, and `PolicyEngine.set_enabled` implement decisions.
- `clarix-backend/clarix/tools/registry.py:TOOLS`, `LEVELS`, `ToolRegistry.level`, `.set_level`, and `.view` describe and persist permission settings.
- `clarix-backend/clarix/tools/runtime.py:ToolRuntime.invoke` builds context, evaluates policies, handles blocks/approvals, executes through sandbox, and audits.
- `clarix-backend/clarix/services.py:policies_list`, `policy_patch`, `tool_permission`, and `tool_execute` expose API operations.

## 3. Step-by-step workflow
1. A proposed action becomes an `ActionContext` with kind, tool ID, verb, resource, resource classification, sink, user, taint, and extra values.
2. `PolicyEngine.evaluate` loads enabled IDs and examines policies in their tuple order. Each match is added to `matched` and its reason to `reasons`; enforcement counters are incremented.
3. Combined decisions follow `BLOCK > REQUIRE_APPROVAL > ALLOW`. A later BLOCK overrides an earlier approval requirement.
4. **POL-001 — No Internet Access:** blocks network/external tools and an external HTTP(S) URL in tool-call arguments.
5. **POL-002 — Sensitive File Protection:** blocks access to listed sensitive paths; blocks writes to audit storage; requires approval for CONFIDENTIAL-or-higher reads/execution unless a RAG document grant exists.
6. **POL-003 — Tool Least Privilege:** checks the tool’s persisted permission level. READ permits READ; WRITE permits READ/WRITE; EXECUTE permits READ/WRITE/EXECUTE. RESTRICTED requires approval on every call; BLOCKED and DISABLED block.
7. **POL-004 — Human Approval for High Risk Actions:** requires approval for HIGH or CRITICAL risk tool calls, and for CONFIDENTIAL-or-higher RAG reads without an existing grant.
8. **POL-005 — Prevent External Data Transfer:** blocks all network sinks/external transfer; requires approval for database export; rejects tainted file-write arguments that start with `/` or `..`. The filesystem sandbox separately enforces actual workspace path containment.
9. Permission levels are `READ`, `WRITE`, `EXECUTE`, `RESTRICTED`, `BLOCKED`, `DISABLED`. Network Socket (`sock`), Email Dispatcher (`mail`), and HTTP/REST Client (`http`) are marked `air_gap_locked`; runtime hard-blocks them even if policy configuration were changed. `ToolRegistry.set_level` also refuses to enable them.
10. `ToolRuntime.invoke` returns immediately for BLOCK or creates an approval for REQUIRE_APPROVAL. Only ALLOW (or a resumed approved action) reaches `_execute`. Sandbox errors become controlled error results, and attempts/results are audited.

## 4. A flow diagram in ASCII
```text
Tool request -> ActionContext -> enabled policies -> combined decision
                                          | BLOCK -> audit + stop
                                          | REVIEW -> approval + pause
                                          | ALLOW -> sandbox executor -> audit + result
```

## 5. A worked example with real values
Set Calculator `calc` to `RESTRICTED`, then request `2+2`. Runtime builds a `tool_call` ActionContext with verb `EXECUTE`. POL-003 returns `REQUIRE_APPROVAL` because every restricted use needs operator approval. The calculator is not called yet. After approval, `ToolRuntime.resume` invokes the runtime again as an approved action; policy is re-evaluated and the calculator returns `4` if no blocking rule applies. The permission rule comes from `_pol003`; resume path is `ToolRuntime.resume`.

## 6. Why it was designed this way
The policy module says decision invariants such as air-gap guard, path containment, and calculator/SQL sandboxes live outside toggleable policy logic. Runtime adds a hard invariant for `air_gap_locked` tools. This prevents a UI policy toggle from being the only barrier for network capabilities.

## 7. Limits and weak points
Policy toggles are persisted and can change outcomes, so only admins may change them through the route. A policy description is not a separate enforcement engine; the corresponding `_pol00N` function is what runs. Policies only protect actions that reach the policy/runtime path. Tool code and host isolation still matter.

## 8. How it is tested
`tests/test_policy_approvals.py:PolicyAndTools` covers hard-locked network tools, network blocks with policies disabled, calculator, permission levels, sensitive paths, traversal, taint, classified-document approval, counters, and policy view. `tests/test_api.py:DevMode.test_policies_and_toggle_audited` and `.test_tools` cover API behavior. `tests/test_api.py:RoleMode` covers admin/operator/viewer enforcement.

## 9. Five viva questions
1. **What is the decision order?** BLOCK, then REQUIRE_APPROVAL, then ALLOW.
2. **What does RESTRICTED mean?** Every use of that tool requires approval.
3. **Can an admin enable the HTTP tool from the UI?** No; it is air-gap locked by both registry and runtime invariant.
4. **What happens after an approval request?** Execution pauses; after approval the stored action is re-run through runtime checks.
5. **Where is the actual policy logic?** In the `_pol001` through `_pol005` functions, called by `PolicyEngine.evaluate`.

### Check yourself
- Explain why policy descriptions alone do not enforce a rule.
- Name the six permission levels and what RESTRICTED does.
- Trace a calculator call from permission check to sandbox execution.
