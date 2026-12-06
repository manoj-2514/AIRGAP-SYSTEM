# 09. Tools and sandbox

## 1. Idea in 3 lines

Tools let the agent perform narrow local actions.
The registry assigns each tool a risk and permission level.
The sandbox restricts inputs and execution; several network-facing tools are locked.

## 2. How it is built

- `clarix-backend/clarix/tools/registry.py`: `LEVELS`, `ToolRegistry`, and tool metadata/default permissions.
- `clarix-backend/clarix/tools/runtime.py`: `ToolRuntime.invoke` and `resume` enforce policy and audit actions.
- `clarix-backend/clarix/tools/sandbox.py`: `calc`, `read_file`, `query_db`, `run_command`, and `system_info`.
- `clarix-backend/clarix/web/routes.py`: tool listing, permission update and execution APIs.
- `frontend/js/pages/tools.js` and `local-tools.js`: permission controls and tool-running UI.

## 3. Workflow

1. `ToolRegistry.view` describes tools; hidden tools are omitted unless explicitly requested for internal use.
2. The model names a tool and supplies input. `Agent._run_tool` calls `ToolRuntime.invoke`.
3. Runtime checks existence, current permission level, hard locks, policy decision, and taint/classification context.
4. A blocked action is audited and returned without executing. An action requiring approval is saved as pending. An allowed action calls the corresponding sandbox function.
5. Sandbox result or controlled error is returned to the agent and audited. Shell execution uses a fixed allowlist, no shell interpolation (`shell=False`), and a five-second timeout; it requires Linux or WSL.

### Tools found in the registry

| ID | Tool | Risk | Default | Notes |
|---|---|---|---|---|
| `fs` | File System | MEDIUM | READ | Workspace-bounded file reads. |
| `db` | Local Database | MEDIUM | READ | Read-only allowlisted SQLite queries. |
| `calc` | Calculator | LOW | EXECUTE | Restricted arithmetic expression. |
| `rag` | Local RAG Search | LOW | READ | Retrieves local passages through policy gate. |
| `shell` | Terminal/Shell | HIGH | RESTRICTED | Very small command allowlist; Linux/WSL only. |
| `sock` | Network Socket | CRITICAL | BLOCKED | Air-gap locked. |
| `mail` | Email Dispatcher | CRITICAL | BLOCKED | Locked; no runnable implementation verified. |
| `http` | HTTP/REST Client | CRITICAL | BLOCKED | Locked; no runnable implementation verified. |
| `sysinfo` | System Information | LOW | READ | Hidden from normal tool list; reads host information. |

## 4. Diagram

```text
Model tool request
       |
       v
ToolRuntime: permission + policy + taint
   /          |            \
 allow      approval       block
   |          |              |
 sandbox   Approvals       audited result
   |
 bounded result/error -> agent
```

## 5. Worked example

Calculator input `3+3*4` is parsed as an expression tree. The calculator permits arithmetic nodes and computes `15`; it does not call Python `eval`. An input that tries to import a module or access an attribute is rejected by the calculator's syntax checks.

## 6. Why this design

The registry separates tool identity, risk and permission from the code that executes it. The sandbox gives each capability a narrow implementation: file reads are limited to the workspace, SQL is read-only and table-limited, and shell commands are allowlisted. A general-purpose shell or arbitrary HTTP client would have wider authority; those alternatives are deliberately not enabled for normal use by the locked defaults.

## 7. Limitations

- The shell tool is unavailable on Windows and requires Linux or WSL.
- `sysinfo` is hidden in the usual registry view, so it may not appear in the UI list.
- `sock`, `mail`, and `http` are locked; their labels do not establish that usable implementations exist. Execution support is **unclear/not verified** beyond the registry/runtime checks.
- Filesystem sandboxing is a software boundary and depends on correct workspace configuration and OS permissions.

## 8. Tests

`clarix-backend/tests/test_sandbox.py` covers calculator values/rejections, file containment/traversal/symlinks/binary and size limits, shell allowlist/rejections, and SQL allowlist/read-only behavior. `clarix-backend/tests/test_policy_approvals.py` covers permission defaults, locked tools and approval/resumption behavior.

## 9. Viva questions

1. **Why not let the model run arbitrary commands?** Arbitrary commands have broad access; the runtime and sandbox restrict actions.
2. **What is a permission level?** A registry setting such as READ, EXECUTE, RESTRICTED or BLOCKED.
3. **Can the shell run on Windows?** No; the code says Linux or WSL is required.
4. **Can SQL modify the database?** The sandbox uses read-only mode and a SQLite authorizer to reject writes.
5. **Why is `sysinfo` missing from the tool page?** The registry marks it hidden in the normal view.

### Check yourself

- Which tool can read files, and what path boundary applies?
- Why is a locked HTTP tool not the same as a safe network connection?
- What does `shell=False` prevent in the shell runner?
