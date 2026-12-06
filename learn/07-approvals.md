# 07. Human approvals

## 1. Idea in 3 lines

Some actions are too sensitive to run automatically.
Clarix pauses them and asks an operator to approve or deny.
The decision, identity and outcome are recorded in the audit log.

## 2. How it is built

- `clarix-backend/clarix/approvals.py`: `Approvals` stores and resolves approval requests; `Grants` stores temporary document grants.
- `clarix-backend/clarix/agent.py`: `Agent.chat` returns a fixed waiting message when a tool call is paused.
- `clarix-backend/clarix/context.py`: connects approval resumption to `ToolRuntime.resume`.
- `clarix-backend/clarix/web/routes.py` and `services.py`: expose list, simulate and resolve operations; `approval_resolve` supplies the authenticated identity.
- `frontend/js/pages/approvals.js`: displays requests and sends the operator's decision.

## 3. Workflow

1. A policy-gated tool or classified-document read needs approval.
2. `Approvals.create` allocates an ID such as `AP-0001`, saves status `PENDING`, action/tool/resource, requester, risk, classification, policy ID, reason, creation and expiry times, and the resumable action when relevant. Action and resource are limited to 300 characters; reason to 500.
3. The request is audited with decision `REQUIRE_APPROVAL`. The configured request timeout defaults to 300 seconds (`CLARIX_APPROVAL_TIMEOUT_S`) and is stored as `expires_at`; `Grants` separately defaults to 3600 seconds (60 minutes).
4. `GET /api/approvals` calls `list`, which expires stale requests before returning up to 500 newest items. Expiry changes a pending request to `DENIED` by `system` and audits a `BLOCK` decision.
5. `POST /api/approvals/{id}/resolve` accepts `APPROVED` or `DENIED`, an optional note and authenticated operator identity. A missing operator is forbidden; invalid decision is HTTP 400, missing request HTTP 404, and an already-resolved request HTTP 409.
6. The status update is conditional on the row still being `PENDING`. This compare-and-set prevents two concurrent decisions from both winning.
7. For an approved tool, `ToolRuntime.resume` re-checks the stored action against current policy and permission before execution. A newly applicable `BLOCK` still blocks it; approval cannot bypass a hard block. Denial does not execute the action.
8. For `rag_read`, approval creates a timed grant and result such as “Read access ... granted for 60 minutes.” It does not directly re-run the original RAG query server-side; the user must ask again to retrieve the content.
9. If resumed execution fails, the approval remains resolved and the result records failure; the execution failure is audited.

## 4. Diagram

```text
Agent / policy decision
          |
          v
  create AP-0001 (PENDING) ---> audit: REQUIRE_APPROVAL
          |
     operator reviews
       /          \
  APPROVE          DENY
     |               |
 resume saved     no execution
 action/grant         |
     \               /
      audit decision + outcome
```

## 5. Worked example

Suppose a request to read `payroll.pdf` is classified `CONFIDENTIAL`, and there is no active grant. The policy gate can create `AP-0001` with a reason and policy ID. The chat says “This action needs operator approval (AP-0001). Nothing has been run yet.” If approved, `Grants` records the operator and an expiry 3600 seconds later. The backend grants access; it does not itself produce the requested summary at that moment, so the user asks again to retrieve and summarize the document.

## 6. Why this design

The code records a pending action before asking a person, checks the pending state again during resolution, and audits both decision and execution. The 300-second approval-request timeout and 60-minute document grant are separate settings. An alternative would be a two-person approval rule; **NOT FOUND IN CODE**.

## 7. Limitations

- A document approval grants access; the original question may need to be submitted again.
- Expired requests are represented as `DENIED` with a system note, rather than a separate `EXPIRED` status.
- A missing or unsupported platform tool can fail after approval. The approval is resolved and the failure is reported/audited; approval does not guarantee execution success.

## 8. Tests

`clarix-backend/tests/test_policy_approvals.py` covers `test_suspend_then_approve_resumes_the_exact_action`, `test_deny_cancels_without_executing`, `test_double_resolution_conflicts`, `test_expiry_auto_terminates`, `test_missing_shell_binary_returns_error_and_audits_failed_execution`, and `test_every_step_is_audited_and_chain_valid`. `clarix-backend/tests/test_api.py` covers `DevMode.test_approvals_flow`, operator identity/audit, and viewer denial.

## 9. Viva questions

1. **Why pause an action?** To let an authorized operator judge a risky action before it runs.
2. **What does PENDING mean?** No final decision has been accepted yet.
3. **What happens on a second decision?** The conditional update fails and the API reports a conflict.
4. **Does approval guarantee success?** No. The action may fail; that outcome is recorded.
5. **How long is a document grant?** The `Grants` default is 3600 seconds, or 60 minutes.

### Check yourself

- What prevents an approved tool call from being silently replaced by a different one?
- Which identity fields are recorded when the operator resolves a request?
- Why does an approved confidential-document request sometimes need a second chat message?
