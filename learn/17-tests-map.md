# 17. Backend test map

## 1. The idea in 3 lines

Tests check important behavior against expected examples.
This map connects test files to the project areas they protect.
The counts below are source `def test_...` method definitions, not a fresh test run.

## 2. How it is built

The test suite is under `clarix-backend/tests/`. It uses Python `unittest`; shared setup/helpers are in `tests/helpers.py`. API tests use `tests/test_api.py:ApiBase` and the stdlib HTTP adapter. The counts were counted from method definitions in each `test_*.py`; actual discovery/execution counts were not run for Phase 3.

## 3. Step-by-step workflow

1. A test class creates temporary settings/database or uses a helper environment.
2. A test calls a function/class directly or sends an HTTP request to a local test server.
3. It asserts response shape, status, state, audit record, block/allow decision, or failure behavior.
4. The test runner reports failures when actual behavior differs from assertions. No suite was run while preparing this guide.

## 4. Flow diagram

```text
test input -> isolated helper / local test server -> Clarix component
                                                      |
                                           response + state + audit
                                                      |
                                              unittest assertions
                                                      |
                                           pass or diagnostic failure
```

## 5. Worked example

`tests/test_policy_approvals.py:test_approving_cannot_bypass_a_block_that_appeared_meanwhile` first creates an approval-needed action, then changes the policy outcome before resolution resumes it. The assertion verifies that the later hard block still prevents execution. This protects the important rule that approval does not override a newly applicable block.

## 6. Why this design

Tests cover units such as the scanner and sandbox, plus integration behavior such as routes, roles and RAG command flows. `test_airgap.py` mocks/intercepts socket behavior rather than requiring an actual internet probe. `test_slack.py` uses mocked sending, so tests do not post to Slack. Platform-specific shell tests skip on Windows; the suite notes Linux or WSL is needed for those behaviors. **Alternative (not in our code):** a separate browser-driven end-to-end test suite.

## 7. Limits and weak points

- Counts below are method definitions; inherited or dynamically generated test cases could affect the runner's actual count.
- This guide does not report a pass/fail result because the test suite was not run in Phase 3.
- Test behavior cannot prove all host configurations, networks, models or user workflows.
- The `deploy/` examples are not covered by automated tests shown in these test files.

## 8. Test files and counts

| Test file | Defined test methods | Main coverage |
|---|---:|---|
| `tests/test_airgap.py` | 10 | Guard, DNS/socket blocking, loopback, posture and series. |
| `tests/test_api.py` | 37 | HTTP routes, auth/roles, uploads, rate limits, headers and static files. |
| `tests/test_asgi.py` | 1 | FastAPI static serving and security headers. |
| `tests/test_audit.py` | 7 | Hash links, append-only triggers, tamper detection and concurrent append. |
| `tests/test_config.py` | 6 | Dotenv precedence and token-role configuration validation. |
| `tests/test_demo_tamper.py` | 1 | Tamper demonstration edits/verifies a temporary copy. |
| `tests/test_injection.py` | 6 | Scanner blocks, allows, shape, limits and regex safety. |
| `tests/test_login_lockout.py` | 3 | Lockout threshold, expiry and injected-clock behavior. |
| `tests/test_policy_approvals.py` | 19 | Policies, permissions, sandbox boundaries and approvals. |
| `tests/test_rag_agent.py` | 27 | Ingestion, agent/tool loop, model responses and RAG safety. |
| `tests/test_rag_commands.py` | 35 | Slash commands, retrieval, citations, approval gates and abstention. |
| `tests/test_sandbox.py` | 10 | Calculator, file, shell and read-only SQL sandbox. |
| `tests/test_slack.py` | 13 | Slack config, payload privacy, limits, worker guard and admin routes. |
| **Total** | **175** | **Defined test methods counted from source; not a run result.** |

### Fifteen “if this test failed” examples

1. `test_blocks_ip_and_name_before_any_packet_and_logs` fails: the guard may allow forbidden external destinations or miss logging.
2. `test_loopback_still_works` fails: local backend/model communication may be broken by the guard.
3. `test_every_endpoint_the_frontend_calls_exists` fails: a frontend API path may not be registered by backend routes.
4. `test_viewer_cannot_call_mutating_role_protected_endpoints` fails: a read-only role may mutate server state.
5. `test_failed_session_logins_are_rate_limited_and_audited_without_token` fails: wrong credentials may not be throttled/audited safely.
6. `test_lockout_applies_over_real_http_and_uses_loopback_client_address` fails: real request client identity or lockout behavior may differ from unit assumptions.
7. `test_suspend_then_approve_resumes_the_exact_action` fails: approval may resume a different action or fail to resume the saved one.
8. `test_approving_cannot_bypass_a_block_that_appeared_meanwhile` fails: approval may override a new policy block.
9. `test_concurrent_appends_keep_a_single_valid_chain` fails: concurrent audit writers may corrupt ordering/hash links.
10. `test_detects_deleted_event` fails: verification may not notice an audit gap.
11. `test_poisoned_document_cannot_inject_through_ask` fails: document instructions may affect the model as trusted commands.
12. `test_confidential_documents_withheld_until_approved` fails: classified content may be disclosed without a grant.
13. `test_cannot_write_even_via_select_trick` fails: SQL sandbox may permit a database write.
14. `test_payload_allowlist_omits_sensitive_strings` fails: Slack messages may contain input data that must stay private.
15. `test_only_worker_thread_scope_can_resolve_slack_and_other_hosts_stay_blocked` fails: network exception may leak into agent/tool threads.

## 9. Five viva questions

1. **What is a unit test?** A check of one small function or component under controlled inputs.
2. **What is an integration test?** A check that connected components work together, such as a real HTTP route and its service.
3. **Why use temporary databases?** To avoid altering project data while testing expected behavior.
4. **Why mock Slack transport?** To prove payload and failure behavior without sending a real network request.
5. **Does a passing test prove the whole deployment is secure?** No. Tests cover selected cases; host and deployment conditions still matter.

### Check yourself

- Which test file protects audit-chain integrity?
- Why are Slack network calls mocked in tests?
- What does the total of 175 count, and what does it not claim?
