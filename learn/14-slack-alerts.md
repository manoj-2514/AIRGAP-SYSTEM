# 14. Optional Slack alerts

## 1. The idea in 3 lines

Slack alerts can notify an operator about selected security events.
They are disabled by default and send only generic, allowlisted fields.
Enabling them requires internet access, so the host is no longer fully isolated.

## 2. How it is built

- `clarix-backend/clarix/slack.py:valid_webhook_url` checks the environment-supplied URL shape without returning it.
- `SlackNotifier`: `emit`, `record_failed_login`, `request_test`, `status`, `_payload`, `_post`, `_failure`, `_work`, and `close` implement queueing, payload creation, sending and status.
- `clarix-backend/clarix/config.py:Settings.from_env` reads `CLARIX_SLACK_ENABLED` and `CLARIX_SLACK_WEBHOOK_URL`; the URL field is excluded from settings `repr`.
- `clarix-backend/clarix/airgap/guard.py:_slack_notifier_scope` enables the narrow notifier-thread network exception.
- `clarix-backend/clarix/web/routes.py` and `services.py` provide admin-only status and test-message routes.
- `frontend/js/pages/settings.js:renderSettings` shows status and an admin-only test button.

## 3. Step-by-step workflow

1. Alerts are off by default. They turn on only when the URL is present and valid and `CLARIX_SLACK_ENABLED` is explicitly true. Validation requires HTTPS, the exact Slack webhook host, no custom port, no user information, a path beginning `/services/`, and no query or fragment.
2. Supported event types are `approval_pending`, `injection_blocked`, `audit_verification_failed`, `airgap_blocked`, and `failed_logins`.
3. `emit` accepts only IDs named `approvalId` and `policyId`, with safe alphanumeric/underscore/hyphen values up to 80 characters. The payload fields are event type, severity, those IDs, UTC time, a fixed hint, and a count for aggregated failed logins. It does not accept usernames, reasons, prompts, document text, tool input/output, IP addresses or tokens.
4. Failed login events are aggregated in a 60-second window and emitted no earlier than the third failure, at most once per minute. Other events are deduplicated by event and IDs for 30 seconds. Global sending is limited to 10 queued sends per 60 seconds; queue capacity is 100.
5. Sends run on the daemon thread named `clarix-slack-notifier`. `_post` uses Python `urllib`, a 3-second timeout, ignores proxy environment settings, disables redirects, and keeps TLS verification enabled.
6. The notifier's thread-local guard scope allows only its validated host lookup and connections to addresses resolved for port 443. On success it records status/time and appends an audit record. On failure it logs only a safe reason code and audits failure; notifier failures and notifier audit events are not re-alerted.
7. Safe failure codes include `dns_blocked`, `dns_failed`, `connect_timeout`, `connect_refused`, `tls_error`, `http_<status>`, `url_invalid`, `queue_full`, `rate_limited`, `guard_blocked`, and `unknown`.
8. `GET /api/integrations/slack` returns enabled state, last status/time, event list and safe last error code; never the URL. `POST /api/integrations/slack/test` queues fixed generic text. Both are admin-only; the test route is limited to one message every 30 seconds.

## 4. Flow diagram

```text
security event
     |
allowlist IDs + dedupe/rate limit
     |
bounded queue (max 100)
     |
notifier worker -> narrow guard scope -> HTTPS POST
     |                                  |
     +--- success/failure status + audit+
```

## 5. Worked example

For approval `AP-0007` under policy `POL-004`, an `approval_pending` event can produce metadata like `eventType=approval_pending`, severity `HIGH`, IDs containing only those two identifiers, UTC time, and the fixed hint “Open the Clarix console”. It does not include the approval reason or requested tool input. A low-risk approval event is raised to `MEDIUM` by `_payload`.

## 6. Why this design

Queueing moves slow network work off the request thread, so Slack delays do not block the UI/API action. Fixed payload construction prevents free-form sensitive content from entering the alert. URL validation and guard scoping restrict where the process can connect. The transport bug documented in `guard.py` was that `socket.create_connection` uses a module-global DNS resolver captured at import time; patching only `socket.getaddrinfo` missed it. The guard now patches that resolver reference and remembers the worker's resolved addresses, with dedicated tests.

## 7. Limits and weak points

- Slack requires outside network access; enabling it conflicts with a truly air-gapped deployment. The OS firewall still controls actual host access.
- A successful HTTP response means Slack accepted the generic message; it does not prove that a human saw it.
- The queue is in memory. Pending messages are not durable across process restart.
- Rate limiting and deduplication are per process, not shared across multiple Clarix instances.
- The example webhook URL/secret is intentionally not reproduced in this guide.

## 8. How it is tested

`clarix-backend/tests/test_slack.py` has 13 test methods, including `test_disabled_by_default_and_url_validation`, `test_payload_allowlist_omits_sensitive_strings`, `test_send_failure_does_not_loop_or_log_url`, `test_rate_limit_dedup_and_aggregate_failed_logins`, `test_admin_only_status_and_test_routes`, `test_all_safe_failure_codes`, and `test_settings_repr_and_captured_logs_do_not_contain_webhook`.

## 9. Five viva questions

1. **What enables alerts?** A valid environment URL plus the enabled setting; default is off.
2. **What information is sent?** Fixed event/severity/time/hint fields, safe approval/policy IDs, and an aggregated login-failure count.
3. **Why does Slack make the host not fully isolated?** The notifier must reach an internet host.
4. **How is a slow webhook kept from delaying a request?** A bounded queue and background worker perform the POST.
5. **What stopped the notifier's allowed DNS lookup from working?** `create_connection` used a captured resolver reference that the guard had to patch too.

### Check yourself

- What are the allowed payload IDs?
- What are the queue, event dedupe, and test-message rate limits?
- Why should alerts remain disabled for a truly air-gapped deployment?
