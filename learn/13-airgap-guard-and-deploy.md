# 13. Air-gap guard and deployment

## 1. The idea in 3 lines

Clarix tries to stop its Python process from making outside network connections.
A monitor reports what the host appears to be doing.
Operating-system firewall rules provide a stronger boundary than Python code alone.

## 2. How it is built

- `clarix-backend/clarix/airgap/guard.py`: `install`, `uninstall`, `_host_ok`, `_deny`, `probe`, and `_slack_notifier_scope` patch and enforce Python socket checks.
- `clarix-backend/clarix/airgap/monitor.py`: `outbound_connections`, `default_route_present`, `interfaces`, and `posture` observe host state using `psutil` and platform files.
- `clarix-backend/clarix/context.py:Context.__init__`: installs the guard and connects blocked events to audit/alert handling.
- `clarix-backend/clarix/telemetry.py:Telemetry.sample`, `_loop`, `host_series`, `egress_series`, and `health` collect periodic measurements.
- `clarix-backend/clarix/deploy/`: contains host firewall and systemd examples. There is no root-level `deploy/` directory in this repository.

## 3. Step-by-step workflow

1. With `CLARIX_AIRGAP_ENFORCE` enabled (default `true`), `guard.install` saves original Python socket functions and replaces `socket.socket.connect`, `connect_ex`, `sendto`, `getaddrinfo`, `gethostbyname`, and `gethostbyname_ex`.
2. Loopback addresses are permitted. A non-loopback DNS lookup or connect is denied before the original operation, reported through the configured sink, and raised as `AirGapViolation`.
3. `socket.create_connection` has its own module-level resolver reference. The guard patches that reference too, and remembers the addresses resolved for an allowed Slack send. This is needed so the later connection check can recognize only those resolved IPs.
4. The Slack exception is thread-local and active only inside the notifier worker while sending. It allows DNS for the exact Slack host and TCP port 443 only to an address resolved in that worker scope. Agent and tool threads do not inherit it.
5. `monitor.outbound_connections` uses `psutil.net_connections(kind="inet")` to report established/connecting non-loopback peers; if OS permission prevents enumeration, it returns `None`. `default_route_present` reads Linux `/proc` route files, so it can return `None` on other systems.
6. `posture` combines visible non-loopback connections, default-route state, interfaces and guard status. It reports `ISOLATED`, `NOT_ISOLATED` or `UNKNOWN`; it does not claim that its own Python check is an OS firewall.
7. `Telemetry` samples immediately on start and then every 30 seconds by default. It stores CPU, memory, non-loopback transmit rate and open connection count. It retains telemetry for 24 hours and blocked-connection rows for 7 days. Host charts use six 10-minute buckets.
8. `deploy/nftables-airgap.conf` drops non-loopback traffic and permits loopback plus established/related traffic. `iptables-airgap.sh` sets IPv4/IPv6 default drop policies and loopback allowances. `pf-airgap.conf` blocks all except loopback. `clarix.service` shows systemd IP filtering and filesystem hardening. `verify_airgap.sh` checks routes, sockets, connection attempts and Clarix's self-report.

## 4. Flow diagram

```text
Python network call
       |
patched DNS / socket functions
       |
loopback? ---- yes ---> allowed
   |
   no
   |
Slack notifier worker + exact host/IP + 443? -- yes --> narrow exception
   |
   no
   v
deny + record blocked attempt + audit

OS firewall examples -> enforce outside Python process
```

## 5. Worked example

If a tool tries to resolve `example.com`, `guard.getaddrinfo` sees a non-loopback hostname and the Slack worker flag is absent. It calls `_deny`, which records the blocked attempt and raises `AirGapViolation` with a safe reason code. No DNS result is returned to the tool. A Slack worker can resolve its fixed allowed host only while its thread-local scope is active; the tool's thread cannot borrow that permission.

## 6. Why this design

The guard comment calls itself defence in depth, not a firewall. Socket patches cover Python libraries that use the patched socket APIs, while the deployment examples aim to enforce egress at the host/kernel boundary. Slack is an explicit opt-in exception because it needs internet reachability; when enabled, the UI reports that full isolation is not active. The deployment files label themselves untested in the build environment; do not assume they were applied or validated on this Windows host.

## 7. Limits and weak points

- The in-process guard cannot stop native code that bypasses Python sockets, other processes, administrator/root users, or physical network access.
- The monitor observes current state; a clean reading does not prove future traffic will be impossible.
- Route detection is Linux-specific. Windows may report `UNKNOWN` or be unable to measure route state.
- Firewall rules can cut remote access. The scripts explicitly warn to review/test from a local console, not over SSH.
- The firewall/systemd examples are not verified as applied here. No root-level `deploy/` exists; files are under `clarix-backend/deploy/`.

## 8. How it is tested

`clarix-backend/tests/test_airgap.py` has 10 test methods, including `test_blocks_ip_and_name_before_any_packet_and_logs`, `test_dns_resolution_is_refused`, `test_library_http_client_is_blocked_too`, `test_loopback_still_works`, and `test_posture_reports_measurements_not_assumptions`. Slack exception scope is also tested in `clarix-backend/tests/test_slack.py` by `test_only_worker_thread_scope_can_resolve_slack_and_other_hosts_stay_blocked` and `test_create_connection_uses_guarded_resolver_and_worker_scope_only`.

## 9. Five viva questions

1. **Is the Python guard a complete air-gap?** No. It is an in-process control; OS firewall or physical isolation is needed for stronger isolation.
2. **What traffic is always permitted by the guard?** Loopback traffic.
3. **Why can Slack connect at all?** Only through an opt-in, thread-local notifier exception for its fixed host and port 443.
4. **What does `NOT_ISOLATED` mean?** The monitor found a default route or observed non-loopback connections.
5. **What does the deployment verifier do?** It checks host routes, sockets, sample connection attempts and Clarix's self-report.

### Check yourself

- Name the socket operations that the guard patches.
- Why is the Slack exception thread-local?
- Which deployment files exist under `clarix-backend/deploy/`?
