# Network containment test matrix

Clarix's network controls are layered. The application guard is an in-process control and must not be described as physical air-gap isolation.

| Area | Expected behavior | Verification target |
|---|---|---|
| IPv4 loopback (`127.0.0.1`, including `127/8`) | Permitted for local services such as Ollama and the local web server | `is_loopback_host()` and a loopback socket connection |
| IPv6 loopback (`::1`) | Permitted | `is_loopback_host()` and socket behavior |
| `localhost` | Treated as loopback without DNS | `is_loopback_host()`; no resolver call is needed |
| External IP (for example `8.8.8.8`) | Blocked before connect/sendto reaches the original socket method | `AirGapViolation`, `ENETUNREACH`, blocked-connection record |
| External hostname (for example `example.com`) | DNS resolution is blocked before a DNS query is issued | `socket.getaddrinfo()` / `gethostbyname()` raise `AirGapViolation` with `reason_code='dns_blocked'` |
| UDP external destination | Blocked by the patched `sendto` | `AirGapViolation` and audit/monitor record |
| Python HTTP client | Blocked because urllib/requests ultimately use the patched Python socket layer | HTTP request raises an air-gap error |
| AF_UNIX/local IPC | Not treated as an external network destination by the address parser | Local IPC remains an OS-level concern |

## Python socket and DNS guard

`clarix.airgap.guard.install()` patches `socket.socket.connect`, `connect_ex`, and `sendto`, plus `socket.getaddrinfo`, `gethostbyname`, and `gethostbyname_ex`. It also patches the `getaddrinfo` reference captured by `socket.create_connection`. Non-loopback hostnames are refused before DNS is called; non-loopback IPs are refused before the original connect/send operation. Each denial is reported to the configured sink, which stores a blocked-connection record and adds a `BLOCK` audit event.

`clarix.netutil.is_loopback_host()` accepts `localhost`, IPv4/IPv6 loopback addresses, and rejects arbitrary hostnames rather than resolving them. Therefore a name that merely looks local, such as `localhost.evil.com`, is not accepted.

## Optional Slack notifier exception

The optional notifier has a narrow scoped exception, `guard._slack_notifier_scope()`. While the Slack worker is inside that scope, only `hooks.slack.com` on HTTPS port 443 may be resolved. The resolved IPs are remembered for that scope and only those IPs may be connected to on port 443. The Slack URL is separately validated to require HTTPS, the exact host, a `/services/` path, and no credentials, query, fragment, or explicit port. The exception is for fixed alert identifiers and operational notifications; it is not a general outbound-network permission. Failed notifier activity is audited, and the notifier's own blocked outcome is not recursively emitted as another alert.

## Why this is not an OS firewall

The guard changes Python behavior only in the current process. It cannot guarantee control over native extensions that call the OS directly, other processes, privileged users, kernel behavior, pre-existing connections, or traffic generated outside Python. A process can also be started without the guard or with enforcement disabled by configuration. OS firewall rules, network namespaces, host controls, and—where required by the deployment threat model—physical disconnection are the controls that can provide system-level containment. The repository's `deploy/` firewall material should be verified independently. These tests therefore claim only application-level defense in depth, never physical air-gap isolation.

## Commands

Run the supplementary audit and approval tests from the repository root:

```bash
python3 -m unittest discover -s team-contributions/nawaz -p '*_tests.py'
```

The existing containment implementation can be exercised separately with:

```bash
(cd clarix-backend && python3 -m unittest tests.test_airgap)
```
