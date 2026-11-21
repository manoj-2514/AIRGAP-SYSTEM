"""Optional, minimal Slack Incoming Webhook notifier. Never handles user content."""
from __future__ import annotations

import json
import logging
import queue
import re
import socket
import ssl
import threading
import time
from collections import deque
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from .airgap import guard

HINT = "Open the Clarix console"
TEST_TEXT = "Clarix test alert. Open the Clarix console"
EVENTS = ("approval_pending", "injection_blocked", "audit_verification_failed", "airgap_blocked", "failed_logins")
log = logging.getLogger("clarix.slack")


def valid_webhook_url(value: str) -> bool:
    try:
        p = urlsplit(value)
        return (p.scheme == "https" and p.hostname == "hooks.slack.com" and p.port is None and
                p.username is None and p.password is None and p.path.startswith("/services/") and
                not p.fragment and not p.query)
    except (ValueError, TypeError):
        return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class SlackHTTPStatusError(Exception):
    def __init__(self, status: int):
        self.status = int(status)


def _failure_code(error: BaseException) -> str:
    if isinstance(error, guard.AirGapViolation):
        return getattr(error, "reason_code", "guard_blocked")
    if isinstance(error, urllib.error.HTTPError):
        return f"http_{int(error.code)}"
    if isinstance(error, SlackHTTPStatusError):
        return f"http_{error.status}"
    if isinstance(error, urllib.error.URLError):
        reason = error.reason
        if isinstance(reason, guard.AirGapViolation):
            return getattr(reason, "reason_code", "guard_blocked")
        if isinstance(reason, socket.gaierror):
            return "dns_failed"
        if isinstance(reason, (TimeoutError, socket.timeout)):
            return "connect_timeout"
        if isinstance(reason, ConnectionRefusedError):
            return "connect_refused"
        if isinstance(reason, ssl.SSLError):
            return "tls_error"
        return "unknown"
    if isinstance(error, socket.gaierror):
        return "dns_failed"
    if isinstance(error, (TimeoutError, socket.timeout)):
        return "connect_timeout"
    if isinstance(error, ConnectionRefusedError):
        return "connect_refused"
    if isinstance(error, ssl.SSLError):
        return "tls_error"
    return "unknown"


class SlackNotifier:
    def __init__(self, ctx, webhook_url: str = "", enabled: bool = False, sender=None):
        self.ctx, self.url, self.enabled = ctx, webhook_url, bool(enabled and valid_webhook_url(webhook_url))
        self.sender = sender or self._post
        self.last_error_code = "url_invalid" if webhook_url and not valid_webhook_url(webhook_url) else None
        self.last_status = f"failed ({self.last_error_code})" if self.last_error_code else "Ready" if self.enabled else "Disabled"
        if self.last_error_code:
            log.warning("Slack alert send failed: %s", self.last_error_code)
        self.last_sent_at = None
        self._queue: queue.Queue = queue.Queue(maxsize=100)
        self._lock = threading.Lock()
        self._recent: dict[tuple, float] = {}
        self._sent_times: deque[float] = deque()
        self._test_at: float | None = None
        self._failed_count = 0
        self._failed_window_at = 0.0
        self._failed_sent_at: float | None = None
        self._closed = False
        self._worker = threading.Thread(target=self._work, name="clarix-slack-notifier", daemon=True)
        self._worker.start()

    def _post(self, payload: dict) -> None:
        if not valid_webhook_url(self.url):
            raise ValueError("invalid webhook configuration")
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        request = urllib.request.Request(self.url, data=data, headers={"Content-Type": "application/json"}, method="POST")
        # Ignore proxy environment variables; do not follow redirects; keep default TLS validation.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        with guard.subsystem("Slack Notifier"), guard._slack_notifier_scope():
            with opener.open(request, timeout=3) as response:
                if response.status < 200 or response.status >= 300:
                    raise SlackHTTPStatusError(response.status)

    def _failure(self, code: str, audit: bool = True) -> None:
        allowed = {"dns_blocked", "dns_failed", "connect_timeout", "connect_refused", "tls_error",
                   "url_invalid", "queue_full", "rate_limited", "guard_blocked", "unknown"}
        if not re.fullmatch(r"http_[1-5][0-9][0-9]", code):
            code = code if code in allowed else "unknown"
        self.last_status, self.last_error_code = "failed", code
        log.warning("Slack alert send failed: %s", code)
        if audit:
            self._audit(f"Slack alert send failed ({code})", "BLOCK")

    @staticmethod
    def _payload(event_type: str, severity: str, ids: dict | None = None, timestamp: str | None = None) -> dict:
        # Only fixed keys and scalar identifiers are accepted. No free-form text enters a message.
        allowed = {k: str(v)[:80] for k, v in (ids or {}).items() if k in ("approvalId", "policyId") and v is not None and re.fullmatch(r"[A-Za-z0-9_-]{1,80}", str(v))}
        severity = severity if severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL", "INFO") else "HIGH"
        if event_type == "approval_pending" and severity == "LOW":
            severity = "MEDIUM"
        event_type = event_type if event_type in EVENTS or event_type == "test" else "event"
        record = {"eventType": event_type, "severity": severity, "ids": allowed,
                  "time": timestamp or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "hint": HINT}
        if event_type == "failed_logins":
            try: record["count"] = max(1, min(1000000, int((ids or {}).get("count", 1))))
            except (TypeError, ValueError): record["count"] = 1
        fields = [f"Event: {record['eventType']}", f"Severity: {record['severity']}"]
        fields.extend(f"{key}: {value}" for key, value in allowed.items())
        if "count" in record: fields.append(f"Count in the last minute: {record['count']}")
        fields.extend((f"Time: {record['time']}", record["hint"]))
        return {"text": "\n".join(fields), "metadata": record}

    def emit(self, event_type: str, severity: str = "HIGH", ids: dict | None = None) -> bool:
        if not self.enabled or event_type not in EVENTS or self._closed:
            return False
        safe_ids = {k: str(v)[:80] for k, v in (ids or {}).items() if k in ("approvalId", "policyId") and v is not None and re.fullmatch(r"[A-Za-z0-9_-]{1,80}", str(v))}
        if event_type == "failed_logins" and ids is not None:
            try: safe_ids["count"] = max(1, min(1000000, int(ids.get("count", 1))))
            except (TypeError, ValueError): safe_ids["count"] = 1
        dedup_key = (event_type, tuple(sorted(safe_ids.items())))
        now = time.monotonic()
        with self._lock:
            last = self._recent.get(dedup_key)
            if last is not None and now - last < 30:
                self._failure("rate_limited")
                return False
            while self._sent_times and now - self._sent_times[0] >= 60:
                self._sent_times.popleft()
            if len(self._sent_times) >= 10:
                self._failure("rate_limited")
                return False
            self._recent[dedup_key] = now
            self._sent_times.append(now)
        try:
            self._queue.put_nowait((event_type, severity, safe_ids))
            return True
        except queue.Full:
            self._failure("queue_full")
            return False

    def record_failed_login(self) -> bool:
        """Aggregate repeated failures; emit once per minute after three attempts."""
        now = time.monotonic()
        with self._lock:
            if now - self._failed_window_at >= 60:
                self._failed_window_at, self._failed_count = now, 0
            self._failed_count += 1
            count = self._failed_count
            if count < 3 or (self._failed_sent_at is not None and now - self._failed_sent_at < 60):
                return False
            self._failed_sent_at = now
        return self.emit("failed_logins", "HIGH", {"count": count})

    def request_test(self) -> bool:
        if not self.enabled:
            self._audit("Slack test message unavailable while alerts are disabled", "BLOCK")
            return False
        now = time.monotonic()
        with self._lock:
            if self._test_at is not None and now - self._test_at < 30:
                self._failure("rate_limited")
                return False
            self._test_at = now
        try:
            self._queue.put_nowait(("test", "INFO", {}))
            return True
        except queue.Full:
            self._failure("queue_full")
            return False

    def status(self) -> dict:
        return {"enabled": self.enabled, "lastStatus": self.last_status, "lastSentAt": self.last_sent_at,
                "eventsEnabled": list(EVENTS) if self.enabled else [], "lastErrorCode": self.last_error_code}

    def _audit(self, action: str, decision: str) -> None:
        # AuditLog.append serializes writers with its in-process lock and SQLite transaction.
        try:
            self.ctx.audit.append(user="system", action=action, component="Slack Notifier", risk="MEDIUM",
                                  decision=decision, classification="INTERNAL", payload="slack:notifier")
        except Exception:
            pass

    def _work(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                self._queue.task_done()
                return
            event_type, severity, ids = item
            payload = {"text": TEST_TEXT} if event_type == "test" else self._payload(event_type, severity, ids)
            try:
                self.sender(payload)
                self.last_status = "Message sent"
                self.last_error_code = None
                self.last_sent_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                self._audit("Slack alert sent", "ALLOW")
            except Exception as error:
                # Never log exception text: URL-bearing urllib errors may include the secret.
                self._failure(self.last_error_code if isinstance(error, ValueError) and self.last_error_code == "url_invalid" else _failure_code(error))
            finally:
                self._queue.task_done()

    def close(self) -> None:
        self._closed = True
        try: self._queue.put_nowait(None)
        except queue.Full: pass

