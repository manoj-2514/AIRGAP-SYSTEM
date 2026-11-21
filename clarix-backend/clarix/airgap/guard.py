"""In-process outbound network guard (defence in depth, NOT a firewall).

Patches Python's socket layer so that, inside THIS process, any attempt to connect to or resolve a
non-loopback destination raises AirGapViolation and is logged. It stops the agent, its tools and any
Python library it uses (urllib, requests, ...). It does NOT stop native extensions that call the OS
directly, other processes, or a root user. Real isolation must come from the OS firewall / network
namespace / physical disconnection: see deploy/.
"""
from __future__ import annotations

import contextvars
import errno
import ipaddress
import socket
import threading
import time
from contextlib import contextmanager
from typing import Callable

from ..netutil import is_loopback_host

RULE = "POL-001 (Air-Gap Isolation)"
_subsystem: contextvars.ContextVar[str] = contextvars.ContextVar("clarix_subsystem", default="unknown")
_slack_notifier = threading.local()
_slack_ips = threading.local()
_PORT_LABEL = {443: "HTTPS", 80: "HTTP", 53: "DNS", 25: "SMTP", 587: "SMTP", 22: "SSH", 21: "FTP"}


class AirGapViolation(OSError):
    def __init__(self, *args, reason_code: str = "guard_blocked"):
        super().__init__(*args)
        self.reason_code = reason_code


@contextmanager
def subsystem(name: str):
    tok = _subsystem.set(name)
    try:
        yield
    finally:
        _subsystem.reset(tok)


class _State:
    installed = False
    enforce = True
    sink: Callable[[dict], None] | None = None
    originals: dict = {}
    lock = threading.Lock()


def set_sink(fn: Callable[[dict], None] | None) -> None:
    _State.sink = fn


def protocol_label(port: int, sock_type: int | None) -> str:
    if port in _PORT_LABEL:
        return _PORT_LABEL[port]
    return "UDP" if sock_type == socket.SOCK_DGRAM else "TCP"


def _report(host: str, port: int, sock_type: int | None) -> None:
    rec = {"ts": time.time(), "host": str(host)[:253], "port": int(port or 0), "protocol": protocol_label(int(port or 0), sock_type),
           "subsystem": _subsystem.get(), "rule": RULE}
    if _State.sink:
        try:
            _State.sink(rec)
        except Exception:  # logging must never mask the denial
            pass


def _deny(host: str, port: int, sock_type: int | None, reason_code: str = "guard_blocked"):
    _report(host, port, sock_type)
    # The exception carries only a stable code; callers must not log its details.
    raise AirGapViolation(errno.ENETUNREACH, "Air-gap outbound connection denied", reason_code=reason_code)


def _host_ok(host) -> bool:
    if host is None or host == "" or host == b"":
        return True
    if isinstance(host, bytes):
        host = host.decode("ascii", "ignore")
    if host in ("<broadcast>", "255.255.255.255"):
        return False
    return is_loopback_host(host)


def _addr_parts(address):
    if isinstance(address, tuple) and address:
        return address[0], (address[1] if len(address) > 1 and isinstance(address[1], int) else 0)
    return None, 0  # AF_UNIX / unknown: local IPC only


def _slack_notifier_scope():
    """Narrow temporary permission used only by the Slack notifier worker."""
    class Scope:
        def __enter__(self):
            self.old = getattr(_slack_notifier, "active", False)
            _slack_notifier.active = True
            _slack_ips.values = set()
        def __exit__(self, *_):
            _slack_notifier.active = self.old
            _slack_ips.values = set()
    return Scope()


def _slack_lookup(host, port):
    return (getattr(_slack_notifier, "active", False) and
            isinstance(host, str) and host.lower().rstrip(".") == "hooks.slack.com" and
            (port == 443 or port == "443"))


def _remember_slack_addresses(results):
    values = getattr(_slack_ips, "values", set())
    for row in results:
        address = row[4]
        if isinstance(address, tuple) and address:
            try:
                values.add(ipaddress.ip_address(address[0]).compressed)
            except ValueError:
                pass
    _slack_ips.values = values
    return results


def install(enforce: bool = True) -> None:
    with _State.lock:
        _State.enforce = enforce
        if _State.installed:
            return
        o = _State.originals
        o["connect"], o["connect_ex"], o["sendto"] = socket.socket.connect, socket.socket.connect_ex, socket.socket.sendto
        o["getaddrinfo"], o["gethostbyname"], o["gethostbyname_ex"] = socket.getaddrinfo, socket.gethostbyname, socket.gethostbyname_ex
        # socket.create_connection resolves through a module global captured at import time,
        # not through socket.getaddrinfo's attribute. Patch that reference too, or DNS bypasses
        # our policy wrapper and the later connect has no notifier-resolved address to authorize.
        o["create_connection_getaddrinfo"] = socket.create_connection.__globals__.get("getaddrinfo")

        def connect(self, address):
            host, port = _addr_parts(address)
            ip = ""
            try: ip = ipaddress.ip_address(host).compressed
            except (ValueError, TypeError): pass
            allowed_slack = (getattr(_slack_notifier, "active", False) and port == 443 and
                             bool(ip) and ip in getattr(_slack_ips, "values", set()))
            if _State.enforce and host is not None and not _host_ok(host) and not allowed_slack:
                _deny(host, port, self.type)
            return o["connect"](self, address)

        def connect_ex(self, address):
            host, port = _addr_parts(address)
            ip = ""
            try: ip = ipaddress.ip_address(host).compressed
            except (ValueError, TypeError): pass
            allowed_slack = (getattr(_slack_notifier, "active", False) and port == 443 and
                             bool(ip) and ip in getattr(_slack_ips, "values", set()))
            if _State.enforce and host is not None and not _host_ok(host) and not allowed_slack:
                _deny(host, port, self.type)
            return o["connect_ex"](self, address)

        def sendto(self, data, *args):
            host, port = _addr_parts(args[-1] if args else None)
            if _State.enforce and host is not None and not _host_ok(host):
                _deny(host, port, self.type)
            return o["sendto"](self, data, *args)

        def getaddrinfo(host, port, *a, **kw):
            if _State.enforce and not _host_ok(host) and not _slack_lookup(host, port):
                _deny(host, port if isinstance(port, int) else 0, None, "dns_blocked")  # refused BEFORE any DNS query leaves
            result = o["getaddrinfo"](host, port, *a, **kw)
            return _remember_slack_addresses(result) if _slack_lookup(host, port) else result

        def gethostbyname(host):
            if _State.enforce and not _host_ok(host) and not _slack_lookup(host, 443):
                _deny(host, 0, None)
            result = o["gethostbyname"](host)
            if _slack_lookup(host, 443): _remember_slack_addresses([(None, None, None, None, (result, 443))])
            return result

        def gethostbyname_ex(host):
            if _State.enforce and not _host_ok(host) and not _slack_lookup(host, 443):
                _deny(host, 0, None)
            result = o["gethostbyname_ex"](host)
            if _slack_lookup(host, 443): _remember_slack_addresses([(None, None, None, None, (ip, 443)) for ip in result[2]])
            return result

        socket.socket.connect, socket.socket.connect_ex, socket.socket.sendto = connect, connect_ex, sendto
        socket.getaddrinfo, socket.gethostbyname, socket.gethostbyname_ex = getaddrinfo, gethostbyname, gethostbyname_ex
        if o["create_connection_getaddrinfo"] is not None:
            socket.create_connection.__globals__["getaddrinfo"] = getaddrinfo
        _State.installed = True


def uninstall() -> None:
    """For tests only."""
    with _State.lock:
        if not _State.installed:
            return
        o = _State.originals
        socket.socket.connect, socket.socket.connect_ex, socket.socket.sendto = o["connect"], o["connect_ex"], o["sendto"]
        socket.getaddrinfo, socket.gethostbyname, socket.gethostbyname_ex = o["getaddrinfo"], o["gethostbyname"], o["gethostbyname_ex"]
        if o.get("create_connection_getaddrinfo") is not None:
            socket.create_connection.__globals__["getaddrinfo"] = o["create_connection_getaddrinfo"]
        _State.installed = False


def status() -> dict:
    return {"installed": _State.installed, "enforcing": _State.installed and _State.enforce}


def probe(host: str, port: int = 443) -> dict:
    """Attempt a connection THROUGH the guard. For non-loopback targets the guard refuses before any
    packet or DNS query is sent. Returns the blocked-connection record. Loopback targets are refused as
    a probe (they are permitted by policy, so there is nothing to block)."""
    if is_loopback_host(host):
        raise ValueError("Loopback destinations are permitted by policy; nothing to block.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    with subsystem("Operator Probe"):
        try:
            socket.create_connection((host, port), timeout=1)
        except AirGapViolation as e:
            return {"host": host, "port": port, "message": str(e)}
    raise RuntimeError("Air-gap guard is not installed: the probe would have reached the network")
