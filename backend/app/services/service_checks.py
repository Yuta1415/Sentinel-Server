"""On-demand health checks of the user's home services (Services page). Standard library only.

A check is the smallest thing that answers "is it up?":
- tcp:        open one TCP connection, then close it.
- http/https: one GET request for the configured path; only the status line is read, redirects are not
              followed, no credentials or cookies are sent. HTTPS certificates are not verified, because
              home devices (routers, NAS) almost always use self-signed ones; nothing secret is sent.
Targets: 127.0.0.1 for "This PC", otherwise the device's latest IP, which must be a private address on a
network this PC is connected to. Mock mode (SENTINEL_MOCK=1) never opens a connection.
Checks run only when the user asks (POST /api/services/check), never in the background.
"""

import http.client
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from app.scanner import mock
from app.scanner.subnet import InvalidNetworkError, select_network

THIS_PC = "127.0.0.1"
TIMEOUT_SECONDS = 5
MAX_PARALLEL_CHECKS = 8
USER_AGENT = "HomeNetworkSentinel-healthcheck"

# Common home services, used to turn open ports found by port discovery into suggestions.
# port: (suggested name, check kind)
KNOWN_SERVICES = {
    22: ("SSH", "tcp"),
    53: ("DNS server", "tcp"),
    80: ("Web page", "http"),
    139: ("File sharing (NetBIOS)", "tcp"),
    443: ("Web page (HTTPS)", "https"),
    445: ("File sharing (SMB)", "tcp"),
    515: ("Printer (LPD)", "tcp"),
    631: ("Printer (IPP)", "http"),
    1883: ("MQTT broker", "tcp"),
    3389: ("Remote Desktop", "tcp"),
    5000: ("NAS admin page", "http"),
    5001: ("NAS admin page (HTTPS)", "https"),
    8080: ("Web app", "http"),
    8096: ("Jellyfin", "http"),
    8123: ("Home Assistant", "http"),
    8443: ("Web app (HTTPS)", "https"),
    8920: ("Jellyfin (HTTPS)", "https"),
    9100: ("Printer (raw)", "tcp"),
    32400: ("Plex", "http"),
}

_running = threading.Lock()


class ChecksBusyError(Exception):
    """A check run is already in progress."""


@dataclass(frozen=True)
class CheckResult:
    up: bool
    detail: str  # short, safe text shown in the UI
    response_ms: int | None


def allowed_target(ip: str | None, is_this_pc: bool, interfaces) -> str | None:
    """The address to check, or None if this service must not be checked."""
    if is_this_pc:
        return THIS_PC
    if ip is None:
        return None
    try:
        select_network(f"{ip}/32", interfaces)  # private, max /24, on a connected adapter's network
    except InvalidNetworkError:
        return None
    return ip


def check_service(ip: str, kind: str, port: int, path: str = "/") -> CheckResult:
    """One real check. Only call with an address from allowed_target()."""
    start = time.perf_counter()
    try:
        if kind == "tcp":
            with socket.create_connection((ip, port), timeout=TIMEOUT_SECONDS):
                pass
            detail = "TCP port open"
        else:
            if kind == "https":
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                conn = http.client.HTTPSConnection(ip, port, timeout=TIMEOUT_SECONDS, context=context)
            else:
                conn = http.client.HTTPConnection(ip, port, timeout=TIMEOUT_SECONDS)
            try:
                conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Connection": "close"})
                status = conn.getresponse().status  # the body is never read
            finally:
                conn.close()
            detail = f"HTTP {status}"
    except ConnectionRefusedError:
        return CheckResult(False, "Connection refused", None)
    except TimeoutError:
        return CheckResult(False, f"No answer within {TIMEOUT_SECONDS} s", None)
    except ssl.SSLError:
        return CheckResult(False, "HTTPS handshake failed", None)
    except (OSError, http.client.HTTPException):
        return CheckResult(False, "Not reachable", None)
    return CheckResult(True, detail, round((time.perf_counter() - start) * 1000))


def mock_check(ip: str, port: int) -> CheckResult:
    """Demo mode: deterministic, no network. Up if the demo device has that port open (This PC: always up)."""
    open_ports = {p.port for p in mock.mock_open_ports(ip)}
    if ip == THIS_PC or port in open_ports:
        return CheckResult(True, "Demo: up", 1)
    return CheckResult(False, "Demo: connection refused", None)


def run_checks(targets: list[tuple[int, str | None, str, int, str]], mock_mode: bool) -> dict[int, CheckResult]:
    """Check many services in parallel. targets: (service_id, address or None, kind, port, path).
    Raises ChecksBusyError if another run is in progress."""
    if not _running.acquire(blocking=False):
        raise ChecksBusyError("A service check is already running.")
    try:
        def one(target):
            service_id, ip, kind, port, path = target
            if ip is None:
                return service_id, CheckResult(False, "Not checked: address unknown or not on your network", None)
            if mock_mode:
                return service_id, mock_check(ip, port)
            return service_id, check_service(ip, kind, port, path)

        with ThreadPoolExecutor(max_workers=MAX_PARALLEL_CHECKS) as pool:
            return dict(pool.map(one, targets))
    finally:
        _running.release()
