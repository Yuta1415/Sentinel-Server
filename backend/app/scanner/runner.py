"""Run Nmap: host discovery of a network, or (optional) port discovery of one authorized host.

Safety rules enforced here:
- The network is validated again, even if the caller already did.
- Arguments come only from a fixed profile, as a list (never a shell string, shell=False).
- Nmap runs from its standard install folder, not whatever "nmap" is on PATH.
- On timeout, the Nmap process is killed and waited for.
- The running process is tracked so terminate_active_scan() can stop it at server shutdown.
- Raw Nmap stderr is only logged on the server, never put in error messages for the frontend.
"""

import logging
import os
import subprocess
import threading
from pathlib import Path

from app.scanner.models import Device, FoundPort
from app.scanner.parser import NmapXMLError, parse_nmap_xml, parse_open_ports
from app.scanner.profiles import get_profile
from app.scanner.subnet import validate_network

logger = logging.getLogger(__name__)

MIN_TIMEOUT_SECONDS = 10
MAX_TIMEOUT_SECONDS = 600


class ScanError(Exception):
    """A scan failed. The message is safe to show to the user."""


# The Nmap process currently running (one scan at a time), so shutdown can kill it.
_active_process: subprocess.Popen | None = None
_active_lock = threading.Lock()


def terminate_active_scan() -> bool:
    """Kill the running Nmap process, if any. Returns True if one was killed."""
    with _active_lock:
        if _active_process is not None and _active_process.poll() is None:
            _active_process.kill()
            return True
    return False


def find_nmap() -> str | None:
    """Return the path of nmap.exe in its standard install folder, or None.

    ponytail: standard folders only; add a configured path if Nmap is ever installed elsewhere.
    """
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
        if base:
            candidate = Path(base) / "Nmap" / "nmap.exe"
            if candidate.is_file():
                return str(candidate)
    return None


def build_command(nmap_path: str, network, profile_name: str) -> list[str]:
    """The exact argument list passed to Nmap. "-oX -" writes XML to stdout."""
    return [nmap_path, *get_profile(profile_name).nmap_args, "-oX", "-", str(validate_network(network))]


# Optional port discovery of ONE host (ENABLE_PORT_DISCOVERY=true, device authorized, MAC confirmed).
# TCP connect scan of Nmap's 100 most common ports. Deliberately absent: -sV (service probes), -O (OS
# detection), --script (NSE), -sU, -A. Only "is this port open" and Nmap's port-table name.
PORT_SCAN_ARGS = ("-sT", "-n", "-Pn", "--top-ports", "100", "-T3", "--max-retries", "1", "--host-timeout", "120s")


def _check_timeout(timeout_seconds) -> None:
    if (isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int)
            or not MIN_TIMEOUT_SECONDS <= timeout_seconds <= MAX_TIMEOUT_SECONDS):
        raise ValueError(
            f"Timeout must be {MIN_TIMEOUT_SECONDS} to {MAX_TIMEOUT_SECONDS} seconds.")


def _nmap_path() -> str:
    nmap_path = find_nmap()
    if nmap_path is None:
        raise ScanError("Nmap is not installed. Run scripts\\check_env.py for help.")
    return nmap_path


def build_port_scan_command(nmap_path: str, ip) -> list[str]:
    """The exact argument list for port discovery of one private IPv4 address."""
    host = validate_network(f"{ip}/32")  # private, not loopback/link-local; one address only
    return [nmap_path, *PORT_SCAN_ARGS, "-oX", "-", str(host.network_address)]


def run_discovery(network, timeout_seconds: int, profile_name: str = "quick") -> list[Device]:
    """Scan one validated private network (max /24) for live hosts. No port scanning."""
    network = validate_network(network)  # Raises InvalidNetworkError; checked again on purpose.
    _check_timeout(timeout_seconds)
    command = build_command(_nmap_path(), network, profile_name)
    stdout = _run_nmap(command, timeout_seconds, str(network))
    try:
        return parse_nmap_xml(stdout)
    except NmapXMLError as exc:
        logger.warning("Could not parse Nmap output: %s", exc)
        raise ScanError("Nmap output could not be read.") from None


def run_port_scan(ip, timeout_seconds: int) -> list[FoundPort]:
    """Port discovery of one host. The caller must have checked authorization and the host's MAC."""
    _check_timeout(timeout_seconds)
    command = build_port_scan_command(_nmap_path(), ip)
    stdout = _run_nmap(command, timeout_seconds, str(ip))
    try:
        return parse_open_ports(stdout, command[-1])
    except NmapXMLError as exc:
        logger.warning("Could not parse Nmap output: %s", exc)
        raise ScanError("Nmap output could not be read.") from None


def _run_nmap(command: list[str], timeout_seconds: int, target: str) -> str:
    """Run one Nmap command (argument list, no shell) and return its XML output."""
    global _active_process
    try:
        process = subprocess.Popen(
            command, shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace",
        )
    except OSError as exc:
        logger.warning("Nmap could not be started: %s", exc)
        raise ScanError("Nmap could not be started.") from None

    with _active_lock:
        _active_process = process
    try:
        stdout, stderr = process.communicate(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()  # Wait for it to exit and release its pipes.
        logger.warning("Nmap scan of %s timed out after %s seconds", target, timeout_seconds)
        raise ScanError(f"The scan did not finish within {timeout_seconds} seconds and was stopped.") from None
    finally:
        with _active_lock:
            _active_process = None

    if process.returncode != 0:
        logger.warning("Nmap exited with code %s: %s", process.returncode, (stderr or "").strip()[:500])
        raise ScanError("Nmap reported an error. See the server log for details.")
    return stdout
