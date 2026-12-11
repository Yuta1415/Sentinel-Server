"""Home Network Sentinel environment checker.

Read-only: it reports what is installed and never installs or changes anything.
Uses only the Python standard library (plus the stdlib-only app.scanner.subnet module),
so it runs before the venv exists.

Usage (PowerShell, from the repository root):
    python scripts\\check_env.py
"""

import os
import re
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path

# Make backend/app importable when run as a plain script.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.scanner.subnet import (
    InterfaceDetectionError,
    candidate_networks,
    detect_interfaces,
)

TIMEOUT_SECONDS = 15

results = []  # levels reported so far


def report(level, message):
    results.append(level)
    print(f"[{level}] {message}")


def run(args):
    """Run a fixed argument list (never a shell). Returns (exit_code, combined_output) or None."""
    try:
        proc = subprocess.run(
            args, check=False, capture_output=True, text=True, timeout=TIMEOUT_SECONDS,
            encoding="utf-8", errors="replace",
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def check_python():
    version = ".".join(map(str, sys.version_info[:3]))
    if sys.version_info[:2] == (3, 12):
        report("PASS", f"Python {version} ({sys.executable})")
    else:
        report("FAIL", f"Python {version} found, 3.12 required ({sys.executable})")
    platform = sysconfig.get_platform()
    if platform.startswith("mingw"):
        report("WARN", f"This Python is an MSYS2/MinGW build ({platform}). "
                       "Use the official python.org build: py -3.12")
    if sys.prefix == sys.base_prefix:
        report("WARN", "Not running inside a virtual environment (.venv not active)")


def standard_nmap_path():
    """Same lookup the app's scanner uses (app/scanner/runner.py find_nmap)."""
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
        if base and (Path(base) / "Nmap" / "nmap.exe").is_file():
            return str(Path(base) / "Nmap" / "nmap.exe")
    return None


def check_nmap():
    nmap = standard_nmap_path()
    if not nmap:
        elsewhere = shutil.which("nmap")
        if elsewhere:
            report("FAIL", f"Nmap found at {elsewhere}, but the app only runs Nmap from its standard "
                           "install folder (Program Files\\Nmap). Reinstall with the default location.")
        else:
            report("FAIL", "Nmap not found. Install it from https://nmap.org/download")
        return None
    report("PASS", f"Nmap found: {nmap}")

    out = run([nmap, "--version"])
    match = re.search(r"Nmap version (\S+)", out[1]) if out else None
    if match:
        report("PASS", f"Nmap version {match.group(1)}")
    else:
        report("FAIL", "Nmap is present but 'nmap --version' did not run correctly")
        return None
    return nmap


def check_npcap(nmap):
    """Npcap is judged on three signals, never on a registry entry alone."""
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    dll = Path(system_root) / "System32" / "Npcap" / "wpcap.dll"
    if not dll.is_file():
        report("FAIL", f"Npcap not installed ({dll} missing). The Nmap installer includes Npcap.")
        return
    report("PASS", f"Npcap library present: {dll}")

    service = run(["sc.exe", "query", "npcap"])
    if service and "RUNNING" in service[1]:
        report("PASS", "Npcap driver service is running")
    else:
        report("WARN", "Npcap driver service is not reported as RUNNING (sc.exe query npcap)")

    if not nmap:
        report("WARN", "Cannot test Npcap through Nmap because Nmap is missing")
        return
    # Functional test: Nmap lists interfaces through Npcap. Warnings mentioning pcap mean it is not usable.
    out = run([nmap, "--iflist"])
    if out is None or out[0] != 0:
        report("FAIL", "'nmap --iflist' failed, so Nmap cannot use Npcap")
        return
    pcap_warnings = [line for line in out[1].splitlines()
                     if "pcap" in line.lower() and ("warn" in line.lower() or "error" in line.lower())]
    if pcap_warnings:
        report("WARN", f"Nmap reported a packet capture problem: {pcap_warnings[0].strip()}")
    else:
        report("PASS", "Nmap can enumerate interfaces through Npcap (nmap --iflist)")
    print("       Note: ARP discovery and MAC addresses usually need an Administrator terminal.")


def check_tool(name):
    path = shutil.which(name)
    if not path:
        report("FAIL", f"{name} not found on PATH. Install Node.js LTS from https://nodejs.org")
        return
    out = run([path, "--version"])
    if out and out[0] == 0:
        report("PASS", f"{name} {out[1].strip()} ({path})")
    else:
        report("FAIL", f"{name} found at {path} but '--version' failed")


def check_interfaces():
    try:
        interfaces = detect_interfaces()
    except InterfaceDetectionError as exc:
        report("FAIL", str(exc))
        return
    if not interfaces:
        report("FAIL", "No IPv4 addresses found")
        return
    report("PASS", f"{len(interfaces)} IPv4 address(es) found")
    for i in interfaces:
        print(f"       {i.alias}: {i.ip}/{i.network.prefixlen}  network {i.network}  [{i.reason}]")

    suggestions = candidate_networks(interfaces)
    if not suggestions:
        report("WARN", "No adapter looks like a connected home network. Check Wi-Fi/Ethernet.")
        return
    for network in suggestions:
        report("PASS", f"Candidate home network: {network}")
    print("       Not selected automatically. You choose the subnet when you start a scan.")


def main():
    print("Home Network Sentinel - environment check (read-only, installs nothing)\n")
    check_python()
    nmap = check_nmap()
    check_npcap(nmap)
    check_tool("node")
    check_tool("npm")
    check_interfaces()

    fails, warns = results.count("FAIL"), results.count("WARN")
    print(f"\nSummary: {results.count('PASS')} PASS, {warns} WARN, {fails} FAIL")
    print("Environment NOT ready." if fails else "No failures." + (" Review warnings." if warns else ""))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
