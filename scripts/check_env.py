"""Home Network Sentinel environment checker.

Read-only: it reports what is installed and never installs or changes anything.
Uses only the Python standard library, so it runs before the venv exists.

Usage (PowerShell, from the repository root):
    python scripts\\check_env.py
"""

import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path

TIMEOUT_SECONDS = 15

# The only networks the app will ever scan (RFC 1918).
PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]

# Adapter names/descriptions that are not the physical home network.
# ponytail: keyword match, a VPN with an unusual name can slip through; the user still picks the subnet.
VIRTUAL_KEYWORDS = [
    "virtualbox", "vmware", "hyper-v", "vethernet", "wsl", "docker", "loopback",
    "vpn", "tap-", "tap adapter", "tun", "wireguard", "tailscale", "zerotier",
    "openvpn", "nordlynx", "wintun", "cisco anyconnect", "fortinet", "pangp",
    "bluetooth",
]

results = []  # (level, message)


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


def find_nmap():
    found = shutil.which("nmap")
    if found:
        return found
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
        if base and (Path(base) / "Nmap" / "nmap.exe").is_file():
            return str(Path(base) / "Nmap" / "nmap.exe")
    return None


def check_nmap():
    nmap = find_nmap()
    if not nmap:
        report("FAIL", "Nmap not found on PATH or in Program Files. Install it from https://nmap.org/download")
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


# PowerShell is the dependable way to read interface prefixes on Windows (ipconfig output is localized).
INTERFACE_QUERY = (
    "$ip = @(Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceIndex, InterfaceAlias, "
    "IPAddress, PrefixLength, @{n='AddressState';e={[string]$_.AddressState}}); "
    "$ad = @(Get-NetAdapter -IncludeHidden | Select-Object ifIndex, Name, InterfaceDescription, "
    "@{n='Status';e={[string]$_.Status}}); "
    "@{ip=$ip; adapters=$ad} | ConvertTo-Json -Depth 3 -Compress"
)


def classify(ip_rows, adapters):
    """Decide which IPv4 addresses could be the home network.

    Returns a list of dicts with: alias, ip, prefix, network, candidate (bool), reason.
    Never picks one automatically; it only rules out adapters that are clearly not the home LAN.
    """
    by_index = {a.get("ifIndex"): a for a in adapters}
    rows = []
    for row in ip_rows:
        alias = row.get("InterfaceAlias") or "?"
        try:
            iface = ipaddress.ip_interface(f"{row.get('IPAddress')}/{row.get('PrefixLength')}")
        except ValueError:
            continue
        adapter = by_index.get(row.get("InterfaceIndex"))
        text = f"{alias} {adapter.get('InterfaceDescription', '') if adapter else ''}".lower()

        if iface.ip.is_loopback:
            reason = "loopback"
        elif iface.ip.is_link_local:
            reason = "link-local (169.254.x.x, no DHCP lease)"
        elif adapter is None or adapter.get("Status") != "Up":
            reason = "adapter not connected"
        elif row.get("AddressState") not in (None, "Preferred"):
            reason = f"address state {row.get('AddressState')}"
        elif any(word in text for word in VIRTUAL_KEYWORDS):
            reason = "virtual, VPN, or bridge adapter"
        elif not any(iface.ip in net for net in PRIVATE_NETWORKS):
            reason = "not a private (RFC 1918) address"
        else:
            reason = "possible home network"

        rows.append({
            "alias": alias, "ip": str(iface.ip), "prefix": iface.network.prefixlen,
            "network": str(iface.network), "candidate": reason == "possible home network",
            "reason": reason,
        })
    return rows


def check_interfaces():
    out = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", INTERFACE_QUERY])
    if out is None or out[0] != 0:
        report("FAIL", "Could not list network interfaces (PowerShell Get-NetIPAddress failed)")
        return
    try:
        data = json.loads(out[1])
    except json.JSONDecodeError:
        report("FAIL", "Could not parse network interface list")
        return

    rows = classify(data.get("ip") or [], data.get("adapters") or [])
    if not rows:
        report("FAIL", "No IPv4 addresses found")
        return
    report("PASS", f"{len(rows)} IPv4 address(es) found")
    for r in rows:
        print(f"       {r['alias']}: {r['ip']}/{r['prefix']}  network {r['network']}  [{r['reason']}]")

    candidates = [r for r in rows if r["candidate"]]
    if not candidates:
        report("WARN", "No adapter looks like a connected home network. Check Wi-Fi/Ethernet.")
        return
    for r in candidates:
        note = "" if r["prefix"] >= 24 else " (wider than /24: you will scan one /24 inside it)"
        report("PASS", f"Candidate home network: {r['network']} on {r['alias']}{note}")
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
