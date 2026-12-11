"""Find candidate home networks on this PC and validate any network before it is scanned.

Standard library only, so scripts/check_env.py can use it before the venv exists.
Nothing here ever scans: it only lists adapters and checks user input.
"""

import ipaddress
import json
import os
import subprocess
from pathlib import Path

from app.scanner.models import NetworkInterface

# The only networks the app will ever scan (RFC 1918).
PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
LARGEST_ALLOWED_PREFIX = 24  # /24 = 256 addresses. /23, /16 and so on are refused.

# Adapter names/descriptions that are not the physical home network.
# ponytail: keyword match, a VPN with an unusual name can slip through; the user still picks the subnet.
VIRTUAL_KEYWORDS = (
    "virtualbox", "vmware", "hyper-v", "vethernet", "wsl", "docker", "loopback",
    "vpn", "tap-", "tap adapter", "tun", "wireguard", "tailscale", "zerotier",
    "openvpn", "nordlynx", "wintun", "cisco anyconnect", "fortinet", "pangp",
    "bluetooth",
)

# Full path, so a planted powershell.exe in the current folder can never run instead.
POWERSHELL = str(Path(os.environ.get("SystemRoot", r"C:\Windows"))
                 / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")

# Get-NetIPAddress gives prefix lengths reliably; ipconfig output is localized and harder to parse.
INTERFACE_QUERY = (
    "$ip = @(Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceIndex, InterfaceAlias, "
    "IPAddress, PrefixLength, @{n='AddressState';e={[string]$_.AddressState}}); "
    "$ad = @(Get-NetAdapter -IncludeHidden | Select-Object ifIndex, Name, InterfaceDescription, "
    "@{n='Status';e={[string]$_.Status}}); "
    "@{ip=$ip; adapters=$ad} | ConvertTo-Json -Depth 3 -Compress"
)


class InvalidNetworkError(ValueError):
    """Raised for a network we refuse to scan. The message is safe to show to the user."""


class InterfaceDetectionError(RuntimeError):
    """Raised when the adapter list could not be read."""


def validate_network(value) -> ipaddress.IPv4Network:
    """Return the network if it is safe to scan, otherwise raise InvalidNetworkError.

    Accepts text like "192.168.1.0/24" (or a single host "192.168.1.5"), or an IPv4Network
    that came from this function earlier. Anything else is refused.
    """
    if isinstance(value, ipaddress.IPv4Network):
        network = value
    elif isinstance(value, str):
        # No trimming or guessing: what is scanned must be exactly what was typed.
        if not value or value != value.strip():
            raise InvalidNetworkError("Enter a network like 192.168.1.0/24.")
        try:
            network = ipaddress.ip_network(value, strict=True)
        except ValueError:
            try:
                fixed = ipaddress.ip_network(value, strict=False)
            except ValueError:
                raise InvalidNetworkError(f"'{value[:50]}' is not a valid network.") from None
            raise InvalidNetworkError(
                f"{value} has host bits set. Did you mean {fixed}?") from None
    else:
        # Blocks ints and other objects: ip_network(3232235776) would silently mean 192.168.1.0.
        raise InvalidNetworkError("Enter a network like 192.168.1.0/24.")

    if network.version != 4:
        raise InvalidNetworkError("Only IPv4 networks can be scanned.")
    if network.is_loopback:
        raise InvalidNetworkError("Loopback addresses (127.x.x.x) cannot be scanned.")
    if network.is_link_local:
        raise InvalidNetworkError("Link-local addresses (169.254.x.x) cannot be scanned.")
    if not any(network.subnet_of(private) for private in PRIVATE_NETWORKS):
        raise InvalidNetworkError(
            "Only private networks can be scanned: 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16.")
    if network.prefixlen < LARGEST_ALLOWED_PREFIX:
        raise InvalidNetworkError(
            f"{network} is too large. The largest network you can scan is a /24 (256 addresses).")
    return network


def classify(ip_rows: list[dict], adapters: list[dict]) -> list[NetworkInterface]:
    """Label each IPv4 address. Only rules adapters out; never picks one for the user."""
    by_index = {a.get("ifIndex"): a for a in adapters}
    result = []
    for row in ip_rows:
        alias = str(row.get("InterfaceAlias") or "?")
        try:
            iface = ipaddress.ip_interface(f"{row.get('IPAddress')}/{row.get('PrefixLength')}")
        except ValueError:
            continue  # Malformed entry: skip it rather than guess.
        if iface.version != 4:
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
        elif not any(iface.ip in private for private in PRIVATE_NETWORKS):
            reason = "not a private (RFC 1918) address"
        else:
            reason = "possible home network"

        result.append(NetworkInterface(
            alias=alias, ip=iface.ip, network=iface.network,
            candidate=reason == "possible home network", reason=reason,
        ))
    return result


def detect_interfaces() -> list[NetworkInterface]:
    """List this PC's IPv4 addresses (Windows). Read-only; sends no network traffic."""
    try:
        proc = subprocess.run(
            [POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", INTERFACE_QUERY],
            shell=False, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=15, check=False,
        )
        data = json.loads(proc.stdout) if proc.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        data = None
    if not isinstance(data, dict):
        raise InterfaceDetectionError("Could not read the list of network adapters.")
    return classify(data.get("ip") or [], data.get("adapters") or [])


def candidate_networks(interfaces: list[NetworkInterface]) -> list[ipaddress.IPv4Network]:
    """Scan suggestions for the user to choose from. An adapter wider than /24 suggests
    the /24 around its own address. Suggestions only: nothing is scanned automatically."""
    suggestions = []
    for iface in interfaces:
        if not iface.candidate:
            continue
        network = iface.network
        if network.prefixlen < LARGEST_ALLOWED_PREFIX:
            network = ipaddress.ip_network(f"{iface.ip}/{LARGEST_ALLOWED_PREFIX}", strict=False)
        if network not in suggestions:
            suggestions.append(network)
    return suggestions


def select_network(choice: str, interfaces: list[NetworkInterface]) -> ipaddress.IPv4Network:
    """Validate the user's choice and require it to sit on a connected candidate adapter,
    so only a network this PC is actually on can be scanned."""
    network = validate_network(choice)
    if not any(i.candidate and network.subnet_of(i.network) for i in interfaces):
        raise InvalidNetworkError(f"{network} is not on a connected home network adapter of this PC.")
    return network
