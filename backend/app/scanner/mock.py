"""Mock scan mode (SENTINEL_MOCK=1): deterministic synthetic devices, for demos and UI work.

Never starts Nmap or PowerShell. The app stores mock results in a separate database
(data/sentinel-demo.db), so synthetic devices can never mix with real network history.
MAC addresses come from 00:00:5E:00:53:xx, the range RFC 7042 reserves for documentation.
"""

import time
from ipaddress import IPv4Address, IPv4Network

from app.scanner.models import Device, FoundPort, NetworkInterface
from app.scanner.parser import is_locally_administered

MOCK_DELAY_SECONDS = 2.0  # long enough to see the "running" state in the UI

MOCK_INTERFACE = NetworkInterface(alias="Demo network", ip=IPv4Address("192.168.77.10"),
                                  network=IPv4Network("192.168.77.0/24"), candidate=True,
                                  reason="demo data (SENTINEL_MOCK=1)")

# (ip, mac, hostname, vendor). The 06:... MAC has the "locally administered" bit set: a private MAC.
_HOSTS = [
    ("192.168.77.1", "00:00:5E:00:53:01", "demo-router", "Example Networks"),
    ("192.168.77.10", "00:00:5E:00:53:10", "demo-laptop", "Example Computers"),
    ("192.168.77.23", "06:00:5E:00:53:23", "demo-phone", None),
    ("192.168.77.40", None, None, None),  # no MAC reported: stays unidentified
    ("192.168.77.50", "00:00:5E:00:53:50", "demo-printer", "Example Printers"),
]


def mock_discovery(network: IPv4Network, timeout_seconds: int, profile: str = "quick") -> list[Device]:
    """Same signature as runner.run_discovery. The quick profile skips hostnames, like the real one."""
    time.sleep(MOCK_DELAY_SECONDS)
    devices = []
    for ip, mac, hostname, vendor in _HOSTS:
        if IPv4Address(ip) not in network:
            continue
        randomized = is_locally_administered(mac) if mac else None
        devices.append(Device(ip=IPv4Address(ip), mac=mac, vendor=None if randomized else vendor,
                              hostname=hostname if profile == "standard" else None, mac_randomized=randomized))
    return devices


_OPEN_PORTS = {
    "192.168.77.1": [(53, "domain"), (80, "http"), (443, "https")],
    "192.168.77.10": [(445, "microsoft-ds")],
    "192.168.77.50": [(80, "http"), (631, "ipp"), (9100, "jetdirect")],
}


def mock_open_ports(ip) -> list[FoundPort]:
    """The fixed synthetic open ports of a demo device."""
    return [FoundPort(port, service) for port, service in _OPEN_PORTS.get(str(ip), [])]


def mock_port_scan(ip, timeout_seconds: int) -> list[FoundPort]:
    """Same signature as runner.run_port_scan: fixed synthetic open ports, no network traffic."""
    time.sleep(MOCK_DELAY_SECONDS)
    return mock_open_ports(ip)
