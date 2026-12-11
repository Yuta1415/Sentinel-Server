from ipaddress import IPv4Network

import pytest

from app.scanner import subnet
from app.scanner.subnet import InvalidNetworkError, validate_network


@pytest.mark.parametrize("text, expected", [
    ("192.168.1.0/24", "192.168.1.0/24"),
    ("10.20.30.0/24", "10.20.30.0/24"),
    ("172.16.5.128/25", "172.16.5.128/25"),
    ("172.31.255.0/24", "172.31.255.0/24"),
    ("192.168.1.5", "192.168.1.5/32"),  # single host
])
def test_valid_private_networks(text, expected):
    assert validate_network(text) == IPv4Network(expected)


def test_already_validated_network_object_is_accepted():
    assert validate_network(IPv4Network("192.168.1.0/24")) == IPv4Network("192.168.1.0/24")


@pytest.mark.parametrize("value, message", [
    ("8.8.8.0/24", "Only private networks"),             # public
    ("1.1.1.1", "Only private networks"),                # public single host
    ("172.32.0.0/24", "Only private networks"),          # just outside 172.16.0.0/12
    ("100.64.0.0/24", "Only private networks"),          # carrier-grade NAT, not RFC 1918
    ("192.168.0.0/16", "too large"),                     # /16
    ("10.0.0.0/23", "too large"),                        # one bit wider than /24
    ("10.0.0.0/8", "too large"),
    ("127.0.0.0/24", "Loopback"),
    ("169.254.1.0/24", "Link-local"),
    ("fd00::/64", "IPv4"),                               # IPv6 private
    ("::1", "IPv4"),
    ("192.168.1.5/24", "host bits set. Did you mean 192.168.1.0/24"),
    ("192.168.1.0/33", "not a valid network"),
    ("192.168.1.256/24", "not a valid network"),
    ("192.168.1.1-50", "not a valid network"),           # nmap range syntax
    ("192.168.1.0/24 -sS", "not a valid network"),       # smuggled nmap option
    ("--script=vuln", "not a valid network"),
    ("router.local", "not a valid network"),
    (" 192.168.1.0/24", "Enter a network"),              # surrounding whitespace
    ("", "Enter a network"),
    (3232235776, "Enter a network"),                     # int would silently mean 192.168.1.0
    (None, "Enter a network"),
])
def test_rejected_networks(value, message):
    with pytest.raises(InvalidNetworkError, match=message):
        validate_network(value)


def ip(index, alias, address, prefix=24, state="Preferred"):
    return {"InterfaceIndex": index, "InterfaceAlias": alias, "IPAddress": address,
            "PrefixLength": prefix, "AddressState": state}


def adapter(index, name, description, status="Up"):
    return {"ifIndex": index, "Name": name, "InterfaceDescription": description, "Status": status}


IP_ROWS = [
    ip(1, "Loopback Pseudo-Interface 1", "127.0.0.1", 8),
    ip(2, "Wi-Fi", "192.168.1.50"),
    ip(3, "Ethernet 2", "192.168.56.1"),
    ip(4, "NordLynx", "10.5.0.2", 32),
    ip(5, "Ethernet", "192.168.0.10"),
    ip(6, "Local Area Connection", "169.254.10.20", 16),
    ip(7, "Cellular", "100.64.1.2", 10),
    ip(8, "Office LAN", "10.1.2.3", 22),
    ip(9, "Broken", "not-an-ip"),
]
ADAPTERS = [
    adapter(2, "Wi-Fi", "Intel(R) Wi-Fi 6 AX201 160MHz"),
    adapter(3, "Ethernet 2", "VirtualBox Host-Only Ethernet Adapter"),
    adapter(4, "NordLynx", "NordLynx Tunnel"),
    adapter(5, "Ethernet", "Realtek PCIe GbE Family Controller", status="Disconnected"),
    adapter(6, "Local Area Connection", "Realtek USB GbE"),
    adapter(7, "Cellular", "Generic Mobile Broadband Adapter"),
    adapter(8, "Office LAN", "Intel(R) Ethernet Connection I219-V"),
]


def test_classify_never_offers_loopback_vpn_virtual_or_disconnected_adapters():
    rows = {r.alias: r for r in subnet.classify(IP_ROWS, ADAPTERS)}

    assert sorted(a for a, r in rows.items() if r.candidate) == ["Office LAN", "Wi-Fi"]
    assert rows["Loopback Pseudo-Interface 1"].reason == "loopback"
    assert rows["Ethernet 2"].reason == "virtual, VPN, or bridge adapter"
    assert rows["NordLynx"].reason == "virtual, VPN, or bridge adapter"
    assert rows["Ethernet"].reason == "adapter not connected"
    assert rows["Local Area Connection"].reason.startswith("link-local")
    assert rows["Cellular"].reason == "not a private (RFC 1918) address"
    assert "Broken" not in rows  # malformed address skipped


def test_candidates_are_suggestions_narrowed_to_24():
    interfaces = subnet.classify(IP_ROWS, ADAPTERS)
    assert subnet.candidate_networks(interfaces) == [
        IPv4Network("192.168.1.0/24"),
        IPv4Network("10.1.2.0/24"),  # /22 adapter suggests only the /24 around its own IP
    ]


def test_select_network_requires_a_connected_candidate_adapter():
    interfaces = subnet.classify(IP_ROWS, ADAPTERS)
    assert subnet.select_network("192.168.1.0/24", interfaces) == IPv4Network("192.168.1.0/24")
    assert subnet.select_network("10.1.1.0/24", interfaces) == IPv4Network("10.1.1.0/24")  # inside the /22
    with pytest.raises(InvalidNetworkError, match="not on a connected"):
        subnet.select_network("192.168.56.0/24", interfaces)  # VirtualBox adapter
    with pytest.raises(InvalidNetworkError, match="not on a connected"):
        subnet.select_network("192.168.0.0/24", interfaces)  # disconnected adapter
    with pytest.raises(InvalidNetworkError, match="too large"):
        subnet.select_network("10.1.0.0/22", interfaces)


def test_detect_interfaces_reports_failure(monkeypatch):
    class Failed:
        returncode = 1
        stdout = ""

    monkeypatch.setattr(subnet.subprocess, "run", lambda *a, **k: Failed())
    with pytest.raises(subnet.InterfaceDetectionError):
        subnet.detect_interfaces()
