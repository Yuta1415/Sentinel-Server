"""Checks that check_env.classify never offers loopback, VPN, VirtualBox, or disconnected adapters."""

import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_env.py"
spec = importlib.util.spec_from_file_location("check_env", SCRIPT)
check_env = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_env)


def ip(index, alias, address, prefix=24, state="Preferred"):
    return {"InterfaceIndex": index, "InterfaceAlias": alias, "IPAddress": address,
            "PrefixLength": prefix, "AddressState": state}


def adapter(index, name, description, status="Up"):
    return {"ifIndex": index, "Name": name, "InterfaceDescription": description, "Status": status}


def test_only_connected_physical_private_adapter_is_candidate():
    ip_rows = [
        ip(1, "Loopback Pseudo-Interface 1", "127.0.0.1", 8),
        ip(2, "Wi-Fi", "192.168.1.50"),
        ip(3, "Ethernet 2", "192.168.56.1"),
        ip(4, "NordLynx", "10.5.0.2", 32),
        ip(5, "Ethernet", "192.168.0.10"),
        ip(6, "Local Area Connection", "169.254.10.20", 16),
        ip(7, "Cellular", "100.64.1.2", 10),
    ]
    adapters = [
        adapter(2, "Wi-Fi", "Intel(R) Wi-Fi 6 AX201 160MHz"),
        adapter(3, "Ethernet 2", "VirtualBox Host-Only Ethernet Adapter"),
        adapter(4, "NordLynx", "NordLynx Tunnel"),
        adapter(5, "Ethernet", "Realtek PCIe GbE Family Controller", status="Disconnected"),
        adapter(6, "Local Area Connection", "Realtek USB GbE"),
        adapter(7, "Cellular", "Generic Mobile Broadband Adapter"),
    ]

    rows = {r["alias"]: r for r in check_env.classify(ip_rows, adapters)}

    assert [a for a, r in rows.items() if r["candidate"]] == ["Wi-Fi"]
    assert rows["Wi-Fi"]["network"] == "192.168.1.0/24"
    assert rows["Loopback Pseudo-Interface 1"]["reason"] == "loopback"
    assert rows["Ethernet 2"]["reason"] == "virtual, VPN, or bridge adapter"
    assert rows["NordLynx"]["reason"] == "virtual, VPN, or bridge adapter"
    assert rows["Ethernet"]["reason"] == "adapter not connected"
    assert rows["Local Area Connection"]["reason"].startswith("link-local")
    assert rows["Cellular"]["reason"] == "not a private (RFC 1918) address"
