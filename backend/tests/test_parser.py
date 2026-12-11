from ipaddress import IPv4Address
from pathlib import Path

import pytest

from app.scanner.parser import (
    NmapXMLError,
    clean_text,
    is_locally_administered,
    normalize_mac,
    parse_nmap_xml,
)

FIXTURE = Path(__file__).parent / "fixtures" / "nmap_discovery.xml"


@pytest.fixture
def devices():
    return {str(d.ip): d for d in parse_nmap_xml(FIXTURE.read_text(encoding="utf-8"))}


def test_fixture_yields_four_up_hosts(devices):
    assert sorted(devices) == ["192.168.50.1", "192.168.50.10", "192.168.50.23", "192.168.50.40"]


def test_missing_mac_keeps_uncertainty(devices):
    d = devices["192.168.50.10"]
    assert d.mac is None and d.vendor is None and d.mac_randomized is None


def test_normal_mac_is_normalized_and_keeps_vendor(devices):
    d = devices["192.168.50.1"]
    assert d.mac == "00:1A:2B:3C:4D:5E"
    assert d.vendor == "Example Networks Inc."
    assert d.mac_randomized is False


def test_randomized_mac_is_flagged_and_vendor_dropped(devices):
    d = devices["192.168.50.23"]
    assert d.mac == "DA:A1:19:00:00:01"
    assert d.mac_randomized is True
    assert d.vendor is None


def test_hostname(devices):
    assert devices["192.168.50.40"].hostname == "printer.home.example"
    assert devices["192.168.50.40"].ip == IPv4Address("192.168.50.40")


@pytest.mark.parametrize("raw, expected", [
    ("aa:bb:cc:dd:ee:f0", "AA:BB:CC:DD:EE:F0"),
    ("AA-BB-CC-DD-EE-F0", "AA:BB:CC:DD:EE:F0"),
    ("aabbccddeef0", "AA:BB:CC:DD:EE:F0"),
    ("AA:BB-CC:DD:EE:F0", None),   # mixed separators
    ("AA:BB:CC:DD:EE", None),      # too short
    ("GG:BB:CC:DD:EE:F0", None),   # not hex
    ("00:00:00:00:00:00", None),   # all zero
    ("FF:FF:FF:FF:FF:FF", None),   # broadcast
    ("01:00:5E:00:00:01", None),   # multicast
    ("", None),
    (None, None),
])
def test_normalize_mac(raw, expected):
    assert normalize_mac(raw) == expected


@pytest.mark.parametrize("mac, expected", [
    ("00:1A:2B:3C:4D:5E", False),  # 0x00
    ("3C:22:FB:00:00:40", False),  # 0x3C = 0011 1100
    ("DA:A1:19:00:00:01", True),   # 0xDA = 1101 1010
    ("02:00:00:00:00:01", True),
    ("F6:00:00:00:00:01", True),
])
def test_locally_administered_bit(mac, expected):
    assert is_locally_administered(mac) is expected


def test_untrusted_text_is_cleaned_and_capped():
    assert clean_text("evil\x00\x1b[31mname\n", 100) == "evil[31mname"
    assert clean_text("x" * 500, 253) == "x" * 253
    assert clean_text("   ", 10) is None
    assert clean_text(None, 10) is None


@pytest.mark.parametrize("bad", [
    "",
    "<nmaprun><host>",                       # truncated
    "not xml at all",
    "<other/>",                              # valid XML, not Nmap
])
def test_invalid_xml(bad):
    with pytest.raises(NmapXMLError):
        parse_nmap_xml(bad)


def test_entity_expansion_is_refused():
    attack = ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]>'
              '<nmaprun><host><hostnames><hostname name="&a;"/></hostnames></host></nmaprun>')
    with pytest.raises(NmapXMLError):
        parse_nmap_xml(attack)


def test_malformed_ip_host_is_skipped():
    xml = """<nmaprun>
      <host><status state="up"/><address addr="999.1.1.1" addrtype="ipv4"/></host>
      <host><status state="up"/><address addr="192.168.50.2" addrtype="ipv4"/></host>
    </nmaprun>"""
    assert [str(d.ip) for d in parse_nmap_xml(xml)] == ["192.168.50.2"]


# ---------------------------------------------------------------- port discovery output

def test_parse_open_ports_keeps_only_open_tcp_ports_of_the_target():
    from app.scanner.models import FoundPort
    from app.scanner.parser import parse_open_ports

    xml = (Path(__file__).parent / "fixtures" / "nmap_ports.xml").read_text(encoding="utf-8")
    ports = parse_open_ports(xml, "192.168.50.10")
    # closed, filtered, UDP, out-of-range and the other host's port 23 are all ignored; sorted by port
    assert [p.port for p in ports] == [22, 443, 9100]
    assert ports[1] == FoundPort(443, "https")
    assert ports[0].service == "sshx"  # control characters stripped (untrusted text)
    assert ports[2].service is None
    assert parse_open_ports(xml, "192.168.50.11") == []


def test_parse_open_ports_rejects_non_nmap_xml():
    from app.scanner.parser import NmapXMLError, parse_open_ports

    with pytest.raises(NmapXMLError):
        parse_open_ports("<html/>", "192.168.50.10")
