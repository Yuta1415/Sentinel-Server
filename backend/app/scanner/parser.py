"""Turn Nmap XML output into Device objects.

The XML, hostnames and vendor names are untrusted: they can come from any device on the network
(reverse DNS answers are controlled by whoever runs the DNS server).
"""

import ipaddress
import logging
import re

from defusedxml import DefusedXmlException
from defusedxml import ElementTree as SafeET

from app.scanner.models import Device, FoundPort

logger = logging.getLogger(__name__)

MAX_HOSTNAME_LENGTH = 253  # Longest valid DNS name
MAX_VENDOR_LENGTH = 100
_MAC_PATTERN = re.compile(r"[0-9A-Fa-f]{2}([:-])[0-9A-Fa-f]{2}(\1[0-9A-Fa-f]{2}){4}|[0-9A-Fa-f]{12}")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")


class NmapXMLError(ValueError):
    """Raised when the XML is malformed, unsafe (entities/DTD), or not Nmap output."""


def normalize_mac(value) -> str | None:
    """Return "AA:BB:CC:DD:EE:FF", or None if the value is not a usable device MAC.

    Accepts colon, dash or no separators. Rejects all-zero and multicast/broadcast MACs,
    because those never identify a single device.
    """
    if not isinstance(value, str) or not _MAC_PATTERN.fullmatch(value):
        return None
    digits = re.sub(r"[:-]", "", value).upper()
    first_octet = int(digits[:2], 16)
    if digits == "000000000000" or first_octet & 0x01:  # bit 0 set = multicast (includes broadcast)
        return None
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def is_locally_administered(mac: str) -> bool:
    """True if the MAC is locally administered (bit 1 of the first octet), as used by the
    randomized/private Wi-Fi addresses of modern phones and laptops. Normal, not suspicious."""
    return bool(int(mac[:2], 16) & 0x02)


def clean_text(value, max_length: int) -> str | None:
    """Strip control characters, trim, and cap length. Returns None for empty/missing values."""
    if not isinstance(value, str):
        return None
    cleaned = _CONTROL_CHARS.sub("", value).strip()[:max_length]
    return cleaned or None


def parse_nmap_xml(xml_text: str) -> list[Device]:
    """Parse `nmap -sn -oX -` output. Returns one Device per host that is up with a valid IPv4."""
    try:
        root = SafeET.fromstring(xml_text)
    except (SafeET.ParseError, DefusedXmlException, TypeError) as exc:
        raise NmapXMLError("Nmap output is not valid XML.") from exc
    if root.tag != "nmaprun":
        raise NmapXMLError("XML is not Nmap output.")

    devices = []
    for host in root.iter("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue

        ip = mac_value = vendor = None
        for address in host.findall("address"):
            if address.get("addrtype") == "ipv4":
                try:
                    ip = ipaddress.IPv4Address(address.get("addr", ""))
                except ValueError:
                    ip = None
            elif address.get("addrtype") == "mac":
                mac_value = address.get("addr")
                vendor = address.get("vendor")
        if ip is None:
            logger.warning("Skipped a host with a missing or malformed IPv4 address")
            continue

        mac = normalize_mac(mac_value)
        randomized = is_locally_administered(mac) if mac else None
        hostname_el = host.find("hostnames/hostname")
        devices.append(Device(
            ip=ip,
            mac=mac,
            # A randomized MAC carries no real manufacturer prefix, so never report a vendor for it.
            vendor=clean_text(vendor, MAX_VENDOR_LENGTH) if mac and not randomized else None,
            hostname=clean_text(hostname_el.get("name") if hostname_el is not None else None,
                                MAX_HOSTNAME_LENGTH),
            mac_randomized=randomized,
        ))
    return devices


MAX_SERVICE_LENGTH = 50


def parse_open_ports(xml_text: str, ip) -> list[FoundPort]:
    """Parse port discovery output (`nmap -sT ... -oX -`). Returns the open TCP ports of host `ip` only,
    sorted by port. Closed and filtered ports, other protocols and other hosts are ignored."""
    try:
        root = SafeET.fromstring(xml_text)
    except (SafeET.ParseError, DefusedXmlException, TypeError) as exc:
        raise NmapXMLError("Nmap output is not valid XML.") from exc
    if root.tag != "nmaprun":
        raise NmapXMLError("XML is not Nmap output.")

    target = str(ipaddress.IPv4Address(str(ip)))
    found = {}
    for host in root.iter("host"):
        addresses = {a.get("addr") for a in host.findall("address") if a.get("addrtype") == "ipv4"}
        if target not in addresses:
            continue
        for port in host.iter("port"):
            state = port.find("state")
            if port.get("protocol") != "tcp" or state is None or state.get("state") != "open":
                continue
            try:
                number = int(port.get("portid", ""))
            except ValueError:
                continue
            if not 1 <= number <= 65535:
                continue
            service = port.find("service")
            found[number] = FoundPort(number, clean_text(service.get("name") if service is not None else None,
                                                         MAX_SERVICE_LENGTH))
    return [found[p] for p in sorted(found)]
