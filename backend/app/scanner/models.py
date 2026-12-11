"""Plain scanner-layer data types.

Independent of the database layer: SQLModel tables are defined later in app/database/.
"""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network


@dataclass(frozen=True)
class Device:
    """One host seen in one scan. An IP is an observation, not an identity."""

    ip: IPv4Address
    mac: str | None  # "AA:BB:CC:DD:EE:FF", or None when Nmap did not report a usable MAC
    vendor: str | None  # Never filled for randomized MACs
    hostname: str | None
    # True = locally administered (randomized/private) MAC, False = globally unique MAC,
    # None = no MAC, so we cannot tell.
    mac_randomized: bool | None


@dataclass(frozen=True)
class NetworkInterface:
    """One IPv4 address on one adapter of this PC, with our verdict on it."""

    alias: str
    ip: IPv4Address
    network: IPv4Network
    candidate: bool  # True only if it could be the home network
    reason: str


@dataclass(frozen=True)
class FoundPort:
    """An open TCP port found by optional port discovery. `service` is Nmap's guess from its port
    table (no probing of the service itself); untrusted text."""

    port: int
    service: str | None
