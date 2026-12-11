"""Fixed, reviewed discovery profiles. Users pick a profile by name; they never supply Nmap arguments.

Every profile is host discovery only (-sn = "ping scan", no port scan).
On a local network run as Administrator, Nmap discovers hosts with ARP and reports MAC addresses.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class DiscoveryProfile:
    name: str
    description: str
    nmap_args: tuple[str, ...]  # A tuple, so it cannot be changed at runtime


PROFILES = {
    "quick": DiscoveryProfile(
        name="quick",
        description="Fast host discovery without hostname lookups.",
        nmap_args=("-sn", "-n", "-T4"),  # -n: skip reverse DNS
    ),
    "standard": DiscoveryProfile(
        name="standard",
        description="Host discovery with reverse-DNS hostnames, normal timing.",
        nmap_args=("-sn", "-T3"),
    ),
}


def get_profile(name: str) -> DiscoveryProfile:
    """Look up a profile by exact name. Unknown names are refused, never passed to Nmap."""
    profile = PROFILES.get(name) if isinstance(name, str) else None
    if profile is None:
        raise ValueError(f"Unknown scan profile. Choose one of: {', '.join(PROFILES)}.")
    return profile
