""""Sites visited": which sites each device looked up, read from your own AdGuard Home DNS server.

How it works: devices ask a DNS server for a site's address before visiting it. If AdGuard Home is that DNS
server, its query log knows "device X looked up name Y at time Z". This module reads that log (read-only,
GET /control/querylog with basic auth) when the page is opened and counts names per device.
Nothing is stored in Sentinel's database: the log stays in AdGuard Home with its own retention setting.

What it cannot show: pages, searches, messages or anything inside HTTPS. Only site names. Apps also look up
names in the background (updates, ads, telemetry), so counts are "lookups", not "visits".
The log is untrusted input: every field is type-checked and length-limited, and shown as plain text.
"""

import base64
import http.client
import json
import ssl
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

QUERY_LOG_LIMIT = 5000  # newest entries read per page load
MAX_RESPONSE_BYTES = 30 * 1024 * 1024
TIMEOUT_SECONDS = 10
TOP_SITES = 15
MAX_NAME_LENGTH = 253  # longest valid DNS name

# Lookups that are not sites someone visits.
IGNORED_SUFFIXES = (".arpa", ".local", ".lan", ".home", ".internal")


class DnsInsightsError(Exception):
    """Reading the query log failed. The message is safe to show in the UI."""


@dataclass
class SiteCount:
    site: str
    count: int
    last_seen: datetime | None


@dataclass
class ClientSummary:
    client_ip: str
    client_name: str  # AdGuard Home's name for the client; may be empty
    queries: int = 0
    sites: Counter = field(default_factory=Counter)
    last_seen: dict = field(default_factory=dict)  # site -> newest time


def site_of(name: object) -> str | None:
    """'www.youtube.com.' -> 'youtube.com'. None for anything that is not a public site name."""
    if not isinstance(name, str) or not 0 < len(name) <= MAX_NAME_LENGTH:
        return None
    name = name.strip().rstrip(".").lower()
    labels = name.split(".")
    if len(labels) < 2 or name.endswith(IGNORED_SUFFIXES) or not all(
            label and all(c.isalnum() or c in "-_" for c in label) for label in labels):
        return None
    # ponytail: last two labels plus common "co.uk"-style suffixes; use the Public Suffix List if names look wrong
    if len(labels[-1]) == 2 and labels[-2] in ("co", "com", "net", "org", "gov", "edu", "ac") and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _time(value: object) -> datetime | None:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed.astimezone(UTC) if parsed.tzinfo else None


def summarize(log: object) -> tuple[datetime | None, int, list[ClientSummary]]:
    """(oldest entry time, entries read, clients sorted by lookups) from a /control/querylog response."""
    if not isinstance(log, dict) or not isinstance(log.get("data"), list):
        raise DnsInsightsError("AdGuard Home sent an unexpected answer.")
    clients: dict[str, ClientSummary] = {}
    oldest = None
    for item in log["data"]:
        if not isinstance(item, dict):
            continue
        client = item.get("client")
        question = item.get("question")
        if not isinstance(client, str) or len(client) > 45 or not isinstance(question, dict):
            continue
        site = site_of(question.get("name"))
        if site is None:
            continue
        when = _time(item.get("time"))
        if when and (oldest is None or when < oldest):
            oldest = when
        info = item.get("client_info")
        name = info.get("name") if isinstance(info, dict) else ""
        summary = clients.setdefault(client, ClientSummary(client, name[:100] if isinstance(name, str) else ""))
        summary.queries += 1
        summary.sites[site] += 1
        if when and (site not in summary.last_seen or when > summary.last_seen[site]):
            summary.last_seen[site] = when
    ordered = sorted(clients.values(), key=lambda c: c.queries, reverse=True)
    return oldest, len(log["data"]), ordered


def top_sites(summary: ClientSummary, limit: int = TOP_SITES) -> list[SiteCount]:
    return [SiteCount(site, count, summary.last_seen.get(site)) for site, count in summary.sites.most_common(limit)]


def fetch_query_log(base_url: str, username: str, password: str) -> object:
    """GET /control/querylog from AdGuard Home. base_url was validated by config.check_adguard_url."""
    parts = urlsplit(base_url)
    if parts.scheme == "https":
        # AdGuard Home on a home network usually has a self-signed certificate. The address is already
        # restricted to this PC or a private address.
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=TIMEOUT_SECONDS, context=context)
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=TIMEOUT_SECONDS)
    token = base64.b64encode(f"{username}:{password}".encode()).decode()
    try:
        conn.request("GET", f"/control/querylog?limit={QUERY_LOG_LIMIT}",
                     headers={"Authorization": f"Basic {token}", "Accept": "application/json"})
        response = conn.getresponse()
        if response.status in (401, 403):
            raise DnsInsightsError("AdGuard Home refused the login. Check ADGUARD_USERNAME and ADGUARD_PASSWORD.")
        if response.status != 200:
            raise DnsInsightsError(f"AdGuard Home answered with HTTP {response.status}.")
        body = response.read(MAX_RESPONSE_BYTES + 1)
    except (OSError, http.client.HTTPException):
        raise DnsInsightsError("Could not reach AdGuard Home at ADGUARD_URL. Is it running?") from None
    finally:
        conn.close()
    if len(body) > MAX_RESPONSE_BYTES:
        raise DnsInsightsError("AdGuard Home's answer is too large.")
    try:
        return json.loads(body)
    except ValueError:
        raise DnsInsightsError("AdGuard Home sent an unexpected answer.") from None


def mock_query_log(now: datetime | None = None) -> dict:
    """Demo mode: a synthetic query log for the demo devices. Only reserved .example names."""
    now = now or datetime.now(UTC)
    plan = {
        "192.168.77.10": [("video.example", 40), ("www.school.example", 18), ("cdn.games.example", 9)],
        "192.168.77.20": [("news.example", 22), ("mail.example", 12), ("shop.example", 5)],
        "192.168.77.50": [("updates.printer.example", 4)],
    }
    data = []
    for client, sites in plan.items():
        for name, count in sites:
            for i in range(count):
                data.append({"client": client, "client_info": {"name": ""},
                             "question": {"name": name, "type": "A", "class": "IN"},
                             "time": (now - timedelta(minutes=7 * i)).isoformat()})
    return {"data": data, "oldest": ""}
