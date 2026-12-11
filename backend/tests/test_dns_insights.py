""""Sites visited": settings validation, the AdGuard Home client (against a fake AdGuard Home on 127.0.0.1),
summarizing untrusted log data, and the API. Synthetic data only."""

import base64
import http.server
import json
import threading
from ipaddress import IPv4Address, IPv4Network

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session
from tests_helpers import found, settings_for_tests

from app.config import ConfigError, check_adguard_url, load_settings
from app.database.models import User
from app.factory import create_app
from app.scanner.models import NetworkInterface
from app.services import dns_insights, scan_manager
from app.services.auth import hash_password

BASE = "http://127.0.0.1:8000"
ORIGIN = {"Origin": BASE}
PASSWORD = "correct horse battery"  # synthetic
WIFI = NetworkInterface(alias="Wi-Fi", ip=IPv4Address("192.168.50.4"),
                        network=IPv4Network("192.168.50.0/24"), candidate=True, reason="possible home network")


def entry(client, name, time="2026-12-01T10:00:00.123456789+03:00", client_name=""):
    return {"client": client, "client_info": {"name": client_name}, "time": time,
            "question": {"name": name, "type": "A", "class": "IN"}}


LOG = {"oldest": "", "data": [
    entry("192.168.50.10", "www.video.example", "2026-12-01T10:00:00+00:00"),
    entry("192.168.50.10", "cdn.video.example.", "2026-12-01T11:00:00+00:00"),
    entry("192.168.50.10", "school.example"),
    entry("192.168.50.10", "10.50.168.192.in-addr.arpa"),  # reverse lookup: ignored
    entry("192.168.50.10", "printer.local"),                # local name: ignored
    entry("192.168.50.10", "<script>alert(1)</script>.example"),  # not a DNS name: ignored
    entry("192.168.50.99", "news.bbc.co.uk", client_name="Tablet"),
    "garbage", {"client": 5, "question": {"name": "x.example"}}, {"client": "1.2.3.4"},
]}


# ---- settings ----

@pytest.mark.parametrize("url, expected", [
    ("http://127.0.0.1:3000", "http://127.0.0.1:3000"), ("https://192.168.1.5:8443/", "https://192.168.1.5:8443"),
    ("http://10.0.0.2", "http://10.0.0.2"),
])
def test_valid_adguard_urls(url, expected):
    assert check_adguard_url(url) == expected


@pytest.mark.parametrize("url", [
    "http://8.8.8.8:3000", "http://adguard.example:3000", "ftp://127.0.0.1", "http://127.0.0.1:3000/control",
    "http://user:pw@127.0.0.1:3000", "http://127.0.0.1:3000?x=1", "127.0.0.1:3000", "http://[::1]:3000",
    "http://127.0.0.1:99999",
])
def test_unsafe_adguard_urls_are_refused(url):
    with pytest.raises(ConfigError):
        check_adguard_url(url)


def test_password_is_not_in_settings_repr():
    settings = load_settings({"SESSION_SECRET": "k9#Lm2$Qx7!Rt4&Wz8*Yp3@Hn6^Bv5%Jc1", "ADGUARD_URL": "http://127.0.0.1:3000",
                              "ADGUARD_USERNAME": "admin", "ADGUARD_PASSWORD": "synthetic-pass-123"}, env_file=None)
    assert settings.dns_insights_enabled and "synthetic-pass-123" not in repr(settings)
    assert not load_settings({"SESSION_SECRET": "k9#Lm2$Qx7!Rt4&Wz8*Yp3@Hn6^Bv5%Jc1"}, env_file=None).dns_insights_enabled


# ---- summarizing ----

@pytest.mark.parametrize("name, site", [
    ("www.YouTube.com.", "youtube.com"), ("a.b.c.example", "c.example"), ("news.bbc.co.uk", "bbc.co.uk"),
    ("localhost", None), ("x.in-addr.arpa", None), ("nas.lan", None), ("", None), (None, None), (5, None),
    ("bad name.example", None), ("a..example", None), ("x" * 300 + ".example", None),
])
def test_site_of(name, site):
    assert dns_insights.site_of(name) == site


def test_summarize_counts_sites_per_client_and_skips_bad_entries():
    oldest, entries, clients = dns_insights.summarize(LOG)
    assert entries == len(LOG["data"])
    assert [c.client_ip for c in clients] == ["192.168.50.10", "192.168.50.99"]
    top = dns_insights.top_sites(clients[0])
    assert [(s.site, s.count) for s in top] == [("video.example", 2), ("school.example", 1)]
    assert top[0].last_seen.isoformat() == "2026-12-01T11:00:00+00:00"
    assert clients[1].client_name == "Tablet" and clients[1].sites == {"bbc.co.uk": 1}
    assert oldest.isoformat() == "2026-12-01T07:00:00.123456+00:00"


@pytest.mark.parametrize("bad", [None, [], {"data": "x"}, "text"])
def test_summarize_refuses_unexpected_answers(bad):
    with pytest.raises(dns_insights.DnsInsightsError):
        dns_insights.summarize(bad)


# ---- AdGuard Home client, against a fake server on 127.0.0.1 ----

@pytest.fixture
def fake_adguard():
    """Answers GET /control/querylog like AdGuard Home, with basic auth admin / synthetic-pass."""
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            good = "Basic " + base64.b64encode(b"admin:synthetic-pass").decode()
            if self.headers.get("Authorization") != good:
                self.send_response(401)
                self.end_headers()
                return
            body = json.dumps(LOG).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", seen
    server.shutdown()
    server.server_close()


def test_fetch_reads_query_log_with_basic_auth(fake_adguard):
    url, seen = fake_adguard
    assert dns_insights.fetch_query_log(url, "admin", "synthetic-pass") == LOG
    assert seen == [f"/control/querylog?limit={dns_insights.QUERY_LOG_LIMIT}"]


def test_fetch_wrong_password_gives_safe_message(fake_adguard):
    url, _seen = fake_adguard
    with pytest.raises(dns_insights.DnsInsightsError, match="refused the login") as exc:
        dns_insights.fetch_query_log(url, "admin", "wrong-pass")
    assert "wrong-pass" not in str(exc.value)


def test_fetch_unreachable():
    with pytest.raises(dns_insights.DnsInsightsError, match="Could not reach"):
        dns_insights.fetch_query_log("http://127.0.0.1:1", "a", "b")


# ---- API ----

def make_client(db_path, monkeypatch, **settings):
    monkeypatch.setattr(scan_manager, "detect_interfaces", lambda: [WIFI])
    monkeypatch.setattr(scan_manager, "run_discovery", lambda network, timeout, profile: [
        found("192.168.50.10", "00:1A:2B:3C:4D:10")])
    app = create_app(settings_for_tests(scan_cooldown_seconds=0, **settings), db_path=db_path, log_file=None)
    with Session(app.state.engine) as s:
        s.add(User(username="admin", password_hash=hash_password(PASSWORD)))
        s.commit()
    client = TestClient(app, base_url=BASE)
    client.__enter__()
    token = client.post("/api/auth/login", json={"username": "admin", "password": PASSWORD},
                        headers=ORIGIN).json()["csrf_token"]
    return app, client, {"X-CSRF-Token": token, **ORIGIN}


def test_off_by_default(db_path, monkeypatch):
    _app, client, _csrf = make_client(db_path, monkeypatch)
    try:
        assert client.get("/api/health").json()["dns_insights"] is False
        assert client.get("/api/dns-insights").status_code == 404
    finally:
        client.__exit__(None, None, None)


def test_sites_per_device(db_path, monkeypatch, fake_adguard):
    url, _seen = fake_adguard
    app, client, csrf = make_client(db_path, monkeypatch, adguard_url=url, adguard_username="admin",
                                    adguard_password="synthetic-pass")
    try:
        client.post("/api/scans", json={"network": "192.168.50.0/24", "profile": "quick"}, headers=csrf)
        app.state.scan_manager.wait(5)
        device_id = client.get("/api/devices").json()[0]["id"]
        client.post("/api/auth/logout", headers=csrf)
        assert client.get("/api/dns-insights").status_code == 401  # login required
        csrf = make_login(client)
        body = client.get("/api/dns-insights").json()
        assert body["source"] == "AdGuard Home" and body["entries"] == len(LOG["data"])
        first, second = body["clients"]
        assert first["device_id"] == device_id and first["queries"] == 3
        assert [s["site"] for s in first["sites"]] == ["video.example", "school.example"]
        assert second["device_id"] is None and second["client_name"] == "Tablet"
        assert "synthetic-pass" not in json.dumps(body)
    finally:
        client.__exit__(None, None, None)


def make_login(client):
    return {"X-CSRF-Token": client.post("/api/auth/login", json={"username": "admin", "password": PASSWORD},
                                        headers=ORIGIN).json()["csrf_token"], **ORIGIN}


def test_adguard_down_gives_502_with_safe_message(db_path, monkeypatch):
    _app, client, _csrf = make_client(db_path, monkeypatch, adguard_url="http://127.0.0.1:1",
                                      adguard_username="a", adguard_password="synthetic-pass")
    try:
        response = client.get("/api/dns-insights")
        assert response.status_code == 502 and "Could not reach AdGuard Home" in response.json()["detail"]
    finally:
        client.__exit__(None, None, None)


def test_demo_mode_uses_synthetic_log_without_network(db_path, monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("demo mode must not contact AdGuard Home")

    monkeypatch.setattr(dns_insights, "fetch_query_log", refuse)
    _app, client, _csrf = make_client(db_path, monkeypatch, mock_mode=True)
    try:
        body = client.get("/api/dns-insights").json()
        assert body["source"] == "demo"
        assert all(s["site"].endswith(".example") for c in body["clients"] for s in c["sites"])
    finally:
        client.__exit__(None, None, None)
