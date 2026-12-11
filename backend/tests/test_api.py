"""API tests. The scanner is always faked: no Nmap, no PowerShell, no network traffic.
Each test gets a fresh temporary database built by the real migrations."""

import threading
from datetime import timedelta
from ipaddress import IPv4Address, IPv4Network

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select
from tests_helpers import found, settings_for_tests

from app.database.engine import utcnow
from app.database.models import Device, Event, Scan, ScanStatus, User, UserSession
from app.factory import create_app
from app.scanner.models import NetworkInterface
from app.scanner.runner import ScanError
from app.services import scan_manager
from app.services.auth import SESSION_COOKIE, hash_password
from app.services.scan_manager import INTERRUPTED, UNEXPECTED

BASE = "http://127.0.0.1:8000"
ORIGIN = {"Origin": BASE}
PASSWORD = "correct horse battery"  # synthetic test password
WIFI = NetworkInterface(alias="Wi-Fi", ip=IPv4Address("192.168.50.4"),
                        network=IPv4Network("192.168.50.0/24"), candidate=True, reason="possible home network")


@pytest.fixture
def fake_scanner(monkeypatch):
    """Fake adapter list and fake Nmap. Set `result` to a list of devices, an exception, or a
    threading.Event to block on (to simulate a long scan)."""
    state = {"result": [found("192.168.50.1", "00:1A:2B:3C:4D:5E")], "block": None, "calls": 0}

    def fake_run(network, timeout_seconds, profile):
        state["calls"] += 1
        if state["block"] is not None:
            state["block"].wait(5)
        if isinstance(state["result"], Exception):
            raise state["result"]
        return state["result"]

    monkeypatch.setattr(scan_manager, "detect_interfaces", lambda: [WIFI])
    monkeypatch.setattr(scan_manager, "run_discovery", fake_run)
    return state


@pytest.fixture
def app(db_path, fake_scanner):
    return create_app(settings_for_tests(), db_path=db_path, log_file=None)


@pytest.fixture
def client(app):
    with TestClient(app, base_url=BASE) as c:
        yield c


@pytest.fixture
def user(app):
    with Session(app.state.engine) as s:
        u = User(username="admin", password_hash=hash_password(PASSWORD))
        s.add(u)
        s.commit()
        s.refresh(u)
        return u


def login(client, username="admin", password=PASSWORD):
    return client.post("/api/auth/login", json={"username": username, "password": password}, headers=ORIGIN)


@pytest.fixture
def csrf(client, user):
    response = login(client)
    assert response.status_code == 200
    return {"X-CSRF-Token": response.json()["csrf_token"], **ORIGIN}


def wait_for_scan(app):
    app.state.scan_manager.wait(5)


# ---------------------------------------------------------------- health, headers, hosts

def test_health_and_security_headers(client):
    response = client.get("/api/health")
    assert response.status_code == 200 and response.json() == {"status": "ok", "demo": False, "port_discovery": False,
                                                                   "dns_insights": False}
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    assert response.headers["Cache-Control"] == "no-store"
    assert "access-control-allow-origin" not in response.headers


def test_unknown_host_header_is_refused(client):
    assert client.get("/api/health", headers={"Host": "evil.example"}).status_code == 400


def test_no_api_docs_exposed_by_default(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_api_docs_when_enabled(db_path, fake_scanner):
    app = create_app(settings_for_tests(enable_api_docs=True), db_path=db_path, log_file=None)
    with TestClient(app, base_url=BASE) as client:
        docs = client.get("/docs")
        schema = client.get("/openapi.json").json()
        health = client.get("/api/health")
    assert docs.status_code == 200 and "cdn.jsdelivr.net" in docs.headers["Content-Security-Policy"]
    assert "cdn.jsdelivr.net" not in health.headers["Content-Security-Policy"]  # relaxed only on /docs
    assert "X-CSRF-Token" in str(schema["components"]["securitySchemes"])
    assert "/api/auth/register" not in schema["paths"]


# ---------------------------------------------------------------- authentication

@pytest.mark.parametrize("method, path", [
    ("get", "/api/auth/me"), ("get", "/api/devices"), ("get", "/api/devices/1"), ("get", "/api/scans"),
    ("get", "/api/scans/1"), ("get", "/api/events"), ("get", "/api/networks"),
    ("post", "/api/scans"), ("patch", "/api/devices/1"), ("post", "/api/events/1/acknowledge"),
    ("post", "/api/auth/logout"),
])
def test_unauthenticated_access_is_refused(client, method, path):
    response = getattr(client, method)(path, headers=ORIGIN, **({"json": {}} if method != "get" else {}))
    assert response.status_code == 401


def test_login_sets_secure_cookie_and_me_works(client, user):
    response = login(client)
    assert response.status_code == 200
    assert response.json()["username"] == "admin" and len(response.json()["csrf_token"]) == 64
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie and "path=/" in cookie
    assert "secure" not in cookie  # plain http on localhost; set automatically on https
    me = client.get("/api/auth/me")
    assert me.status_code == 200 and me.json()["csrf_token"] == response.json()["csrf_token"]


def test_session_token_is_stored_only_as_hash(client, app, user):
    login(client)
    token = client.cookies[SESSION_COOKIE]
    with Session(app.state.engine) as s:
        stored = s.exec(select(UserSession)).one()
    assert stored.token_hash != token and token not in stored.token_hash


@pytest.mark.parametrize("username, password", [("admin", "wrong password!"), ("nobody", PASSWORD)])
def test_bad_login(client, user, username, password):
    response = login(client, username, password)
    assert response.status_code == 401
    assert response.json()["detail"] == "Wrong username or password."
    assert SESSION_COOKIE not in client.cookies


def test_validation_errors_never_echo_the_password(client, user):
    response = client.post("/api/auth/login", headers=ORIGIN,
                           json={"username": "admin", "password": "s3cret-value", "extra": "x"})
    assert response.status_code == 422
    assert "s3cret-value" not in response.text


def test_logout_revokes_session_server_side(client, csrf):
    stolen = client.cookies[SESSION_COOKIE]
    assert client.post("/api/auth/logout", headers=csrf).status_code == 204
    assert client.get("/api/auth/me").status_code == 401
    client.cookies.set(SESSION_COOKIE, stolen)  # replaying the old cookie does not work
    assert client.get("/api/auth/me").status_code == 401


def test_expired_session_is_refused(client, app, csrf):
    with Session(app.state.engine) as s:
        row = s.exec(select(UserSession)).one()
        row.expires_at = utcnow() - timedelta(seconds=1)
        s.add(row)
        s.commit()
    assert client.get("/api/auth/me").status_code == 401


def test_login_rate_limit_five_per_minute(client, user):
    for _ in range(5):
        assert login(client, password="wrong password!").status_code == 401
    blocked = login(client)  # even the right password is refused now
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0


def test_forwarded_header_does_not_bypass_rate_limit(client, user):
    for i in range(5):
        client.post("/api/auth/login", json={"username": "admin", "password": "wrong password!"},
                    headers={**ORIGIN, "X-Forwarded-For": f"10.0.0.{i}"})
    assert login(client).status_code == 429


# ---------------------------------------------------------------- CSRF and origin

def test_state_change_without_csrf_token_is_refused(client, csrf):
    body = {"profile": "quick", "network": "192.168.50.0/24"}
    assert client.post("/api/scans", json=body, headers=ORIGIN).status_code == 403
    assert client.post("/api/scans", json=body, headers={**ORIGIN, "X-CSRF-Token": "0" * 64}).status_code == 403
    assert client.post("/api/auth/logout", headers=ORIGIN).status_code == 403


def test_cross_origin_requests_are_refused(client, csrf):
    body = {"profile": "quick", "network": "192.168.50.0/24"}
    evil = {**csrf, "Origin": "http://evil.example"}
    assert client.post("/api/scans", json=body, headers=evil).status_code == 403
    assert client.post("/api/auth/login", json={"username": "a", "password": "b"},
                       headers={"Origin": "http://evil.example"}).status_code == 403
    assert client.post("/api/scans", json=body, headers={**csrf, "Sec-Fetch-Site": "cross-site"}).status_code == 403


# ---------------------------------------------------------------- scans

def test_scan_runs_in_background_and_records_results(client, app, csrf):
    response = client.post("/api/scans", json={"profile": "quick", "network": "192.168.50.0/24"}, headers=csrf)
    assert response.status_code == 202 and response.json()["status"] == "running"
    wait_for_scan(app)

    scan = client.get(f"/api/scans/{response.json()['id']}").json()
    assert scan["status"] == "done" and scan["observations"][0]["ip"] == "192.168.50.1"
    devices = client.get("/api/devices").json()
    assert devices[0]["mac"] == "00:1A:2B:3C:4D:5E" and devices[0]["status"] == "Seen now"
    assert client.get("/api/events").json()[0]["type"] == "new_device"


def test_second_scan_while_running_gets_409(client, app, csrf, fake_scanner):
    fake_scanner["block"] = threading.Event()
    body = {"profile": "quick", "network": "192.168.50.0/24"}
    assert client.post("/api/scans", json=body, headers=csrf).status_code == 202
    assert client.post("/api/scans", json=body, headers=csrf).status_code == 409
    fake_scanner["block"].set()
    wait_for_scan(app)
    assert fake_scanner["calls"] == 1


def test_cooldown_returns_429(client, app, csrf):
    body = {"profile": "quick", "network": "192.168.50.0/24"}
    assert client.post("/api/scans", json=body, headers=csrf).status_code == 202
    wait_for_scan(app)
    response = client.post("/api/scans", json=body, headers=csrf)
    assert response.status_code == 429
    assert 0 < int(response.headers["Retry-After"]) <= 60


@pytest.mark.parametrize("body", [
    {"profile": "quick", "network": "8.8.8.0/24"},            # public
    {"profile": "quick", "network": "192.168.0.0/16"},        # too large
    {"profile": "quick", "network": "10.9.9.0/24"},           # private but not on this PC
    {"profile": "quick", "network": "192.168.50.0/24 -sS"},   # smuggled option
    {"profile": "quick", "network": "fd00::/64"},             # IPv6
])
def test_invalid_network_is_refused(client, csrf, fake_scanner, body):
    assert client.post("/api/scans", json=body, headers=csrf).status_code == 422
    assert fake_scanner["calls"] == 0


@pytest.mark.parametrize("body", [
    {"profile": "aggressive", "network": "192.168.50.0/24"},
    {"profile": "-sS -p-", "network": "192.168.50.0/24"},
    {"profile": "quick", "network": "192.168.50.0/24", "nmap_args": "-p 1-65535"},
    {"profile": "quick", "network": "192.168.50.0/24", "nmap_path": "C:\\Windows\\System32\\cmd.exe"},
    {"network": "192.168.50.0/24"},
])
def test_invalid_profile_or_extra_fields_are_refused(client, csrf, fake_scanner, body):
    assert client.post("/api/scans", json=body, headers=csrf).status_code == 422
    assert fake_scanner["calls"] == 0


@pytest.mark.parametrize("error, message", [
    (ScanError("Nmap reported an error. See the server log for details."), "Nmap reported an error"),
    (RuntimeError(r"Traceback C:\secret\path"), UNEXPECTED),
])
def test_scan_failure_is_stored_safely(client, app, csrf, fake_scanner, error, message):
    fake_scanner["result"] = error
    scan_id = client.post("/api/scans", json={"profile": "quick", "network": "192.168.50.0/24"},
                          headers=csrf).json()["id"]
    wait_for_scan(app)
    scan = client.get(f"/api/scans/{scan_id}").json()
    assert scan["status"] == "failed" and scan["error"].startswith(message)
    assert "secret" not in scan["error"] and "Traceback" not in scan["error"]


def test_stale_running_scan_is_recovered_at_startup(db_path, fake_scanner):
    app = create_app(settings_for_tests(), db_path=db_path, log_file=None)
    with Session(app.state.engine) as s:
        s.add(Scan(subnet="192.168.50.0/24", profile="quick", status=ScanStatus.running, started_at=utcnow()))
        s.commit()
    with TestClient(app, base_url=BASE), Session(app.state.engine) as s:
        scan = s.exec(select(Scan)).one()
    assert scan.status == ScanStatus.failed and scan.error == INTERRUPTED


def test_networks_lists_server_detected_candidates(client, csrf):
    assert client.get("/api/networks").json() == [{"network": "192.168.50.0/24", "interface": "Wi-Fi"}]


# ---------------------------------------------------------------- devices and events

@pytest.fixture
def device_id(app):
    now = utcnow()
    with Session(app.state.engine) as s:
        d = Device(mac="00:1A:2B:3C:4D:5E", first_seen=now, last_seen=now)
        s.add(d)
        s.commit()
        return d.id


def test_device_update_allowed_fields(client, csrf, device_id):
    response = client.patch(f"/api/devices/{device_id}", headers=csrf,
                            json={"label": "  Living room TV  ", "device_type": "tv", "is_known": True})
    assert response.status_code == 200
    body = response.json()
    assert (body["label"], body["device_type"], body["is_known"]) == ("Living room TV", "tv", True)


@pytest.mark.parametrize("body", [
    {"mac": "AA:BB:CC:DD:EE:FF"},                  # not editable
    {"is_allowed_for_port_scan": True},            # not editable
    {"first_seen": "2020-01-01T00:00:00Z"},        # not editable
    {"device_type": "hacker"},                     # not in the allowlist
    {"label": "x" * 101},                          # over the length limit
    {"label": "bad\x00label"},                     # control character
    {"is_known": None},
    {"is_known": "yes please"},
])
def test_invalid_device_update(client, csrf, device_id, body):
    assert client.patch(f"/api/devices/{device_id}", headers=csrf, json=body).status_code == 422


def test_label_length_limit_boundary(client, csrf, device_id):
    assert client.patch(f"/api/devices/{device_id}", headers=csrf, json={"label": "x" * 100}).status_code == 200
    assert client.patch(f"/api/devices/{device_id}", headers=csrf, json={"label": "x" * 101}).status_code == 422


def test_missing_device_is_404(client, csrf):
    assert client.patch("/api/devices/999", headers=csrf, json={"label": "x"}).status_code == 404
    assert client.get("/api/devices/999").status_code == 404


def test_acknowledge_event(client, app, csrf, device_id):
    with Session(app.state.engine) as s:
        scan = Scan(subnet="192.168.50.0/24", profile="quick", status=ScanStatus.done)
        s.add(scan)
        s.flush()
        s.add(Event(device_id=device_id, scan_id=scan.id, type="new_device", detail="New device"))
        s.commit()
    event_id = client.get("/api/events?unacknowledged=true").json()[0]["id"]
    assert client.post(f"/api/events/{event_id}/acknowledge", headers=ORIGIN).status_code == 403  # no CSRF
    assert client.post(f"/api/events/{event_id}/acknowledge", headers=csrf).json()["acknowledged"] is True
    assert client.get("/api/events?unacknowledged=true").json() == []


# ---------------------------------------------------------------- safe errors

def test_unexpected_error_returns_generic_500(app, user):
    @app.get("/api/boom")
    def boom():
        raise RuntimeError(r"secret detail C:\Users\someone")

    with TestClient(app, base_url=BASE, raise_server_exceptions=False) as client:
        response = client.get("/api/boom")
    assert response.status_code == 500
    assert response.json() == {"detail": "Internal server error."}
    assert "secret" not in response.text and "Traceback" not in response.text


# ---------------------------------------------------------------- built frontend

@pytest.fixture
def frontend_client(db_path, fake_scanner, tmp_path):
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html><title>HNS</title>", encoding="utf-8")
    (dist / "assets" / "app.js").write_text("console.log(1)", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("outside dist", encoding="utf-8")
    app = create_app(settings_for_tests(), db_path=db_path, log_file=None, frontend_dist=dist)
    with TestClient(app, base_url=BASE) as client:
        yield client


def test_frontend_is_served_with_security_headers(frontend_client):
    page = frontend_client.get("/")
    assert page.status_code == 200 and "<title>HNS</title>" in page.text
    assert "frame-ancestors 'none'" in page.headers["Content-Security-Policy"]
    assert frontend_client.get("/assets/app.js").status_code == 200
    assert frontend_client.get("/some/client/path").text == page.text  # SPA fallback


def test_api_routes_win_and_unknown_api_paths_are_json_404(frontend_client):
    assert frontend_client.get("/api/health").json()["status"] == "ok"
    for path in ("/api/nope", "/api", "/api/devices/1/whatever"):
        response = frontend_client.get(path)
        assert response.status_code == 404, path
        assert response.headers["content-type"].startswith("application/json")
    assert frontend_client.get("/api/devices").status_code == 401  # real route, not the HTML page


def test_frontend_fallback_blocks_path_traversal(frontend_client):
    for path in ("/../secret.txt", "/%2e%2e/secret.txt", "/assets/../../secret.txt"):
        assert "outside dist" not in frontend_client.get(path).text


# ---------------------------------------------------------------- new device review

def test_marking_known_resolves_the_new_device_alert(client, csrf, fake_scanner, app):
    fake_scanner["result"] = [found("192.168.50.1", "00:1A:2B:3C:4D:5E"), found("192.168.50.2", "00:1A:2B:3C:4D:60")]
    assert client.post("/api/scans", json={"network": "192.168.50.0/24", "profile": "quick"},
                       headers=csrf).status_code == 202
    wait_for_scan(app)
    first, second = sorted(client.get("/api/devices").json(), key=lambda d: d["id"])

    client.patch(f"/api/devices/{first['id']}", json={"label": "Router"}, headers=csrf)
    assert len(client.get("/api/events?unacknowledged=true").json()) == 2  # a label alone changes nothing

    client.patch(f"/api/devices/{first['id']}", json={"is_known": True}, headers=csrf)
    open_events = client.get("/api/events?unacknowledged=true").json()
    assert [e["device_id"] for e in open_events] == [second["id"]]  # the other device is still to review


def test_cooldown_is_zero_once_it_has_passed(app):
    manager = app.state.scan_manager
    with Session(app.state.engine) as s:
        s.add(Scan(subnet="192.168.50.0/24", profile="quick", status=ScanStatus.done,
                   started_at=utcnow() - manager.cooldown - timedelta(milliseconds=300)))
        s.commit()
        assert manager._cooldown_remaining(s, utcnow()) == 0  # was 1 before the fix
        assert manager._cooldown_remaining(s, utcnow() - timedelta(seconds=10)) == 10
