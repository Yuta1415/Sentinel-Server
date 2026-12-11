"""Home services: validation, on-demand checks (real code against a local test server on 127.0.0.1),
target restrictions, suggestions from port discovery, and demo mode without any connection."""

import http.server
import socket
import threading
from ipaddress import IPv4Address, IPv4Network

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session
from tests_helpers import found, settings_for_tests

from app.database.engine import utcnow
from app.database.models import OpenPort, PortScan, ScanStatus, User
from app.factory import create_app
from app.scanner.models import NetworkInterface
from app.services import scan_manager, service_checks
from app.services.auth import hash_password

BASE = "http://127.0.0.1:8000"
ORIGIN = {"Origin": BASE}
PASSWORD = "correct horse battery"  # synthetic test password
WIFI = NetworkInterface(alias="Wi-Fi", ip=IPv4Address("192.168.50.4"),
                        network=IPv4Network("192.168.50.0/24"), candidate=True, reason="possible home network")


@pytest.fixture
def local_http_server():
    """A throwaway HTTP server on 127.0.0.1 (this PC only) answering 200."""
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def login(db_path, monkeypatch, **settings):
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


@pytest.fixture
def env(db_path, monkeypatch):
    app, client, csrf = login(db_path, monkeypatch)
    client.post("/api/scans", json={"network": "192.168.50.0/24", "profile": "quick"}, headers=csrf)
    app.state.scan_manager.wait(5)
    yield app, client, csrf, client.get("/api/devices").json()[0]["id"]
    client.__exit__(None, None, None)


def add(client, csrf, **body):
    return client.post("/api/services", json={"name": "Thing", "kind": "http", "port": 80, **body}, headers=csrf)


def test_create_list_delete(env):
    _app, client, csrf, device_id = env
    created = add(client, csrf, name="  Router page ", device_id=device_id, path="/admin")
    assert created.status_code == 201
    body = created.json()
    assert body["name"] == "Router page" and body["address"] == "192.168.50.10"
    assert body["url"] == "http://192.168.50.10:80/admin" and body["last_up"] is None

    this_pc = add(client, csrf, name="File share", kind="tcp", port=445, path="/ignored").json()
    assert this_pc["address"] == "127.0.0.1" and this_pc["url"] is None and this_pc["path"] == "/"

    assert [s["name"] for s in client.get("/api/services").json()] == ["File share", "Router page"]
    assert client.delete(f"/api/services/{this_pc['id']}", headers=csrf).status_code == 204
    assert len(client.get("/api/services").json()) == 1


@pytest.mark.parametrize("body", [
    {"port": 0}, {"port": 70000}, {"name": ""}, {"name": "   "}, {"name": "x" * 61}, {"name": "bad\x07"},
    {"kind": "ftp"}, {"path": "admin"}, {"path": "//evil.example/x"}, {"path": "/a b"}, {"path": "/\x00"},
    {"device_id": 9999}, {"extra": "field"},
])
def test_invalid_services_are_refused(env, body):
    _app, client, csrf, _device_id = env
    assert add(client, csrf, **body).status_code == 422


def test_duplicate_port_on_same_device_is_refused(env):
    _app, client, csrf, device_id = env
    assert add(client, csrf, device_id=device_id).status_code == 201
    assert add(client, csrf, device_id=device_id, name="Again").status_code == 409
    assert add(client, csrf).status_code == 201  # same port on This PC is a different service


def test_changes_need_csrf(env):
    _app, client, _csrf, _device_id = env
    assert client.post("/api/services", json={"name": "x", "kind": "tcp", "port": 1}, headers=ORIGIN).status_code == 403
    assert client.post("/api/services/check", headers=ORIGIN).status_code == 403
    assert client.delete("/api/services/1", headers=ORIGIN).status_code == 403


def test_check_reports_up_and_down_against_local_servers(env, local_http_server):
    _app, client, csrf, _device_id = env
    listener = socket.create_server(("127.0.0.1", 0))  # a plain TCP listener on this PC
    try:
        assert add(client, csrf, name="Web up", port=local_http_server, path="/status").status_code == 201
        assert add(client, csrf, name="TCP up", kind="tcp", port=listener.getsockname()[1]).status_code == 201
        assert add(client, csrf, name="TCP down", kind="tcp", port=closed_port()).status_code == 201
        results = {s["name"]: s for s in client.post("/api/services/check", headers=csrf).json()}
    finally:
        listener.close()
    assert results["Web up"]["last_up"] is True and results["Web up"]["last_detail"] == "HTTP 200"
    assert results["TCP up"]["last_up"] is True and results["TCP up"]["last_response_ms"] is not None
    assert results["TCP down"]["last_up"] is False and results["TCP down"]["last_checked_at"]


def test_device_outside_connected_networks_is_never_contacted(env, monkeypatch):
    _app, client, csrf, device_id = env
    add(client, csrf, device_id=device_id, kind="tcp", port=22)
    other = NetworkInterface(alias="Wi-Fi", ip=IPv4Address("10.0.0.4"), network=IPv4Network("10.0.0.0/24"),
                             candidate=True, reason="moved")
    monkeypatch.setattr(scan_manager, "detect_interfaces", lambda: [other])
    attempts = []
    monkeypatch.setattr(service_checks, "check_service", lambda *a: attempts.append(a))
    result = client.post("/api/services/check", headers=csrf).json()[0]
    assert result["last_up"] is False and "not on your network" in result["last_detail"]
    assert attempts == []


def test_only_one_check_run_at_a_time(env):
    _app, client, csrf, _device_id = env
    with service_checks._running:
        assert client.post("/api/services/check", headers=csrf).status_code == 409


def test_suggestions_come_from_open_ports_and_skip_listed_services(env):
    app, client, csrf, device_id = env
    with Session(app.state.engine) as s:
        scan = PortScan(device_id=device_id, ip="192.168.50.10", status=ScanStatus.done, started_at=utcnow())
        s.add(scan)
        s.commit()
        s.add_all([OpenPort(port_scan_id=scan.id, port=p, service=None) for p in (443, 8096, 12345)])
        s.commit()
    assert client.get("/api/services/suggestions").json() == [
        {"device_id": device_id, "port": 443, "kind": "https", "name": "Web page (HTTPS)"},
        {"device_id": device_id, "port": 8096, "kind": "http", "name": "Jellyfin"},
    ]  # 12345 is not a known service
    add(client, csrf, device_id=device_id, port=8096, name="Jellyfin")
    assert [x["port"] for x in client.get("/api/services/suggestions").json()] == [443]


def test_demo_mode_checks_open_no_connection(db_path, monkeypatch):
    app, client, csrf = login(db_path, monkeypatch, mock_mode=True)
    try:
        def refuse(*args, **kwargs):
            raise AssertionError("demo mode must not open a connection")

        monkeypatch.setattr(socket, "create_connection", refuse)
        monkeypatch.setattr(service_checks, "check_service", refuse)
        monkeypatch.setattr("app.scanner.mock.MOCK_DELAY_SECONDS", 0)
        client.post("/api/scans", json={"network": "192.168.77.0/24", "profile": "quick"}, headers=csrf)
        app.state.scan_manager.wait(10)
        router = next(d for d in client.get("/api/devices").json() if d["mac"] == "00:00:5E:00:53:01")
        add(client, csrf, device_id=router["id"], port=80, name="Router")
        add(client, csrf, device_id=router["id"], port=22, kind="tcp", name="Router SSH")
        results = {s["name"]: s["last_up"] for s in client.post("/api/services/check", headers=csrf).json()}
        assert results == {"Router": True, "Router SSH": False}
    finally:
        client.__exit__(None, None, None)
