"""Optional port discovery: off by default, per-device permission with owner confirmation, the device's
MAC confirmed at its IP before any port is scanned, and the shared one-scan lock and cooldown.
Nmap is always faked."""

from ipaddress import IPv4Address, IPv4Network

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session
from tests_helpers import found, settings_for_tests

from app.database.models import User
from app.factory import create_app
from app.scanner.models import FoundPort, NetworkInterface
from app.services import scan_manager
from app.services.auth import hash_password

BASE = "http://127.0.0.1:8000"
ORIGIN = {"Origin": BASE}
PASSWORD = "correct horse battery"  # synthetic test password
WIFI = NetworkInterface(alias="Wi-Fi", ip=IPv4Address("192.168.50.4"),
                        network=IPv4Network("192.168.50.0/24"), candidate=True, reason="possible home network")
LAPTOP_MAC = "00:1A:2B:3C:4D:10"


@pytest.fixture
def nmap(monkeypatch):
    """Fake discovery and port scan. `hosts` is what discovery reports; every port scan is recorded."""
    state = {"hosts": [found("192.168.50.10", LAPTOP_MAC)], "port_scans": [],
             "ports": [FoundPort(22, "ssh"), FoundPort(443, "https")]}

    def fake_discovery(network, timeout_seconds, profile):
        return [h for h in state["hosts"] if h.ip in network]

    def fake_port_scan(ip, timeout_seconds):
        state["port_scans"].append(ip)
        return state["ports"]

    monkeypatch.setattr(scan_manager, "detect_interfaces", lambda: [WIFI])
    monkeypatch.setattr(scan_manager, "run_discovery", fake_discovery)
    monkeypatch.setattr(scan_manager, "run_port_scan", fake_port_scan)
    return state


def make_client(db_path, **settings):
    app = create_app(settings_for_tests(scan_cooldown_seconds=0, **settings), db_path=db_path, log_file=None)
    with Session(app.state.engine) as s:
        s.add(User(username="admin", password_hash=hash_password(PASSWORD)))
        s.commit()
    return app, TestClient(app, base_url=BASE)


@pytest.fixture
def env(db_path, nmap):
    """App with port discovery on, logged in, after one discovery scan that found the laptop."""
    app, client = make_client(db_path, enable_port_discovery=True)
    with client:
        token = client.post("/api/auth/login", json={"username": "admin", "password": PASSWORD},
                            headers=ORIGIN).json()["csrf_token"]
        csrf = {"X-CSRF-Token": token, **ORIGIN}
        assert client.post("/api/scans", json={"network": "192.168.50.0/24", "profile": "quick"},
                           headers=csrf).status_code == 202
        app.state.scan_manager.wait(5)
        device_id = client.get("/api/devices").json()[0]["id"]
        yield app, client, csrf, device_id


def allow(client, csrf, device_id, **body):
    return client.post(f"/api/devices/{device_id}/port-scan-permission",
                       json={"allowed": True, "confirm_owner": True, **body}, headers=csrf)


def port_scan(app, client, csrf, device_id):
    response = client.post(f"/api/devices/{device_id}/port-scans", headers=csrf)
    app.state.scan_manager.wait(5)
    return response


def test_everything_is_404_while_disabled(db_path, nmap):
    _app, client = make_client(db_path)
    with client:
        assert client.get("/api/health").json()["port_discovery"] is False
        for method, path in [("get", "/api/devices/1/port-scans"), ("post", "/api/devices/1/port-scans"),
                             ("post", "/api/devices/1/port-scan-permission")]:
            response = getattr(client, method)(path, headers=ORIGIN)
            assert response.status_code == 404, path
    assert nmap["port_scans"] == []


def test_scan_refused_until_the_owner_allows_it(env, nmap):
    app, client, csrf, device_id = env
    response = port_scan(app, client, csrf, device_id)
    assert response.status_code == 403 and "not allowed" in response.json()["detail"]

    missing = client.post(f"/api/devices/{device_id}/port-scan-permission", json={"allowed": True}, headers=csrf)
    assert missing.status_code == 422 and "Confirm" in missing.json()["detail"]
    assert client.get(f"/api/devices/{device_id}").json()["is_allowed_for_port_scan"] is False
    assert nmap["port_scans"] == []


def test_permission_and_scan_need_csrf(env):
    _app, client, _csrf, device_id = env
    assert client.post(f"/api/devices/{device_id}/port-scan-permission",
                       json={"allowed": True, "confirm_owner": True}, headers=ORIGIN).status_code == 403
    assert client.post(f"/api/devices/{device_id}/port-scans", headers=ORIGIN).status_code == 403


def test_permission_cannot_be_set_through_patch(env):
    _app, client, csrf, device_id = env
    response = client.patch(f"/api/devices/{device_id}", json={"is_allowed_for_port_scan": True}, headers=csrf)
    assert response.status_code == 422


def test_authorized_scan_confirms_the_mac_then_stores_open_ports(env, nmap):
    app, client, csrf, device_id = env
    granted = allow(client, csrf, device_id).json()
    assert granted["is_allowed_for_port_scan"] is True and granted["port_scan_authorized_at"]

    response = port_scan(app, client, csrf, device_id)
    assert response.status_code == 202 and response.json()["ip"] == "192.168.50.10"
    result = client.get(f"/api/devices/{device_id}/port-scans").json()[0]
    assert result["status"] == "done"
    assert result["open_ports"] == [{"port": 22, "service": "ssh"}, {"port": 443, "service": "https"}]
    assert nmap["port_scans"] == ["192.168.50.10"]


def test_different_mac_at_the_ip_means_nothing_is_scanned(env, nmap):
    app, client, csrf, device_id = env
    allow(client, csrf, device_id)
    nmap["hosts"] = [found("192.168.50.10", "00:1A:2B:3C:4D:99")]  # the IP now belongs to another device
    port_scan(app, client, csrf, device_id)
    result = client.get(f"/api/devices/{device_id}/port-scans").json()[0]
    assert result["status"] == "failed" and "different device" in result["error"]
    assert nmap["port_scans"] == []


@pytest.mark.parametrize("hosts", [[], [found("192.168.50.10")]], ids=["no answer", "no MAC"])
def test_unconfirmed_mac_means_nothing_is_scanned(env, nmap, hosts):
    app, client, csrf, device_id = env
    allow(client, csrf, device_id)
    nmap["hosts"] = hosts
    port_scan(app, client, csrf, device_id)
    result = client.get(f"/api/devices/{device_id}/port-scans").json()[0]
    assert result["status"] == "failed" and "Nothing was scanned" in result["error"]
    assert nmap["port_scans"] == []


def test_revoked_permission_blocks_scans(env, nmap):
    app, client, csrf, device_id = env
    allow(client, csrf, device_id)
    revoked = client.post(f"/api/devices/{device_id}/port-scan-permission", json={"allowed": False}, headers=csrf)
    assert revoked.json()["is_allowed_for_port_scan"] is False and revoked.json()["port_scan_authorized_at"] is None
    assert port_scan(app, client, csrf, device_id).status_code == 403
    assert nmap["port_scans"] == []


def test_ip_outside_connected_networks_is_refused(env, nmap, monkeypatch):
    app, client, csrf, device_id = env
    allow(client, csrf, device_id)
    other = NetworkInterface(alias="Wi-Fi", ip=IPv4Address("10.0.0.4"), network=IPv4Network("10.0.0.0/24"),
                             candidate=True, reason="moved to another network")
    monkeypatch.setattr(scan_manager, "detect_interfaces", lambda: [other])
    response = port_scan(app, client, csrf, device_id)
    assert response.status_code == 422 and "not on a network" in response.json()["detail"]
    assert nmap["port_scans"] == []


def test_port_scans_share_the_discovery_cooldown(db_path, nmap):
    app, client = make_client(db_path, enable_port_discovery=True)
    app.state.scan_manager.cooldown = scan_manager.timedelta(seconds=60)
    with client:
        token = client.post("/api/auth/login", json={"username": "admin", "password": PASSWORD},
                            headers=ORIGIN).json()["csrf_token"]
        csrf = {"X-CSRF-Token": token, **ORIGIN}
        client.post("/api/scans", json={"network": "192.168.50.0/24", "profile": "quick"}, headers=csrf)
        app.state.scan_manager.wait(5)
        device_id = client.get("/api/devices").json()[0]["id"]
        allow(client, csrf, device_id)
        response = port_scan(app, client, csrf, device_id)
        assert response.status_code == 429 and int(response.headers["Retry-After"]) > 0
    assert nmap["port_scans"] == []
