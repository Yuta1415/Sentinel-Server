"""Mock scan mode (SENTINEL_MOCK=1): synthetic devices, separate database, and never a subprocess."""

import subprocess

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session
from tests_helpers import settings_for_tests

from app.config import ConfigError, load_settings
from app.database.engine import DEFAULT_DB_PATH
from app.database.models import User
from app.factory import create_app
from app.scanner import mock, runner
from app.services import scan_manager
from app.services.auth import hash_password

BASE = "http://127.0.0.1:8000"
ORIGIN = {"Origin": BASE}
PASSWORD = "correct horse battery"  # synthetic test password


@pytest.fixture
def process_calls(monkeypatch):
    """Record every attempt to start a process, and every call into the real scanner code."""
    calls = []

    def record(name):
        def fake(*args, **kwargs):
            calls.append(name)
            raise AssertionError(f"mock mode must not call {name}")
        return fake

    monkeypatch.setattr(subprocess, "run", record("subprocess.run"))
    monkeypatch.setattr(subprocess, "Popen", record("subprocess.Popen"))
    monkeypatch.setattr(scan_manager, "detect_interfaces", record("detect_interfaces"))
    monkeypatch.setattr(scan_manager, "run_discovery", record("run_discovery"))
    monkeypatch.setattr(scan_manager, "run_port_scan", record("run_port_scan"))
    monkeypatch.setattr(runner, "find_nmap", record("find_nmap"))
    monkeypatch.setattr(mock, "MOCK_DELAY_SECONDS", 0)
    return calls


@pytest.fixture
def demo(db_path, process_calls):
    app = create_app(settings_for_tests(mock_mode=True, scan_cooldown_seconds=0), db_path=db_path, log_file=None)
    with Session(app.state.engine) as s:
        s.add(User(username="admin", password_hash=hash_password(PASSWORD)))
        s.commit()
    with TestClient(app, base_url=BASE) as client:
        token = client.post("/api/auth/login", json={"username": "admin", "password": PASSWORD},
                            headers=ORIGIN).json()["csrf_token"]
        yield app, client, {"X-CSRF-Token": token, **ORIGIN}


def scan(app, client, headers, profile="quick"):
    response = client.post("/api/scans", json={"network": "192.168.77.0/24", "profile": profile}, headers=headers)
    assert response.status_code == 202, response.text
    app.state.scan_manager.wait(5)
    return client.get(f"/api/scans/{response.json()['id']}").json()


def test_mock_scan_returns_synthetic_devices_without_any_subprocess(demo, process_calls):
    app, client, headers = demo
    assert client.get("/api/health").json() == {"status": "ok", "demo": True, "port_discovery": False,
                                                 "dns_insights": True}
    assert client.get("/api/networks").json() == [{"network": "192.168.77.0/24", "interface": "Demo network"}]

    result = scan(app, client, headers, profile="standard")
    assert result["status"] == "done"
    assert [o["ip"] for o in result["observations"]] == [
        "192.168.77.1", "192.168.77.10", "192.168.77.23", "192.168.77.40", "192.168.77.50"]

    devices = {d["mac"]: d for d in client.get("/api/devices").json()}
    assert len(devices) == 4  # the host without a MAC is not turned into a device
    assert devices["06:00:5E:00:53:23"]["mac_randomized"] is True
    assert devices["06:00:5E:00:53:23"]["vendor"] is None
    assert process_calls == []


def test_repeated_mock_scans_do_not_repeat_new_device_alerts(demo, process_calls):
    app, client, headers = demo
    scan(app, client, headers)
    scan(app, client, headers)
    events = client.get("/api/events").json()
    assert [e["type"] for e in events].count("new_device") == 4
    assert len(events) == 4  # same devices, same IPs: nothing new to report
    assert process_calls == []


def test_mock_discovery_is_deterministic_and_stays_inside_the_network(monkeypatch):
    from ipaddress import IPv4Network

    monkeypatch.setattr(mock, "MOCK_DELAY_SECONDS", 0)
    network = IPv4Network("192.168.77.0/24")
    assert mock.mock_discovery(network, 60, "quick") == mock.mock_discovery(network, 60, "quick")
    assert all(d.hostname is None for d in mock.mock_discovery(network, 60, "quick"))  # quick = no DNS
    assert mock.mock_discovery(IPv4Network("192.168.77.0/29"), 60) == mock.mock_discovery(network, 60)[:1]


def test_mock_mode_refuses_the_real_database(process_calls):
    with pytest.raises(ConfigError, match="real database"):
        create_app(settings_for_tests(mock_mode=True), db_path=DEFAULT_DB_PATH, log_file=None)


def test_sentinel_mock_setting():
    base = {"SESSION_SECRET": settings_for_tests().session_secret}
    assert load_settings(base, env_file=None).mock_mode is False
    assert load_settings({**base, "SENTINEL_MOCK": "1"}, env_file=None).mock_mode is True
    with pytest.raises(ConfigError):
        load_settings({**base, "SENTINEL_MOCK": "maybe"}, env_file=None)


def test_mock_port_discovery_never_starts_a_process(db_path, process_calls):
    app = create_app(settings_for_tests(mock_mode=True, enable_port_discovery=True, scan_cooldown_seconds=0),
                     db_path=db_path, log_file=None)
    with Session(app.state.engine) as s:
        s.add(User(username="admin", password_hash=hash_password(PASSWORD)))
        s.commit()
    with TestClient(app, base_url=BASE) as client:
        token = client.post("/api/auth/login", json={"username": "admin", "password": PASSWORD},
                            headers=ORIGIN).json()["csrf_token"]
        headers = {"X-CSRF-Token": token, **ORIGIN}
        scan(app, client, headers)
        router = next(d for d in client.get("/api/devices").json() if d["mac"] == "00:00:5E:00:53:01")
        client.post(f"/api/devices/{router['id']}/port-scan-permission",
                    json={"allowed": True, "confirm_owner": True}, headers=headers)
        assert client.post(f"/api/devices/{router['id']}/port-scans", headers=headers).status_code == 202
        app.state.scan_manager.wait(5)
        result = client.get(f"/api/devices/{router['id']}/port-scans").json()[0]
    assert result["status"] == "done"
    assert [p["port"] for p in result["open_ports"]] == [53, 80, 443]
    assert process_calls == []
