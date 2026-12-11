"""Server overview metrics: computed from (faked) psutil readings, never stored, login required."""

import socket
from collections import namedtuple

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session
from tests_helpers import settings_for_tests

from app.database.models import User
from app.factory import create_app
from app.services import server_metrics
from app.services.auth import hash_password

BASE = "http://127.0.0.1:8000"
ORIGIN = {"Origin": BASE}
Addr = namedtuple("Addr", "family address")
Stat = namedtuple("Stat", "isup speed")
IO = namedtuple("IO", "bytes_recv bytes_sent")
Part = namedtuple("Part", "device mountpoint fstype opts")
Usage = namedtuple("Usage", "total used free percent")


@pytest.fixture
def fake_psutil(monkeypatch):
    """A PC with Wi-Fi (busy), a VMware adapter, a disconnected adapter, loopback, C:, D: and a DVD drive."""
    counters = {"Wi-Fi": IO(10_000_000, 2_000_000), "VMnet8": IO(500, 500), "Off": IO(0, 0), "Loopback": IO(1, 1)}
    clock = [100.0]
    ps = server_metrics.psutil
    monkeypatch.setattr(ps, "net_if_addrs", lambda: {
        "Wi-Fi": [Addr(socket.AF_INET, "192.168.1.20"), Addr(socket.AF_INET6, "fe80::1")],
        "VMnet8": [Addr(socket.AF_INET, "192.168.112.1")],
        "Off": [Addr(socket.AF_INET, "169.254.1.1")],
        "Loopback": [Addr(socket.AF_INET, "127.0.0.1")],
    })
    monkeypatch.setattr(ps, "net_if_stats", lambda: {"Wi-Fi": Stat(True, 866), "VMnet8": Stat(True, 100),
                                                     "Off": Stat(False, 0), "Loopback": Stat(True, 1073)})
    monkeypatch.setattr(ps, "net_io_counters", lambda pernic: dict(counters))
    monkeypatch.setattr(server_metrics.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(ps, "disk_partitions", lambda all: [
        Part("C:\\", "C:\\", "NTFS", "rw,fixed"), Part("D:\\", "D:\\", "exFAT", "rw,removable"),
        Part("E:\\", "E:\\", "", "cdrom"), Part("F:\\", "F:\\", "NTFS", "rw,fixed")])

    def usage(path):
        if path == "F:\\":
            raise OSError("The device is not ready")
        return Usage(500_000, 200_000, 300_000, 40.0) if path == "C:\\" else Usage(100, 90, 10, 90.0)

    monkeypatch.setattr(ps, "disk_usage", usage)
    monkeypatch.setattr(ps, "cpu_percent", lambda interval: 37.5)
    monkeypatch.setattr(server_metrics, "_last_net", {})
    monkeypatch.setattr(server_metrics, "_last_cpu", [0.0, 0.0])
    return counters, clock


def test_interfaces_skip_loopback_and_disconnected_and_compute_rates(fake_psutil):
    counters, clock = fake_psutil
    first = {i.name: i for i in server_metrics.interfaces()}
    assert set(first) == {"Wi-Fi", "VMnet8"}
    assert first["Wi-Fi"].ipv4 == ["192.168.1.20"] and first["Wi-Fi"].receive_rate is None  # first read: measuring
    clock[0] += 2.0
    counters["Wi-Fi"] = IO(10_000_000 + 4_000, 2_000_000 + 1_000)
    second = {i.name: i for i in server_metrics.interfaces()}
    assert second["Wi-Fi"].receive_rate == 2_000 and second["Wi-Fi"].send_rate == 500
    counters["Wi-Fi"] = IO(5, 5)  # counter reset (adapter restarted): no negative rate
    clock[0] += 2.0
    assert {i.name: i for i in server_metrics.interfaces()}["Wi-Fi"].receive_rate is None


def test_main_ip_is_the_busiest_private_adapter(fake_psutil):
    assert server_metrics.main_ip(server_metrics.interfaces()) == "192.168.1.20"
    assert server_metrics.main_ip([]) is None


def test_disks_skip_dvd_and_unready_drives(fake_psutil):
    disks = {d.mountpoint: d for d in server_metrics.disks()}
    assert set(disks) == {"C:\\", "D:\\"}
    assert disks["C:\\"].free == 300_000 and disks["D:\\"].removable


@pytest.fixture
def client(db_path):
    app = create_app(settings_for_tests(), db_path=db_path, log_file=None)
    with Session(app.state.engine) as s:
        s.add(User(username="admin", password_hash=hash_password("correct horse battery")))
        s.commit()
    client = TestClient(app, base_url=BASE)
    assert client.post("/api/auth/login", json={"username": "admin", "password": "correct horse battery"},
                       headers=ORIGIN).status_code == 200
    return client


def test_resources_api(client, fake_psutil):
    body = client.get("/api/system/resources").json()
    assert body["cpu_percent"] == 37.5 and body["local_ip"] == "192.168.1.20"
    assert [d["mountpoint"] for d in body["disks"]] == ["C:\\", "D:\\"]
    assert body["memory_total"] > 0 and body["booted_at"] and body["app_started_at"]


def test_resources_need_login(db_path):
    app = create_app(settings_for_tests(), db_path=db_path, log_file=None)
    assert TestClient(app, base_url=BASE).get("/api/system/resources").status_code == 401


def test_real_read_on_this_machine(client):
    """No fakes: psutil must work here. Values are only sanity-checked, never asserted exactly."""
    body = client.get("/api/system/resources").json()
    assert 0 <= body["cpu_percent"] <= 100 and 0 < body["memory_used"] <= body["memory_total"]
    assert body["hostname"] and body["cpu_model"] and body["disks"]


def test_cpu_readings_closer_than_a_second_reuse_the_last_value(fake_psutil, monkeypatch):
    """Regression: a second page reading CPU milliseconds after the first got 0 %."""
    _counters, clock = fake_psutil
    readings = iter([37.5, 0.0, 55.0])
    monkeypatch.setattr(server_metrics.psutil, "cpu_percent", lambda interval: next(readings))
    assert server_metrics.cpu_percent() == 37.5
    clock[0] += 0.05
    assert server_metrics.cpu_percent() == 37.5  # not the meaningless 0.0
    clock[0] += 1.5
    assert server_metrics.cpu_percent() == 0.0   # a real new reading after a second
