"""HTTPS end to end: the app served over TLS with the test certificate, checked the way start.ps1 does it.
Only 127.0.0.1; no real network."""

import importlib.util
import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient
from sqlmodel import Session
from tests_helpers import settings_for_tests

from app.database.models import User
from app.factory import create_app
from app.services.auth import hash_password

TEST_TLS = Path(__file__).parent / "fixtures" / "tls"
REPO = Path(__file__).resolve().parents[2]


def load_helper():
    spec = importlib.util.spec_from_file_location("sentinel_helper", REPO / "scripts" / "sentinel_helper.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def https_server(db_path):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    app = create_app(settings_for_tests(port=port, https=True, tls_dir=TEST_TLS), db_path=db_path, log_file=None)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_config=None, log_level="warning",
                            ssl_certfile=str(TEST_TLS / "cert.pem"), ssl_keyfile=str(TEST_TLS / "key.pem"))
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    yield port
    server.should_exit = True
    thread.join(10)


def test_health_check_verifies_our_certificate(https_server):
    helper = load_helper()
    assert helper.health(f"https://127.0.0.1:{https_server}", tls_dir=TEST_TLS) == 0
    assert helper.health(f"http://127.0.0.1:{https_server}", tls_dir=TEST_TLS, timeout=3) == 1  # plain HTTP refused


def test_health_check_rejects_a_certificate_for_another_address(https_server, capsys):
    """localhost is not in the test certificate: a stale or foreign certificate is reported, never accepted."""
    assert load_helper().health(f"https://localhost:{https_server}", tls_dir=TEST_TLS) == 1
    assert "make_certificate" in capsys.readouterr().out


def test_login_cookie_is_secure_over_https(db_path):
    app = create_app(settings_for_tests(https=True, tls_dir=TEST_TLS), db_path=db_path, log_file=None)
    with Session(app.state.engine) as s:
        s.add(User(username="admin", password_hash=hash_password("correct horse battery")))
        s.commit()
    client = TestClient(app, base_url="https://127.0.0.1:8000")
    r = client.post("/api/auth/login", json={"username": "admin", "password": "correct horse battery"},
                    headers={"Origin": "https://127.0.0.1:8000"})
    assert r.status_code == 200
    cookie = r.headers["set-cookie"].lower()
    assert "secure" in cookie and "httponly" in cookie
