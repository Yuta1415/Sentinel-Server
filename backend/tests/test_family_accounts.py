"""Family accounts: admins manage members; members cannot reach network monitoring or settings."""

import sqlite3

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select
from tests_helpers import settings_for_tests

from app.database.models import User
from app.factory import create_app
from app.services.auth import hash_password

BASE = "http://127.0.0.1:8000"
ORIGIN = {"Origin": BASE}
PW = "correct horse battery"


def login(app, username, password=PW):
    client = TestClient(app, base_url=BASE)
    r = client.post("/api/auth/login", json={"username": username, "password": password}, headers=ORIGIN)
    if r.status_code == 200:
        client.headers.update({"X-CSRF-Token": r.json()["csrf_token"], **ORIGIN})
    return client, r


@pytest.fixture
def app(db_path):
    app = create_app(settings_for_tests(), db_path=db_path, log_file=None)
    with Session(app.state.engine) as s:
        s.add(User(username="admin", password_hash=hash_password(PW)))
        s.commit()
    return app


@pytest.fixture
def admin(app):
    client, r = login(app, "admin")
    assert r.json()["is_admin"] is True
    return client


def add_member(admin, username="kid", is_admin=False):
    r = admin.post("/api/users", json={"username": username, "password": PW, "is_admin": is_admin})
    assert r.status_code == 201, r.text
    return r.json()


def test_existing_users_become_admins_on_upgrade(tmp_path):
    """Migration 0004 on a database that already has a user: that user keeps every right."""
    from alembic import command
    from alembic.config import Config

    from app.database.engine import ALEMBIC_INI

    db = tmp_path / "old.db"
    cfg = Config(str(ALEMBIC_INI))
    cfg.attributes["db_path"] = db
    cfg.attributes["configure_logger"] = False
    command.upgrade(cfg, "0003")
    with sqlite3.connect(db) as con:
        con.execute("INSERT INTO users (username, password_hash, created_at, is_active) VALUES ('old', 'x', '2026-01-01', 1)")
    command.upgrade(cfg, "head")
    with sqlite3.connect(db) as con:
        assert con.execute("SELECT is_admin FROM users WHERE username='old'").fetchone() == (1,)


def test_admin_creates_member_who_can_sign_in(app, admin):
    body = add_member(admin)
    assert body["is_admin"] is False and body["is_active"] is True
    kid, r = login(app, "kid")
    assert r.status_code == 200 and r.json()["is_admin"] is False
    assert kid.get("/api/auth/me").json()["username"] == "kid"


@pytest.mark.parametrize("method,path", [
    ("GET", "/api/devices"), ("GET", "/api/networks"), ("POST", "/api/scans"), ("GET", "/api/scans"),
    ("GET", "/api/events"), ("GET", "/api/services"), ("POST", "/api/services/check"), ("GET", "/api/system"),
    ("GET", "/api/system/resources"), ("GET", "/api/users"), ("POST", "/api/users"), ("PATCH", "/api/users/1"),
    ("POST", "/api/users/1/password"), ("GET", "/api/dns-insights"),
])
def test_members_cannot_use_admin_features(app, admin, method, path):
    add_member(admin)
    kid, _ = login(app, "kid")
    assert kid.request(method, path, json={}).status_code == 403


def test_member_can_change_own_password(app, admin):
    add_member(admin)
    kid, _ = login(app, "kid")
    assert kid.post("/api/auth/change-password", json={"current_password": PW, "new_password": "new password 1"}).status_code == 204


def test_create_validates_input(admin):
    assert admin.post("/api/users", json={"username": "bad name!", "password": PW}).status_code == 422
    assert admin.post("/api/users", json={"username": "kid", "password": "short"}).status_code == 422
    assert admin.post("/api/users", json={"username": "kid", "password": PW, "role": "root"}).status_code == 422
    add_member(admin)
    assert admin.post("/api/users", json={"username": "kid", "password": PW}).status_code == 409


def test_disable_signs_member_out_and_blocks_login(app, admin):
    kid_id = add_member(admin)["id"]
    kid, _ = login(app, "kid")
    assert admin.patch(f"/api/users/{kid_id}", json={"is_active": False}).json()["is_active"] is False
    assert kid.get("/api/auth/me").status_code == 401
    assert login(app, "kid")[1].status_code == 401
    admin.patch(f"/api/users/{kid_id}", json={"is_active": True})
    assert login(app, "kid")[1].status_code == 200


def test_reset_password_signs_out_and_new_password_works(app, admin):
    kid_id = add_member(admin)["id"]
    kid, _ = login(app, "kid")
    assert admin.post(f"/api/users/{kid_id}/password", json={"new_password": "short"}).status_code == 422
    assert admin.post(f"/api/users/{kid_id}/password", json={"new_password": "brand new pass"}).status_code == 204
    assert kid.get("/api/auth/me").status_code == 401
    assert login(app, "kid")[1].status_code == 401
    assert login(app, "kid", "brand new pass")[1].status_code == 200


def test_promoted_member_gets_admin_rights_immediately(app, admin):
    kid_id = add_member(admin)["id"]
    kid, _ = login(app, "kid")
    assert kid.get("/api/devices").status_code == 403
    admin.patch(f"/api/users/{kid_id}", json={"is_admin": True})
    assert kid.get("/api/devices").status_code == 200


def test_admin_cannot_lock_themselves_out(app, admin):
    with Session(app.state.engine) as s:
        me = s.exec(select(User).where(User.username == "admin")).one().id
    for call in (lambda: admin.patch(f"/api/users/{me}", json={"is_active": False}),
                 lambda: admin.patch(f"/api/users/{me}", json={"is_admin": False}),
                 lambda: admin.post(f"/api/users/{me}/password", json={"new_password": "whatever123"})):
        assert call().status_code == 422
    assert admin.get("/api/devices").status_code == 200


def test_user_api_needs_csrf_and_unknown_ids_are_404(app, admin):
    no_csrf = TestClient(app, base_url=BASE, cookies=admin.cookies, headers=ORIGIN)
    assert no_csrf.post("/api/users", json={"username": "kid", "password": PW}).status_code == 403
    assert admin.patch("/api/users/999", json={"is_active": False}).status_code == 404


def test_list_never_contains_password_hashes(admin):
    add_member(admin)
    body = admin.get("/api/users").json()
    assert [u["username"] for u in body] == ["admin", "kid"]
    assert all("password" not in key for u in body for key in u)
