"""Change password, system status, and database backup/restore. Synthetic data only."""

import sqlite3

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session
from tests_helpers import migrate, settings_for_tests

from app.database.models import User
from app.factory import create_app
from app.services import backup
from app.services.auth import hash_password

BASE = "http://127.0.0.1:8000"
ORIGIN = {"Origin": BASE}
OLD = "correct horse battery"   # synthetic
NEW = "purple monkey dishwasher"  # synthetic


@pytest.fixture
def app(db_path):
    app = create_app(settings_for_tests(), db_path=db_path, log_file=None)
    with Session(app.state.engine) as s:
        s.add(User(username="admin", password_hash=hash_password(OLD)))
        s.commit()
    return app


def login(app, password=OLD):
    client = TestClient(app, base_url=BASE)
    response = client.post("/api/auth/login", json={"username": "admin", "password": password}, headers=ORIGIN)
    return client, response


def csrf(response):
    return {"X-CSRF-Token": response.json()["csrf_token"], **ORIGIN}


def change(client, headers, current=OLD, new=NEW):
    return client.post("/api/auth/change-password", json={"current_password": current, "new_password": new},
                       headers=headers)


# ---- change password ----

def test_change_password_keeps_this_session_and_signs_out_others(app):
    me, mine = login(app)
    other, _ = login(app)
    assert change(me, csrf(mine)).status_code == 204
    assert me.get("/api/auth/me").status_code == 200        # this browser stays signed in
    assert other.get("/api/auth/me").status_code == 401     # every other session is signed out
    assert login(app, OLD)[1].status_code == 401
    assert login(app, NEW)[1].status_code == 200


@pytest.mark.parametrize("current, new, message", [
    ("wrong password!!", NEW, "current password is not correct"),
    (OLD, "short", "at least 8"),
    (OLD, OLD, "different"),
])
def test_change_password_refusals(app, current, new, message):
    client, response = login(app)
    result = change(client, csrf(response), current, new)
    assert result.status_code == 422 and message in result.json()["detail"]
    assert login(app, OLD)[1].status_code == 200  # unchanged


def test_change_password_needs_login_and_csrf(app):
    assert TestClient(app, base_url=BASE).post("/api/auth/change-password", headers=ORIGIN,
                                               json={"current_password": OLD, "new_password": NEW}).status_code == 401
    client, _ = login(app)
    assert change(client, ORIGIN).status_code == 403


def test_change_password_is_rate_limited(app):
    client, response = login(app)  # one login attempt used
    codes = [change(client, csrf(response), "wrong password!!").status_code for _ in range(5)]
    assert codes[-1] == 429


# ---- system status ----

def test_system_status(app, monkeypatch):
    monkeypatch.setattr("app.api.system.latest_backup", lambda: None)
    client, _response = login(app)
    body = client.get("/api/system").json()
    assert body["address"] == "http://127.0.0.1:8000" and body["devices"] == 0
    assert body["demo_mode"] is False and body["last_scan_hosts"] is None
    assert isinstance(body["nmap_found"], bool) and isinstance(body["running_as_admin"], bool)
    assert TestClient(app, base_url=BASE).get("/api/system").status_code == 401


# ---- backup and restore ----

def count_users(path):
    with sqlite3.connect(path) as conn:
        return conn.execute("SELECT count(*) FROM users").fetchone()[0]


def test_backup_and_restore_round_trip(tmp_path):
    db = tmp_path / "sentinel.db"
    migrate(db, "head")
    with sqlite3.connect(db) as conn:
        conn.execute("INSERT INTO users (username, password_hash, created_at, is_active) VALUES ('a', 'x', '2026-01-01', 1)")
    backups = tmp_path / "backups"
    saved = backup.backup_database(db, backups)
    assert saved.parent == backups and count_users(saved) == 1
    assert backup.latest_backup(backups) is not None

    with sqlite3.connect(db) as conn:  # later change that the restore should undo
        conn.execute("DELETE FROM users")
    safety = backup.restore_database(saved, db, backups)
    assert count_users(db) == 1
    assert count_users(safety) == 0  # the replaced database was kept


def test_restore_refuses_bad_files(tmp_path):
    db = tmp_path / "sentinel.db"
    migrate(db, "head")
    not_db = tmp_path / "notes.db"
    not_db.write_text("hello")
    other_db = tmp_path / "other.db"
    sqlite3.connect(other_db).execute("CREATE TABLE x (y)").connection.close()
    for bad, message in [(tmp_path / "missing.db", "not found"), (not_db, "not a SQLite"),
                         (other_db, "not a Home Network Sentinel")]:
        with pytest.raises(backup.BackupError, match=message):
            backup.restore_database(bad, db, tmp_path / "backups")
    assert not (tmp_path / "backups").exists()  # nothing touched


def test_backup_of_missing_database(tmp_path):
    with pytest.raises(backup.BackupError, match="not found"):
        backup.backup_database(tmp_path / "none.db", tmp_path / "b")


@pytest.mark.parametrize("folder", ["with space", "hash#mark", "percent%20name"])
def test_backup_and_restore_in_folders_with_special_characters(tmp_path, folder):
    """Regression: '#' and '%' in the folder name made the read-only check open a different file."""
    db = tmp_path / folder / "sentinel.db"
    db.parent.mkdir()
    migrate(db, "head")
    saved = backup.backup_database(db, db.parent / "backups")
    backup.check_backup(saved)
    backup.restore_database(saved, db, db.parent / "backups")


def test_minimum_password_length_is_8():
    from app.services.auth import password_problem
    assert password_problem("a" * 7) == "Password must be at least 8 characters."
    assert password_problem("a" * 8) is None
