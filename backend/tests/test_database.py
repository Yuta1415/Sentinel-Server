"""Database layer: migrations, PRAGMAs, constraints, transactions. Temporary databases only."""

from datetime import timedelta

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy.exc import IntegrityError
from sqlmodel import SQLModel, select
from tests_helpers import make_device, migrate

from app.database.engine import create_db_engine, utcnow
from app.database.models import Device, Event, EventType, Observation, Scan, User, UserSession


def test_pragmas_are_set_on_every_connection(engine):
    with engine.connect() as conn:
        assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
        assert conn.exec_driver_sql("PRAGMA journal_mode").scalar() == "wal"
        assert conn.exec_driver_sql("PRAGMA busy_timeout").scalar() == 5000


def test_migrations_match_models(engine):
    """Fails if a model changes without a migration."""
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), SQLModel.metadata)
    assert diff == []


def test_downgrade_and_upgrade_again(tmp_path):
    path = tmp_path / "roundtrip.db"
    cfg = migrate(path)
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")


def test_mac_unique_but_many_nulls_allowed(session):
    now = utcnow()
    session.add_all([Device(mac=None, first_seen=now, last_seen=now),
                     Device(mac=None, first_seen=now, last_seen=now),
                     make_device("00:11:22:33:44:55")])
    session.commit()
    session.add(make_device("00:11:22:33:44:55"))
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()


def test_foreign_keys_are_enforced(session):
    session.add(Observation(scan_id=999, ip="192.168.1.10"))
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()


def test_foreign_key_cascade_and_set_null(session):
    scan = Scan(subnet="192.168.1.0/24", profile="quick")
    device = make_device("00:11:22:33:44:55")
    session.add_all([scan, device])
    session.flush()
    session.add(Observation(scan_id=scan.id, device_id=device.id, ip="192.168.1.10"))
    session.add(Event(device_id=device.id, scan_id=scan.id, type=EventType.new_device, detail="x"))
    session.commit()

    session.delete(device)
    session.commit()
    obs = session.exec(select(Observation)).one()
    assert obs.device_id is None  # observation kept, identity link removed
    assert session.exec(select(Event)).all() == []  # events of a deleted device go with it


def test_check_constraint_rejects_unknown_status(engine):
    with engine.begin() as conn, pytest.raises(IntegrityError):
        conn.exec_driver_sql("INSERT INTO scans (subnet, profile, status) VALUES ('192.168.1.0/24', 'quick', 'hacked')")


def test_rollback_discards_everything(session, engine):
    session.add(make_device("00:11:22:33:44:55"))
    session.flush()  # really sent to SQLite inside the transaction
    session.rollback()
    assert session.exec(select(Device)).all() == []


def test_second_connection_sees_only_committed_data(engine, session):
    session.add(make_device("00:11:22:33:44:55"))
    session.commit()
    other = create_db_engine(engine.url.database)
    with other.connect() as conn:
        assert conn.exec_driver_sql("SELECT mac FROM devices").scalar() == "00:11:22:33:44:55"
    other.dispose()


def test_session_and_user_tables(session):
    user = User(username="admin", password_hash="$argon2id$synthetic")
    session.add(user)
    session.flush()
    session.add(UserSession(token_hash="a" * 64, user_id=user.id, expires_at=utcnow() + timedelta(hours=8)))
    session.commit()
    assert session.get(UserSession, "a" * 64).user_id == user.id
