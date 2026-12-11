"""Shared test setup.

1. Safety net: any test that reaches the real subprocess.run fails immediately, so pytest can never
   start Nmap (or PowerShell) and never touch the real network. Tests that need a subprocess
   replace it with a fake via monkeypatch.
2. Database fixtures: a fresh temporary SQLite file per test, built by the real Alembic migrations.
   Never touches data/sentinel.db.
"""

import subprocess

import pytest
from tests_helpers import migrate

from app.database.engine import create_db_engine, new_session


@pytest.fixture(autouse=True)
def block_real_subprocesses(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError(f"Test tried to start a real process: {args[0] if args else kwargs}")

    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)


@pytest.fixture
def db_path(tmp_path):
    path = tmp_path / "test.db"
    migrate(path)
    return path


@pytest.fixture
def engine(db_path):
    engine = create_db_engine(db_path)
    yield engine
    engine.dispose()


@pytest.fixture
def session(engine):
    with new_session(engine) as s:
        yield s
