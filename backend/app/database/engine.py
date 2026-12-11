"""SQLite engine with the connection settings the whole app relies on.

Every new connection gets:
- foreign_keys=ON  SQLite ignores FOREIGN KEY constraints unless this is set per connection.
- busy_timeout     wait up to 5 s for a lock instead of failing at once with "database is locked".
- journal_mode=WAL readers do not block the writer and the writer does not block readers.

Transactions: Python's sqlite3 module starts transactions late and silently on its own, which breaks
rollback of mixed statements. We switch that off and let SQLAlchemy emit BEGIN IMMEDIATE itself, so
every SQLAlchemy transaction is a real SQLite transaction that takes the write lock up front.
ponytail: BEGIN IMMEDIATE for reads too; fine for one local user, use deferred BEGIN for reads if it ever matters.
"""

from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import URL, event
from sqlalchemy.engine import Engine
from sqlmodel import Session, create_engine

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB_PATH = REPO_ROOT / "data" / "sentinel.db"
BUSY_TIMEOUT_MS = 5000


def utcnow() -> datetime:
    """Current time as a timezone-aware UTC datetime. SQLModel's datetime columns refuse naive
    datetimes and always return aware UTC, so every timestamp in the app is aware UTC."""
    return datetime.now(UTC)


def create_db_engine(db_path: Path | None = None) -> Engine:
    """Engine for the SQLite file at db_path (default: data/sentinel.db). Creates the folder if needed."""
    db_path = Path(db_path or DEFAULT_DB_PATH)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    # URL.create avoids URL-parsing problems with spaces in the path ("Sentinel Server").
    url = URL.create("sqlite", database=str(db_path))
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _configure_connection(dbapi_connection, _record):
        dbapi_connection.isolation_level = None  # SQLAlchemy, not sqlite3, controls transactions
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.close()

    @event.listens_for(engine, "begin")
    def _begin_immediate(connection):
        connection.exec_driver_sql("BEGIN IMMEDIATE")

    return engine


def new_session(engine: Engine) -> Session:
    return Session(engine)
