"""SQLite engine with the connection settings the whole app relies on.

Every new connection gets:
- foreign_keys=ON  SQLite ignores FOREIGN KEY constraints unless this is set per connection.
- busy_timeout     wait up to 5 s for a lock instead of failing at once with "database is locked".
- journal_mode=WAL readers do not block the writer and the writer does not block readers.

Transactions: Python's sqlite3 module starts transactions late and silently on its own, which breaks
rollback of mixed statements. We switch that off and let SQLAlchemy emit BEGIN itself, so every
SQLAlchemy transaction is a real SQLite transaction.
- Default: BEGIN (deferred). Reads never block other connections.
- Read-then-write work that must not fail halfway (the scan recorder) calls use_write_lock(session)
  first, which makes that transaction BEGIN IMMEDIATE: it takes the write lock up front and waits
  for it (busy_timeout) instead of failing later.
"""

from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import URL, event
from sqlalchemy.engine import Engine
from sqlmodel import Session, create_engine

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB_PATH = REPO_ROOT / "data" / "sentinel.db"
BUSY_TIMEOUT_MS = 5000
IMMEDIATE_OPTION = "sqlite_begin_immediate"


def utcnow() -> datetime:
    """Current time as a timezone-aware UTC datetime. SQLModel's datetime columns refuse naive
    datetimes and always return aware UTC, so every timestamp in the app is aware UTC."""
    return datetime.now(UTC)


DEMO_DB_PATH = REPO_ROOT / "data" / "sentinel-demo.db"  # mock mode only (SENTINEL_MOCK=1)
ALEMBIC_INI = REPO_ROOT / "alembic.ini"


def migrate_to_head(db_path: Path) -> None:
    """Create or update a database file with the Alembic migrations (same as `alembic upgrade head`)."""
    from alembic import command
    from alembic.config import Config

    cfg = Config(str(ALEMBIC_INI))
    cfg.attributes["db_path"] = db_path
    cfg.attributes["configure_logger"] = False
    command.upgrade(cfg, "head")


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
    def _begin(connection):
        immediate = connection.get_execution_options().get(IMMEDIATE_OPTION, False)
        connection.exec_driver_sql("BEGIN IMMEDIATE" if immediate else "BEGIN")

    return engine


def new_session(engine: Engine) -> Session:
    return Session(engine)


def use_write_lock(session: Session) -> None:
    """Make the session's next transaction BEGIN IMMEDIATE. Call before its first query: SQLAlchemy
    would silently ignore it on a transaction that has already started, so that is refused."""
    if session.in_transaction():
        raise RuntimeError("use_write_lock() must be called before the session's first query.")
    session.connection(execution_options={IMMEDIATE_OPTION: True})
