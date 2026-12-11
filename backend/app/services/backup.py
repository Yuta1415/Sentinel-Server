"""Database backup and restore with SQLite's own backup API (standard library).

The backup API copies a consistent snapshot even while the app is running and writing (WAL mode).
Backups go to data\\backups\\ (ignored by git, like the database itself).
"""

import sqlite3
from datetime import datetime
from pathlib import Path

from app.database.engine import REPO_ROOT

BACKUP_DIR = REPO_ROOT / "data" / "backups"
REQUIRED_TABLES = {"alembic_version", "devices", "scans", "users"}


class BackupError(Exception):
    """A backup file is unusable, or a backup/restore failed. The message is safe to print."""


def _read_only_uri(path: Path) -> str:
    """SQLite URI that opens `path` read-only. as_uri() percent-encodes characters such as # and %,
    which would otherwise cut the path short or be decoded into a different file name."""
    return Path(path).resolve().as_uri() + "?mode=ro"


def backup_database(db_path: Path, backup_dir: Path = BACKUP_DIR) -> Path:
    """Copy the database to backup_dir/sentinel-YYYYMMDD-HHMMSS.db and return the new file."""
    if not Path(db_path).is_file():
        raise BackupError(f"Database not found: {db_path}")
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = f"sentinel-{datetime.now():%Y%m%d-%H%M%S}"
    target = backup_dir / f"{stamp}.db"
    number = 2
    while target.exists():  # several backups within one second
        target = backup_dir / f"{stamp}-{number}.db"
        number += 1
    source = sqlite3.connect(db_path)
    destination = sqlite3.connect(target)
    try:
        source.backup(destination)
    finally:
        destination.close()
        source.close()
    return target


def check_backup(path: Path) -> None:
    """Refuse files that are not a healthy Sentinel database."""
    if not Path(path).is_file():
        raise BackupError(f"File not found: {path}")
    try:
        conn = sqlite3.connect(_read_only_uri(path), uri=True)
        try:
            if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise BackupError("The backup file is damaged (integrity check failed).")
            tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        finally:
            conn.close()
    except sqlite3.DatabaseError:
        raise BackupError("This file is not a SQLite database.") from None
    if not REQUIRED_TABLES <= tables:
        raise BackupError("This file is not a Home Network Sentinel database.")


def restore_database(backup: Path, db_path: Path, backup_dir: Path = BACKUP_DIR) -> Path:
    """Replace the database with `backup`. A copy of the current database is saved first and returned.
    Only call while the app is stopped."""
    check_backup(backup)
    safety_copy = backup_database(db_path, backup_dir) if Path(db_path).is_file() else None
    source = sqlite3.connect(_read_only_uri(backup), uri=True)
    destination = sqlite3.connect(db_path)
    try:
        source.backup(destination)
    finally:
        destination.close()
        source.close()
    return safety_copy


def latest_backup(backup_dir: Path = BACKUP_DIR) -> datetime | None:
    """Time of the newest backup file, or None."""
    files = list(backup_dir.glob("sentinel-*.db")) if backup_dir.is_dir() else []
    return datetime.fromtimestamp(max(f.stat().st_mtime for f in files)).astimezone() if files else None
