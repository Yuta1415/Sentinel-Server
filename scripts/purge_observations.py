"""Delete scan observations older than 90 days. Run manually; nothing runs this automatically.

Kept: devices, labels, device types, "known" flags, events and the scan list.
Deleted: only the per-scan IP/hostname/vendor records older than 90 days.

Usage (PowerShell, repository root, venv active; stopping the app first is recommended):
    python scripts\\purge_observations.py          (real database, data\\sentinel.db)
    python scripts\\purge_observations.py --demo   (demo database, data\\sentinel-demo.db)
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from sqlalchemy.exc import OperationalError

from app.database.engine import DEFAULT_DB_PATH, DEMO_DB_PATH, create_db_engine, new_session
from app.services.retention import RETENTION_DAYS, count_old_observations, cutoff_for, delete_old_observations


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Delete observations older than {RETENTION_DAYS} days.")
    parser.add_argument("--demo", action="store_true", help="use the demo database (SENTINEL_MOCK=1)")
    db_path = DEMO_DB_PATH if parser.parse_args().demo else DEFAULT_DB_PATH
    if not db_path.is_file():
        print(f"Database not found: {db_path}")
        return 1

    cutoff = cutoff_for()
    engine = create_db_engine(db_path)
    try:
        with new_session(engine) as session:
            found = count_old_observations(session, cutoff)
        print(f"Database: {db_path}")
        print(f"Observations older than {RETENTION_DAYS} days (before {cutoff:%Y-%m-%d %H:%M} UTC): {found}")
        if found == 0:
            print("Nothing to delete.")
            return 0
        if input("Delete them? Devices, labels and events are kept. [y/N] ").strip().lower() != "y":
            print("Cancelled. Nothing was deleted.")
            return 0
        with new_session(engine) as session:
            deleted = delete_old_observations(session, cutoff)
    except OperationalError as exc:
        print(f"Database error, nothing was deleted: {exc.orig}")
        return 1
    finally:
        engine.dispose()
    print(f"Deleted {deleted} observation(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
