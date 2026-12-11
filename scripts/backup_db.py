"""Back up or restore the Sentinel database.

Usage (PowerShell, repository root, venv active):
    python scripts\\backup_db.py                            make a backup (safe while the app runs)
    python scripts\\backup_db.py --list                     list backups
    python scripts\\backup_db.py --restore <backup file>    restore (stop the app first: .\\scripts\\stop.ps1)

Backups are written to data\\backups\\. A restore first saves a copy of the current database there.
"""

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.database.engine import DEFAULT_DB_PATH
from app.services.backup import BACKUP_DIR, BackupError, backup_database, check_backup, restore_database

PID_FILE = REPO_ROOT / ".run" / "sentinel.json"


def main() -> int:
    parser = argparse.ArgumentParser(description="Back up or restore the Sentinel database.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--restore", metavar="FILE", help="replace the database with this backup")
    group.add_argument("--list", action="store_true", help="list existing backups")
    args = parser.parse_args()

    try:
        if args.list:
            files = sorted(BACKUP_DIR.glob("sentinel-*.db")) if BACKUP_DIR.is_dir() else []
            for f in files:
                print(f"{f.name}  {f.stat().st_size / 1024:.0f} KB")
            print(f"{len(files)} backup(s) in {BACKUP_DIR}")
            return 0

        if args.restore is None:
            target = backup_database(DEFAULT_DB_PATH)
            print(f"Backup saved: {target}")
            return 0

        if PID_FILE.exists():
            print("Sentinel is running (or was not stopped cleanly). Stop it first:  .\\scripts\\stop.ps1")
            return 1
        backup = Path(args.restore)
        check_backup(backup)
        print(f"This replaces ALL current data in {DEFAULT_DB_PATH}\nwith the backup {backup}.")
        if input("Type yes to continue: ").strip().lower() != "yes":
            print("Cancelled. Nothing was changed.")
            return 1
        safety_copy = restore_database(backup, DEFAULT_DB_PATH)
        if safety_copy:
            print(f"Previous database saved as: {safety_copy}")
        print("Restored. Start Sentinel with .\\scripts\\start.ps1 (it also updates an older backup's tables).")
        return 0
    except BackupError as exc:
        print(exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
