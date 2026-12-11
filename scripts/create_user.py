"""Create a login user. This is the only way to add a user: there is no registration endpoint.

Usage (PowerShell, repository root, venv active, after `alembic upgrade head`):
    python scripts\\create_user.py
"""

import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from sqlalchemy.exc import OperationalError
from sqlmodel import Session, select

from app.database.engine import DEFAULT_DB_PATH, create_db_engine
from app.database.models import User
from app.services.auth import USERNAME_PATTERN, hash_password, password_problem


def main() -> int:
    if not DEFAULT_DB_PATH.is_file():
        print("Database not found. Run first:  alembic upgrade head")
        return 1

    username = input("Username (3-50 letters, digits, . _ -): ").strip()
    if not USERNAME_PATTERN.fullmatch(username):
        print("Invalid username.")
        return 1

    password = getpass.getpass("Password (input hidden, 12+ characters): ")
    problem = password_problem(password)
    if problem:
        print(problem)
        return 1
    if getpass.getpass("Repeat password: ") != password:
        print("Passwords do not match.")
        return 1

    engine = create_db_engine(DEFAULT_DB_PATH)
    try:
        with Session(engine) as session:
            if session.exec(select(User).where(User.username == username)).first():
                print(f"User '{username}' already exists.")
                return 1
            session.add(User(username=username, password_hash=hash_password(password)))
            session.commit()
    except OperationalError:
        print("Database is not set up. Run:  alembic upgrade head")
        return 1
    finally:
        engine.dispose()

    print(f"User '{username}' created.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
