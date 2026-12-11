"""Alembic environment. Uses the app's own engine, so migrations get the same PRAGMAs (foreign keys,
WAL, busy timeout) as the app. Tests pass a temporary database via config.attributes["db_path"]."""

from logging.config import fileConfig

from alembic import context
from sqlmodel import SQLModel

import app.database.models  # noqa: F401  (registers every table on SQLModel.metadata)
from app.database.engine import create_db_engine

config = context.config
if config.config_file_name is not None and config.attributes.get("configure_logger", True):
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = SQLModel.metadata


def run_migrations_online() -> None:
    engine = create_db_engine(config.attributes.get("db_path"))
    with engine.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            render_as_batch=True,  # SQLite cannot ALTER most things; batch mode rebuilds tables safely
            transactional_ddl=True,  # SQLite supports it: a failed migration rolls back completely
        )
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


if context.is_offline_mode():
    raise SystemExit("Offline (--sql) mode is not supported. Run: alembic upgrade head")
run_migrations_online()
