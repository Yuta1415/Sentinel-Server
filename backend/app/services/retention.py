"""Data retention: delete scan observations older than 90 days. Run manually (scripts/purge_observations.py).

Only Observation rows are deleted. Devices (with their labels, types and "known" flag), events and the
scan list are kept, so the device inventory is never removed automatically.
"""

from datetime import datetime, timedelta

from sqlalchemy import delete, func
from sqlmodel import Session, select

from app.database.engine import use_write_lock, utcnow
from app.database.models import Observation

RETENTION_DAYS = 90


def cutoff_for(now: datetime | None = None, days: int = RETENTION_DAYS) -> datetime:
    return (now or utcnow()) - timedelta(days=days)


def count_old_observations(session: Session, cutoff: datetime) -> int:
    return session.exec(select(func.count()).select_from(Observation).where(Observation.observed_at < cutoff)).one()


def delete_old_observations(session: Session, cutoff: datetime) -> int:
    """Delete observations older than `cutoff` in one write transaction. Returns how many were deleted."""
    use_write_lock(session)
    try:
        result = session.execute(delete(Observation).where(Observation.observed_at < cutoff))
        session.commit()
    except Exception:
        session.rollback()
        raise
    return result.rowcount
