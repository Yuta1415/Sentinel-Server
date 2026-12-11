"""Data retention: delete scan observations and port scan results older than 90 days.
Run manually (scripts/purge_observations.py).

Only Observation rows and PortScan rows (with their open ports) are deleted. Devices (with their labels, types and "known" flag), events and the
scan list are kept, so the device inventory is never removed automatically.
"""

from datetime import datetime, timedelta

from sqlalchemy import delete, func
from sqlmodel import Session, select

from app.database.engine import use_write_lock, utcnow
from app.database.models import Observation, PortScan

RETENTION_DAYS = 90


def cutoff_for(now: datetime | None = None, days: int = RETENTION_DAYS) -> datetime:
    return (now or utcnow()) - timedelta(days=days)


def count_old_records(session: Session, cutoff: datetime) -> tuple[int, int]:
    """(observations, port scans) older than `cutoff`."""
    observations = session.exec(select(func.count()).select_from(Observation)
                                .where(Observation.observed_at < cutoff)).one()
    port_scans = session.exec(select(func.count()).select_from(PortScan).where(PortScan.started_at < cutoff)).one()
    return observations, port_scans


def delete_old_records(session: Session, cutoff: datetime) -> tuple[int, int]:
    """Delete observations and port scans older than `cutoff` in ONE write transaction.
    Returns (observations, port scans) deleted. Open ports go with their port scan (ON DELETE CASCADE)."""
    use_write_lock(session)
    try:
        observations = session.execute(delete(Observation).where(Observation.observed_at < cutoff)).rowcount
        port_scans = session.execute(delete(PortScan).where(PortScan.started_at < cutoff)).rowcount
        session.commit()
    except Exception:
        session.rollback()
        raise
    return observations, port_scans
