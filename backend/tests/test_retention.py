"""Retention: old observations and port scans are deleted; devices, labels and events are kept."""

from datetime import timedelta

import pytest
from sqlmodel import select
from tests_helpers import make_device

from app.database.engine import utcnow
from app.database.models import Device, Event, EventType, Observation, OpenPort, PortScan, Scan, ScanStatus
from app.services import retention


@pytest.fixture
def history(session):
    now = utcnow()
    device = make_device("00:1A:2B:3C:4D:5E")
    device.label, device.is_known = "Living room TV", True
    scan = Scan(subnet="192.168.50.0/24", profile="quick", status=ScanStatus.done, started_at=now)
    session.add_all([device, scan])
    session.commit()
    for days in (200, 91, 89, 0):
        session.add(Observation(scan_id=scan.id, device_id=device.id, ip="192.168.50.7",
                                observed_at=now - timedelta(days=days)))
    session.add(Event(device_id=device.id, scan_id=scan.id, type=EventType.new_device, detail="synthetic",
                      created_at=now - timedelta(days=200)))
    for days in (120, 10):
        port_scan = PortScan(device_id=device.id, ip="192.168.50.7", status=ScanStatus.done,
                             started_at=now - timedelta(days=days))
        session.add(port_scan)
        session.commit()
        session.add(OpenPort(port_scan_id=port_scan.id, port=80, service="http"))
    session.commit()
    return now


def test_deletes_only_records_older_than_90_days(session, history):
    cutoff = retention.cutoff_for(history)
    assert retention.count_old_records(session, cutoff) == (2, 1)
    session.commit()  # end the read transaction before taking the write lock

    assert retention.delete_old_records(session, cutoff) == (2, 1)
    assert len(session.exec(select(PortScan)).all()) == 1
    assert len(session.exec(select(OpenPort)).all()) == 1  # the old scan's port went with it
    remaining = session.exec(select(Observation)).all()
    assert sorted((history - o.observed_at).days for o in remaining) == [0, 89]

    device = session.exec(select(Device)).one()  # inventory and label untouched
    assert (device.label, device.is_known) == ("Living room TV", True)
    assert len(session.exec(select(Event)).all()) == 1


def test_failed_delete_rolls_back(session, history, monkeypatch):
    cutoff = retention.cutoff_for(history)

    def broken(*args, **kwargs):
        raise RuntimeError("disk full")

    monkeypatch.setattr(session, "execute", broken)
    with pytest.raises(RuntimeError):
        retention.delete_old_records(session, cutoff)
    monkeypatch.undo()
    assert len(session.exec(select(Observation)).all()) == 4
