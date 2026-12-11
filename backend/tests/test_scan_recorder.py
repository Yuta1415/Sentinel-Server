"""Scan recorder and device status. Synthetic devices, temporary databases."""

from datetime import timedelta

import pytest
from sqlalchemy.exc import IntegrityError
from sqlmodel import func, select
from tests_helpers import found

from app.database.engine import utcnow
from app.database.models import Device, Event, EventType, Observation, Scan, ScanStatus
from app.services.device_status import DeviceStatus, device_status
from app.services.scan_recorder import record_scan_results

SUBNET = "192.168.50.0/24"
ROUTER = "00:1A:2B:3C:4D:5E"
PRINTER = "3C:22:FB:00:00:40"
PHONE_A = "DA:A1:19:00:00:01"  # randomized
PHONE_B = "DA:A1:19:00:00:02"  # randomized


def scan(session, devices, subnet=SUBNET, at=None):
    """Create a running scan, record the devices, return the events."""
    return record_scan_results(session, running_scan(session, subnet), devices, now=at)


def running_scan(session, subnet=SUBNET):
    """Insert a running scan and return its id, leaving no transaction open (like the scan manager)."""
    s = Scan(subnet=subnet, profile="standard", status=ScanStatus.running, started_at=utcnow())
    session.add(s)
    session.commit()
    scan_id = s.id  # reading the id starts a read transaction...
    session.commit()  # ...which is ended here, so the recorder can take the write lock
    return scan_id



def count(session, model):
    return session.exec(select(func.count()).select_from(model)).one()


def test_first_scan_creates_new_device_events(session):
    events = scan(session, [found("192.168.50.1", ROUTER, vendor="Example Networks"),
                            found("192.168.50.40", PRINTER, hostname="printer.home.example")])

    assert [e.type for e in events] == [EventType.new_device, EventType.new_device]
    assert "Example Networks" in events[0].detail
    assert count(session, Device) == 2
    assert count(session, Observation) == 2
    assert session.get(Scan, 1).status == ScanStatus.done


def test_identical_scan_creates_no_duplicate_events(session):
    hosts = [found("192.168.50.1", ROUTER), found("192.168.50.40", PRINTER, hostname="printer.home.example")]
    scan(session, hosts)
    assert scan(session, hosts) == []
    assert count(session, Event) == 2
    assert count(session, Observation) == 4  # every scan keeps its own observations


def test_same_scan_cannot_be_recorded_twice(session):
    scan(session, [found("192.168.50.1", ROUTER)])
    with pytest.raises(ValueError, match="already done"):
        record_scan_results(session, 1, [found("192.168.50.1", ROUTER)])
    assert count(session, Event) == 1


def test_ip_change_is_detected(session):
    scan(session, [found("192.168.50.40", PRINTER)])
    events = scan(session, [found("192.168.50.41", PRINTER)])

    assert [e.type for e in events] == [EventType.ip_changed]
    assert events[0].detail == "IP address changed from 192.168.50.40 to 192.168.50.41."
    assert count(session, Device) == 1  # same MAC, same device, new IP


def test_hostname_change_is_detected(session):
    scan(session, [found("192.168.50.40", PRINTER, hostname="printer.home.example")])
    events = scan(session, [found("192.168.50.40", PRINTER, hostname="office-printer.home.example")])
    assert [e.type for e in events] == [EventType.hostname_changed]


def test_missing_hostname_is_not_a_change(session):
    """The quick profile skips DNS, so 'no hostname' must not look like a hostname change."""
    scan(session, [found("192.168.50.40", PRINTER, hostname="printer.home.example")])
    assert scan(session, [found("192.168.50.40", PRINTER, hostname=None)]) == []


def test_absent_device_is_marked_returned(session):
    scan(session, [found("192.168.50.1", ROUTER), found("192.168.50.40", PRINTER)])
    assert scan(session, [found("192.168.50.1", ROUTER)]) == []  # printer missing: no "offline" event
    events = scan(session, [found("192.168.50.1", ROUTER), found("192.168.50.40", PRINTER)])

    assert [e.type for e in events] == [EventType.device_returned]
    assert session.get(Device, events[0].device_id).mac == PRINTER


def test_device_first_seen_on_another_subnet_is_not_returned(session):
    scan(session, [found("10.0.0.5", PRINTER)], subnet="10.0.0.0/24")
    scan(session, [found("192.168.50.1", ROUTER)])
    assert scan(session, [found("192.168.50.1", ROUTER), found("192.168.50.40", PRINTER)]) == []


def test_missing_mac_never_matches_by_ip(session):
    scan(session, [found("192.168.50.10")])  # no MAC
    events = scan(session, [found("192.168.50.10")])  # same IP, still no MAC

    assert events == []
    assert count(session, Device) == 0
    observations = session.exec(select(Observation)).all()
    assert len(observations) == 2 and all(o.device_id is None for o in observations)


def test_ip_reuse_by_unknown_host_is_not_linked_to_old_device(session):
    scan(session, [found("192.168.50.40", PRINTER)])
    events = scan(session, [found("192.168.50.40")])  # same IP, no MAC: could be anything

    assert events == []
    latest = session.exec(select(Observation).where(Observation.scan_id == 2)).one()
    assert latest.device_id is None


def test_randomized_mac_change_makes_no_identity_claims(session):
    scan(session, [found("192.168.50.23", PHONE_A)])
    events = scan(session, [found("192.168.50.23", PHONE_B)])  # same IP, new private MAC

    assert [e.type for e in events] == [EventType.new_device]
    detail = events[0].detail
    assert "private (randomized) MAC" in detail and "may be a device you already know" in detail
    assert count(session, Device) == 2  # not merged, not claimed different either: just two MAC records
    assert session.exec(select(Event).where(Event.type == EventType.ip_changed)).all() == []
    assert session.exec(select(Device).where(Device.mac == PHONE_A)).one().last_seen < utcnow()


def test_write_lock_refused_inside_open_transaction(session):
    scan_id = running_scan(session)
    session.get(Scan, scan_id)  # starts a transaction
    with pytest.raises(RuntimeError, match="before the session's first query"):
        record_scan_results(session, scan_id, [])


def test_last_seen_updates(session):
    t1 = utcnow() - timedelta(hours=2)
    scan(session, [found("192.168.50.1", ROUTER)], at=t1)
    scan(session, [found("192.168.50.1", ROUTER)])
    device = session.exec(select(Device)).one()
    assert device.first_seen == t1 and device.last_seen > t1


def test_failure_rolls_back_everything(session):
    scan_id = running_scan(session)
    bad = found("192.168.50.2")
    object.__setattr__(bad, "ip", None)  # simulate corrupt input: observation ip is NOT NULL

    with pytest.raises(IntegrityError):
        record_scan_results(session, scan_id, [found("192.168.50.1", ROUTER), bad])

    assert count(session, Device) == 0
    assert count(session, Observation) == 0
    assert count(session, Event) == 0
    assert session.get(Scan, scan_id).status == ScanStatus.running


@pytest.mark.parametrize("age, expected", [
    (timedelta(0), DeviceStatus.seen_now),
    (timedelta(minutes=15), DeviceStatus.seen_now),
    (timedelta(minutes=16), DeviceStatus.seen_recently),
    (timedelta(hours=24), DeviceStatus.seen_recently),
    (timedelta(hours=25), DeviceStatus.not_seen_for_a_while),
    (timedelta(days=90), DeviceStatus.not_seen_for_a_while),
])
def test_device_status_thresholds(age, expected):
    now = utcnow()
    assert device_status(now - age, now) == expected


def test_no_status_says_offline():
    assert not any("offline" in s.value.lower() for s in DeviceStatus)
