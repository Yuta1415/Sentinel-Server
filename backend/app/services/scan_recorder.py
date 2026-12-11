"""Record one scan's results: observations, device updates and change events, in one transaction.

Identity rules:
- A valid MAC is the identity. One Device row per MAC.
- No MAC: an Observation with device_id NULL. Never matched to a device by IP.
- Randomized (locally administered) MAC: its own Device row, with no claim that it is the same as,
  or different from, any other device. Its new_device event says so plainly.

Change events compare against the previous completed (done) scan of the SAME subnet only.
"""

from datetime import datetime

from sqlmodel import Session, select

from app.database.engine import use_write_lock, utcnow
from app.database.models import Device, Event, EventType, Observation, Scan, ScanStatus
from app.scanner.models import Device as ScannedDevice


def _previous_completed_scan(session: Session, scan: Scan) -> Scan | None:
    return session.exec(
        select(Scan)
        .where(Scan.subnet == scan.subnet, Scan.status == ScanStatus.done, Scan.id != scan.id)
        .order_by(Scan.finished_at.desc(), Scan.id.desc())
    ).first()


def _was_seen_on_subnet_before(session: Session, device_id: int, subnet: str, current_scan_id: int) -> bool:
    return session.exec(
        select(Observation.id)
        .join(Scan, Observation.scan_id == Scan.id)
        .where(Observation.device_id == device_id, Scan.subnet == subnet,
               Scan.status == ScanStatus.done, Scan.id != current_scan_id)
    ).first() is not None


def _new_device_detail(found: ScannedDevice) -> str:
    if found.mac_randomized:
        return (f"New private (randomized) MAC address {found.mac} at {found.ip}. Phones and laptops use "
                "these for privacy; it may be a device you already know under a different private address.")
    vendor = f" ({found.vendor})" if found.vendor else ""
    return f"New device {found.mac}{vendor} at {found.ip}."


def record_scan_results(session: Session, scan_id: int, devices: list[ScannedDevice],
                        now: datetime | None = None) -> list[Event]:
    """Store results for a queued/running scan and mark it done. All or nothing: on any error the
    transaction is rolled back and the scan is left as it was. Returns the events created."""
    now = now or utcnow()
    try:
        use_write_lock(session)  # read-then-write: take the write lock up front
        scan = session.get(Scan, scan_id)
        if scan is None:
            raise ValueError(f"Scan {scan_id} does not exist.")
        if scan.status not in (ScanStatus.queued, ScanStatus.running):
            raise ValueError(f"Scan {scan_id} is already {scan.status.value}; results are recorded once.")

        previous = _previous_completed_scan(session, scan)
        previous_by_device = {}
        if previous is not None:
            rows = session.exec(select(Observation).where(
                Observation.scan_id == previous.id, Observation.device_id.is_not(None)))
            previous_by_device = {o.device_id: o for o in rows}

        events: list[Event] = []
        seen_macs: set[str] = set()

        def add_event(device: Device, event_type: EventType, detail: str) -> None:
            event = Event(device_id=device.id, scan_id=scan.id, type=event_type, detail=detail[:500],
                          created_at=now)
            session.add(event)
            events.append(event)

        for found in devices:
            ip = str(found.ip) if found.ip is not None else None
            if found.mac is None:
                # Unknown identity: keep the observation, link it to nothing.
                session.add(Observation(scan_id=scan.id, ip=ip, hostname=found.hostname,
                                        vendor=found.vendor, observed_at=now))
                continue
            if found.mac in seen_macs:
                continue  # Same MAC twice in one scan: keep the first.
            seen_macs.add(found.mac)

            device = session.exec(select(Device).where(Device.mac == found.mac)).first()
            if device is None:
                device = Device(mac=found.mac, first_seen=now, last_seen=now, created_at=now, updated_at=now)
                session.add(device)
                session.flush()  # Assigns device.id
                add_event(device, EventType.new_device, _new_device_detail(found))
            else:
                device.last_seen = now
                device.updated_at = now
                session.add(device)
                before = previous_by_device.get(device.id)
                if before is not None:
                    if before.ip != ip:
                        add_event(device, EventType.ip_changed, f"IP address changed from {before.ip} to {ip}.")
                    # Only when both scans have a hostname: the quick profile skips DNS, so a
                    # missing hostname is "not looked up", not "changed".
                    if before.hostname and found.hostname and before.hostname != found.hostname:
                        add_event(device, EventType.hostname_changed,
                                  f"Hostname changed from {before.hostname} to {found.hostname}.")
                elif previous is not None and _was_seen_on_subnet_before(session, device.id, scan.subnet, scan.id):
                    add_event(device, EventType.device_returned,
                              f"Seen again at {ip} after not being detected in the previous scan of {scan.subnet}.")

            session.add(Observation(scan_id=scan.id, device_id=device.id, ip=ip, mac=found.mac,
                                    hostname=found.hostname, vendor=found.vendor, observed_at=now))

        scan.status = ScanStatus.done
        scan.finished_at = now
        session.add(scan)
        session.commit()
    except Exception:
        session.rollback()
        raise
    return events
