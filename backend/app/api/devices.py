"""Devices and events."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlmodel import Session, select

from app.api.deps import csrf_user, current_user, get_db
from app.api.schemas import DeviceDetail, DeviceOut, DeviceUpdate, EventOut, ObservationOut
from app.database.engine import utcnow
from app.database.models import Device, Event, EventType, Observation, User
from app.scanner.parser import is_locally_administered
from app.services.device_status import device_status

router = APIRouter(prefix="/api", tags=["devices"])


def _device_out(device: Device, latest: Observation | None, now) -> dict:
    return {
        "id": device.id, "mac": device.mac,
        "mac_randomized": is_locally_administered(device.mac) if device.mac else None,
        "label": device.label, "device_type": device.device_type, "is_known": device.is_known,
        "first_seen": device.first_seen, "last_seen": device.last_seen,
        "status": device_status(device.last_seen, now),
        "ip": latest.ip if latest else None,
        "hostname": latest.hostname if latest else None,
        "vendor": latest.vendor if latest else None,
        "is_allowed_for_port_scan": device.is_allowed_for_port_scan,
        "port_scan_authorized_at": device.port_scan_authorized_at,
    }


@router.get("/devices", response_model=list[DeviceOut])
def list_devices(_user: User = Depends(current_user), db: Session = Depends(get_db)):
    latest_ids = select(func.max(Observation.id)).where(Observation.device_id.is_not(None)).group_by(
        Observation.device_id)
    latest = {o.device_id: o for o in db.exec(select(Observation).where(Observation.id.in_(latest_ids)))}
    now = utcnow()
    devices = db.exec(select(Device).order_by(Device.last_seen.desc())).all()
    return [DeviceOut(**_device_out(d, latest.get(d.id), now)) for d in devices]


def _get_device(db: Session, device_id: int) -> Device:
    device = db.get(Device, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found.")
    return device


def _device_detail(db: Session, device: Device) -> DeviceDetail:
    observations = db.exec(select(Observation).where(Observation.device_id == device.id)
                           .order_by(Observation.id.desc()).limit(50)).all()
    events = db.exec(select(Event).where(Event.device_id == device.id).order_by(Event.id.desc()).limit(50)).all()
    return DeviceDetail(
        **_device_out(device, observations[0] if observations else None, utcnow()),
        observations=[ObservationOut.model_validate(o, from_attributes=True) for o in observations],
        events=[EventOut.model_validate(e, from_attributes=True) for e in events],
    )


@router.get("/devices/{device_id}", response_model=DeviceDetail)
def get_device(device_id: int, _user: User = Depends(current_user), db: Session = Depends(get_db)):
    return _device_detail(db, _get_device(db, device_id))


@router.patch("/devices/{device_id}", response_model=DeviceDetail)
def update_device(device_id: int, body: DeviceUpdate, _user: User = Depends(csrf_user),
                  db: Session = Depends(get_db)):
    device = _get_device(db, device_id)
    changes = body.model_dump(exclude_unset=True)  # only fields the client actually sent
    if changes.get("is_known", False) is None:
        raise HTTPException(status_code=422, detail="is_known must be true or false.")
    for field, value in changes.items():  # fields are limited to the DeviceUpdate allowlist
        setattr(device, field, value)
    if changes.get("is_known"):
        # Marked as known: its open "new device" alert is resolved in the same transaction.
        for event in db.exec(select(Event).where(Event.device_id == device.id, Event.type == EventType.new_device,
                                                 Event.acknowledged.is_(False))):
            event.acknowledged = True
            db.add(event)
    device.updated_at = utcnow()
    db.add(device)
    db.commit()
    db.refresh(device)
    return _device_detail(db, device)


@router.get("/events", response_model=list[EventOut])
def list_events(unacknowledged: bool = False, limit: int = Query(100, ge=1, le=500),
                _user: User = Depends(current_user), db: Session = Depends(get_db)):
    query = select(Event).order_by(Event.id.desc()).limit(limit)
    if unacknowledged:
        query = query.where(Event.acknowledged.is_(False))
    return [EventOut.model_validate(e, from_attributes=True) for e in db.exec(query)]


@router.post("/events/{event_id}/acknowledge", response_model=EventOut)
def acknowledge_event(event_id: int, _user: User = Depends(csrf_user), db: Session = Depends(get_db)):
    event = db.get(Event, event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Event not found.")
    event.acknowledged = True
    db.add(event)
    db.commit()
    db.refresh(event)
    return EventOut.model_validate(event, from_attributes=True)
