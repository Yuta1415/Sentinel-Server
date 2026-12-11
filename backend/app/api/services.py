"""Home services: register, list, check on demand, and suggestions from port discovery results."""

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import func
from sqlmodel import Session, select

from app.api.deps import csrf_user, current_user, get_db
from app.api.schemas import ServiceCreate, ServiceOut, ServiceSuggestion
from app.database.engine import utcnow
from app.database.models import (
    Device,
    Observation,
    OpenPort,
    PortScan,
    ScanStatus,
    Service,
    ServiceKind,
    User,
)
from app.scanner.subnet import InterfaceDetectionError
from app.services import service_checks

router = APIRouter(prefix="/api/services", tags=["home services"])


def latest_ips(db: Session) -> dict[int, str]:
    """device id -> latest observed IP."""
    latest_ids = select(func.max(Observation.id)).where(Observation.device_id.is_not(None)).group_by(
        Observation.device_id)
    return {o.device_id: o.ip for o in db.exec(select(Observation).where(Observation.id.in_(latest_ids)).order_by(Observation.id))}


def _service_out(service: Service, ips: dict[int, str]) -> ServiceOut:
    address = service_checks.THIS_PC if service.device_id is None else ips.get(service.device_id)
    url = None
    if address and service.kind != ServiceKind.tcp:
        url = f"{service.kind.value}://{address}:{service.port}{service.path}"
    return ServiceOut(**service.model_dump(exclude={"created_at"}), address=address, url=url)


def _list(db: Session) -> list[ServiceOut]:
    ips = latest_ips(db)
    return [_service_out(s, ips) for s in db.exec(select(Service).order_by(Service.name, Service.id))]


@router.get("", response_model=list[ServiceOut])
def list_services(_user: User = Depends(current_user), db: Session = Depends(get_db)):
    return _list(db)


@router.post("", response_model=ServiceOut, status_code=201)
def create_service(body: ServiceCreate, _user: User = Depends(csrf_user), db: Session = Depends(get_db)):
    if body.device_id is not None and db.get(Device, body.device_id) is None:
        raise HTTPException(status_code=422, detail="Device not found.")
    duplicate = db.exec(select(Service).where(Service.device_id == body.device_id if body.device_id is not None
                                              else Service.device_id.is_(None),
                                              Service.port == body.port)).first()
    if duplicate:
        raise HTTPException(status_code=409, detail=f"Port {body.port} on that device is already listed "
                                                    f"as \"{duplicate.name}\".")
    service = Service(**body.model_dump())
    if service.kind == ServiceKind.tcp:
        service.path = "/"
    db.add(service)
    db.commit()
    db.refresh(service)
    return _service_out(service, latest_ips(db))


@router.delete("/{service_id}", status_code=204)
def delete_service(service_id: int, _user: User = Depends(csrf_user), db: Session = Depends(get_db)):
    service = db.get(Service, service_id)
    if service is None:
        raise HTTPException(status_code=404, detail="Service not found.")
    db.delete(service)
    db.commit()
    return Response(status_code=204)


@router.post("/check", response_model=list[ServiceOut])
def check_services(request: Request, _user: User = Depends(csrf_user), db: Session = Depends(get_db)):
    """Check every listed service now. The only time services are contacted."""
    manager = request.app.state.scan_manager
    try:
        interfaces = manager.interfaces()
    except InterfaceDetectionError:
        raise HTTPException(status_code=503, detail="Could not read this PC's network adapters.") from None
    ips = latest_ips(db)
    services = db.exec(select(Service)).all()
    targets = [(s.id, service_checks.allowed_target(ips.get(s.device_id) if s.device_id else None,
                                                    s.device_id is None, interfaces),
                s.kind.value, s.port, s.path) for s in services]
    try:
        results = service_checks.run_checks(targets, manager.mock_mode)
    except service_checks.ChecksBusyError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    now = utcnow()
    for service in services:
        result = results[service.id]
        service.last_checked_at, service.last_up = now, result.up
        service.last_detail, service.last_response_ms = result.detail, result.response_ms
        db.add(service)
    db.commit()
    return _list(db)


@router.get("/suggestions", response_model=list[ServiceSuggestion])
def suggestions(_user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Known services among the open ports of each device's latest finished port scan, minus those
    already listed. Suggestions only: nothing is added until the user confirms."""
    latest = select(func.max(PortScan.id)).where(PortScan.status == ScanStatus.done).group_by(PortScan.device_id)
    scans = {s.id: s.device_id for s in db.exec(select(PortScan).where(PortScan.id.in_(latest)))}
    listed = {(s.device_id, s.port) for s in db.exec(select(Service))}
    result = []
    for port in db.exec(select(OpenPort).where(OpenPort.port_scan_id.in_(list(scans))).order_by(OpenPort.port)):
        device_id = scans[port.port_scan_id]
        if port.port in service_checks.KNOWN_SERVICES and (device_id, port.port) not in listed:
            name, kind = service_checks.KNOWN_SERVICES[port.port]
            result.append(ServiceSuggestion(device_id=device_id, port=port.port, kind=kind, name=name))
    return result
