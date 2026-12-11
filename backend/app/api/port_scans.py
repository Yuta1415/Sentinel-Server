"""Optional port discovery (ENABLE_PORT_DISCOVERY=true). Every route answers 404 while it is off.

The browser only ever sends a device id. The IP, the ports and every Nmap option come from the server:
the device's latest observed IP, Nmap's top 100 TCP ports, fixed arguments (see scanner/runner.py).
"""

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlmodel import Session, select

from app.api.deps import csrf_user, current_user, get_db
from app.api.devices import _device_detail, _get_device
from app.api.schemas import DeviceDetail, OpenPortOut, PortScanOut, PortScanPermission
from app.database.engine import utcnow
from app.database.models import Device, OpenPort, PortScan, User
from app.services.scan_manager import PortScanRefused, ScanBusyError, ScanCooldownError


def port_discovery_enabled(request: Request) -> None:
    if not request.app.state.settings.enable_port_discovery:
        raise HTTPException(status_code=404, detail="Not found.")


router = APIRouter(prefix="/api/devices", tags=["port discovery"], dependencies=[Depends(port_discovery_enabled)])


def _port_scan_out(db: Session, port_scan: PortScan) -> PortScanOut:
    ports = db.exec(select(OpenPort).where(OpenPort.port_scan_id == port_scan.id).order_by(OpenPort.port)).all()
    return PortScanOut(**port_scan.model_dump(exclude={"open_ports"}),
                       open_ports=[OpenPortOut(port=p.port, service=p.service) for p in ports])


@router.post("/{device_id}/port-scan-permission", response_model=DeviceDetail)
def set_permission(device_id: int, body: PortScanPermission, _user: User = Depends(csrf_user),
                   db: Session = Depends(get_db)):
    device: Device = _get_device(db, device_id)
    if body.allowed:
        if not body.confirm_owner:
            raise HTTPException(status_code=422,
                                detail="Confirm that you own this device or have the owner's permission.")
        if not device.mac:
            raise HTTPException(status_code=422, detail="A device without a MAC address cannot be authorized.")
        device.is_allowed_for_port_scan, device.port_scan_authorized_at = True, utcnow()
    else:
        device.is_allowed_for_port_scan, device.port_scan_authorized_at = False, None
    db.add(device)
    db.commit()
    db.refresh(device)
    return _device_detail(db, device)


@router.post("/{device_id}/port-scans", response_model=PortScanOut, status_code=202)
def start_port_scan(device_id: int, request: Request, _user: User = Depends(csrf_user),
                    db: Session = Depends(get_db)):
    try:
        port_scan = request.app.state.scan_manager.start_port_scan(device_id)
    except PortScanRefused as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from None
    except ScanBusyError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except ScanCooldownError as exc:
        raise HTTPException(status_code=429, detail=str(exc),
                            headers={"Retry-After": str(exc.retry_after)}) from None
    return PortScanOut(**port_scan.model_dump(), open_ports=[])


@router.get("/{device_id}/port-scans", response_model=list[PortScanOut])
def list_port_scans(device_id: int, limit: int = Query(20, ge=1, le=100), _user: User = Depends(current_user),
                    db: Session = Depends(get_db)):
    _get_device(db, device_id)
    scans = db.exec(select(PortScan).where(PortScan.device_id == device_id)
                    .order_by(PortScan.id.desc()).limit(limit)).all()
    return [_port_scan_out(db, s) for s in scans]
