"""Scans: list, detail, start one. Plus the server-detected networks the user may choose from."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlmodel import Session, select

from app.api.deps import csrf_user, current_user, get_db
from app.api.schemas import NetworkOut, ObservationOut, ScanDetail, ScanOut, ScanRequest
from app.database.models import Observation, Scan, User
from app.scanner.subnet import InterfaceDetectionError, InvalidNetworkError, candidate_networks
from app.services import scan_manager
from app.services.scan_manager import ScanBusyError, ScanCooldownError

router = APIRouter(prefix="/api", tags=["scans"])


@router.get("/networks", response_model=list[NetworkOut])
def networks(_user: User = Depends(current_user)):
    """Candidate home networks detected on this PC. Suggestions only; nothing is scanned."""
    try:
        interfaces = scan_manager.detect_interfaces()
    except InterfaceDetectionError:
        raise HTTPException(status_code=503, detail="Could not read this PC's network adapters.") from None
    result = []
    for network in candidate_networks(interfaces):
        alias = next(i.alias for i in interfaces if i.candidate and network.subnet_of(i.network))
        result.append(NetworkOut(network=str(network), interface=alias))
    return result


@router.post("/scans", response_model=ScanOut, status_code=202)
def start_scan(body: ScanRequest, request: Request, _user: User = Depends(csrf_user)):
    try:
        scan = request.app.state.scan_manager.start_scan(body.network, body.profile)
    except InvalidNetworkError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except InterfaceDetectionError:
        raise HTTPException(status_code=503, detail="Could not read this PC's network adapters.") from None
    except ScanBusyError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except ScanCooldownError as exc:
        raise HTTPException(status_code=429, detail=str(exc),
                            headers={"Retry-After": str(exc.retry_after)}) from None
    return ScanOut.model_validate(scan, from_attributes=True)


@router.get("/scans", response_model=list[ScanOut])
def list_scans(limit: int = Query(50, ge=1, le=200), _user: User = Depends(current_user),
               db: Session = Depends(get_db)):
    scans = db.exec(select(Scan).order_by(Scan.id.desc()).limit(limit)).all()
    return [ScanOut.model_validate(s, from_attributes=True) for s in scans]


@router.get("/scans/{scan_id}", response_model=ScanDetail)
def get_scan(scan_id: int, _user: User = Depends(current_user), db: Session = Depends(get_db)):
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    observations = db.exec(select(Observation).where(Observation.scan_id == scan_id).order_by(Observation.id)).all()
    return ScanDetail(**ScanOut.model_validate(scan, from_attributes=True).model_dump(),
                      observations=[ObservationOut.model_validate(o, from_attributes=True) for o in observations])
