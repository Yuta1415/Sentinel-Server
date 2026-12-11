"""System status for the Settings page: what is installed, which options are on, and why MAC
addresses may be missing. Read-only; nothing here starts a process."""

import ctypes
import os
import sys
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy import func
from sqlmodel import Session, select

from app.api.deps import current_user, get_db
from app.database.models import Device, Observation, Scan, ScanStatus, User
from app.scanner.runner import find_nmap
from app.services.backup import latest_backup

router = APIRouter(prefix="/api/system", tags=["system"])


class SystemOut(BaseModel):
    nmap_found: bool
    npcap_library_found: bool  # wpcap.dll present; the last scan's MAC count is the real proof
    running_as_admin: bool
    demo_mode: bool
    port_discovery: bool
    sites_visited: bool
    lan_access: bool
    address: str
    devices: int
    database_mb: float
    last_backup_at: datetime | None
    last_scan_hosts: int | None  # hosts in the latest finished scan
    last_scan_hosts_with_mac: int | None


def _is_admin() -> bool:
    if sys.platform == "win32":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    return os.geteuid() == 0


@router.get("", response_model=SystemOut)
def system_status(request: Request, _user: User = Depends(current_user), db: Session = Depends(get_db)):
    settings = request.app.state.settings
    db_file = Path(request.app.state.engine.url.database)
    last = db.exec(select(Scan).where(Scan.status == ScanStatus.done).order_by(Scan.id.desc())).first()
    hosts = with_mac = None
    if last is not None:
        hosts = db.exec(select(func.count()).select_from(Observation).where(Observation.scan_id == last.id)).one()
        with_mac = db.exec(select(func.count()).select_from(Observation).where(
            Observation.scan_id == last.id, Observation.mac.is_not(None))).one()
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    return SystemOut(
        nmap_found=find_nmap() is not None,
        npcap_library_found=(Path(system_root) / "System32" / "Npcap" / "wpcap.dll").is_file(),
        running_as_admin=_is_admin(),
        demo_mode=settings.mock_mode,
        port_discovery=settings.enable_port_discovery,
        sites_visited=settings.dns_insights_enabled,
        lan_access=settings.allow_lan_access,
        address=f"http://{settings.host}:{settings.port}",
        devices=db.exec(select(func.count()).select_from(Device)).one(),
        database_mb=round(db_file.stat().st_size / 1_048_576, 2) if db_file.is_file() else 0.0,
        last_backup_at=latest_backup(),
        last_scan_hosts=hosts,
        last_scan_hosts_with_mac=with_mac,
    )
