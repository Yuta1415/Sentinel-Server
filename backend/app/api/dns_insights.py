""""Sites visited": per-device site lookups from your AdGuard Home query log. Read-only, nothing stored."""

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlmodel import Session

from app.api.deps import current_user, get_db
from app.api.services import latest_ips
from app.database.models import User
from app.services import dns_insights

router = APIRouter(prefix="/api/dns-insights", tags=["sites visited"])


class SiteOut(BaseModel):
    site: str
    count: int
    last_seen: datetime | None


class ClientOut(BaseModel):
    client_ip: str
    client_name: str
    device_id: int | None  # matched by the device's latest scanned IP; None if no device has that IP
    queries: int
    sites: list[SiteOut]


class DnsInsightsOut(BaseModel):
    source: str
    entries: int
    oldest: datetime | None
    clients: list[ClientOut]


@router.get("", response_model=DnsInsightsOut)
def sites_visited(request: Request, _user: User = Depends(current_user), db: Session = Depends(get_db)):
    settings = request.app.state.settings
    if not settings.dns_insights_enabled:
        raise HTTPException(status_code=404, detail="Not found")
    if settings.mock_mode:
        log, source = dns_insights.mock_query_log(), "demo"
    else:
        try:
            log = dns_insights.fetch_query_log(settings.adguard_url, settings.adguard_username,
                                               settings.adguard_password)
        except dns_insights.DnsInsightsError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from None
        source = "AdGuard Home"
    try:
        oldest, entries, clients = dns_insights.summarize(log)
    except dns_insights.DnsInsightsError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from None
    device_by_ip = {ip: device_id for device_id, ip in latest_ips(db).items()}  # newest observation wins
    return DnsInsightsOut(source=source, entries=entries, oldest=oldest, clients=[
        ClientOut(client_ip=c.client_ip, client_name=c.client_name, device_id=device_by_ip.get(c.client_ip),
                  queries=c.queries, sites=[SiteOut(**vars(s)) for s in dns_insights.top_sites(c)])
        for c in clients])
