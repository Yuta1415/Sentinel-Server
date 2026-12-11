"""Request and response bodies. Requests forbid unknown fields, so nothing extra (like Nmap
arguments or an executable path) can ever be smuggled in."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.database.models import EventType, ScanStatus, ServiceKind
from app.services.device_status import DeviceStatus

DEVICE_TYPES = ("unknown", "router", "computer", "laptop", "phone", "tablet", "tv", "printer",
                "camera", "smart_home", "game_console", "server", "other")


class StrictRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginRequest(StrictRequest):
    username: str = Field(min_length=1, max_length=50)
    password: str = Field(min_length=1, max_length=1024)


class ChangePasswordRequest(StrictRequest):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=1, max_length=1024)


class LoginResponse(BaseModel):
    username: str
    is_admin: bool
    csrf_token: str


class UserCreate(StrictRequest):
    username: str = Field(min_length=3, max_length=50)
    password: str = Field(min_length=1, max_length=1024)
    is_admin: bool = False


class UserUpdate(StrictRequest):
    is_active: bool | None = None
    is_admin: bool | None = None


class PasswordReset(StrictRequest):
    new_password: str = Field(min_length=1, max_length=1024)


class UserOut(BaseModel):
    id: int
    username: str
    is_admin: bool
    is_active: bool
    created_at: datetime


class ScanRequest(StrictRequest):
    profile: Literal["quick", "standard"]
    network: str = Field(min_length=7, max_length=18, examples=["192.168.1.0/24"])


class DeviceUpdate(StrictRequest):
    """Explicit allowlist of user-editable fields. Everything else is read-only."""

    label: str | None = Field(default=None, max_length=100)
    device_type: Literal[DEVICE_TYPES] | None = None
    is_known: bool | None = None

    @field_validator("label")
    @classmethod
    def clean_label(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if any(ord(c) < 32 or 127 <= ord(c) < 160 for c in value):
            raise ValueError("Label must not contain control characters.")
        return value or None


class ScanOut(BaseModel):
    id: int
    subnet: str
    profile: str
    status: ScanStatus
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None


class ObservationOut(BaseModel):
    scan_id: int
    ip: str
    mac: str | None
    hostname: str | None
    vendor: str | None
    observed_at: datetime


class ScanDetail(ScanOut):
    observations: list[ObservationOut]


class DeviceOut(BaseModel):
    id: int
    mac: str | None
    mac_randomized: bool | None
    label: str | None
    device_type: str | None
    is_known: bool
    first_seen: datetime
    last_seen: datetime
    status: DeviceStatus
    ip: str | None  # From the latest observation; an IP is not an identity
    hostname: str | None
    vendor: str | None
    is_allowed_for_port_scan: bool
    port_scan_authorized_at: datetime | None


class PortScanPermission(StrictRequest):
    """Allow or revoke port discovery for one device. Allowing requires confirm_owner=true."""

    allowed: bool
    confirm_owner: bool = False


class OpenPortOut(BaseModel):
    port: int
    service: str | None


class PortScanOut(BaseModel):
    id: int
    device_id: int
    ip: str
    status: ScanStatus
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None
    open_ports: list[OpenPortOut]


class EventOut(BaseModel):
    id: int
    device_id: int
    scan_id: int
    type: EventType
    detail: str
    created_at: datetime
    acknowledged: bool


class DeviceDetail(DeviceOut):
    observations: list[ObservationOut]
    events: list[EventOut]


class NetworkOut(BaseModel):
    network: str
    interface: str


class ServiceCreate(StrictRequest):
    """A home service to list and check. device_id null = this PC."""

    name: str = Field(min_length=1, max_length=60)
    device_id: int | None = None
    kind: ServiceKind
    port: int = Field(ge=1, le=65535)
    path: str = Field(default="/", max_length=200)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Name must not be empty.")
        if any(ord(c) < 32 or 127 <= ord(c) < 160 for c in value):
            raise ValueError("Name must not contain control characters.")
        return value

    @field_validator("path")
    @classmethod
    def clean_path(cls, value: str) -> str:
        # A plain URL path: starts with "/", no spaces, control characters, scheme or host part.
        if not value.startswith("/") or value.startswith("//") or any(ord(c) <= 32 or ord(c) >= 127 for c in value):
            raise ValueError("Path must start with / and contain no spaces or special characters.")
        return value


class ServiceOut(BaseModel):
    id: int
    name: str
    device_id: int | None
    kind: ServiceKind
    port: int
    path: str
    address: str | None  # what a check uses now: 127.0.0.1, the device's latest IP, or None if unknown
    url: str | None  # link for HTTP(S) services
    last_checked_at: datetime | None
    last_up: bool | None
    last_detail: str | None
    last_response_ms: int | None


class ServiceSuggestion(BaseModel):
    device_id: int
    port: int
    kind: ServiceKind
    name: str
