"""Database tables. Schema changes go through Alembic migrations (backend/migrations), never create_all.

Identity rule: a Device row exists only for a valid MAC address. An IP address is never an identity,
it is stored on each Observation. Hosts without a MAC are stored as observations with device_id NULL,
so they are never merged with anything by IP.
"""

from datetime import datetime
from enum import Enum

import sqlalchemy as sa
from sqlmodel import Field, SQLModel

from app.database.engine import utcnow

# Named constraints, so future SQLite migrations (batch mode) can find and change them.
SQLModel.metadata.naming_convention = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

class ScanStatus(str, Enum):
    queued = "queued"
    running = "running"
    done = "done"
    failed = "failed"


class EventType(str, Enum):
    new_device = "new_device"
    ip_changed = "ip_changed"
    hostname_changed = "hostname_changed"
    device_returned = "device_returned"


def _enum(enum_class, name):
    # Stored as text with a CHECK constraint, so the database itself refuses unknown values.
    return sa.Enum(enum_class, name=name, create_constraint=True, native_enum=False, length=20)


class Device(SQLModel, table=True):
    __tablename__ = "devices"

    id: int | None = Field(default=None, primary_key=True)
    # UNIQUE when present. SQLite allows many NULLs in a UNIQUE column.
    mac: str | None = Field(default=None, unique=True, max_length=17)
    label: str | None = Field(default=None, max_length=100)
    device_type: str | None = Field(default=None, max_length=50)
    is_known: bool = Field(default=False)
    # Port discovery permission: only set through the confirmation endpoint, never by PATCH.
    is_allowed_for_port_scan: bool = Field(default=False)
    port_scan_authorized_at: datetime | None = None
    first_seen: datetime
    last_seen: datetime
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow, sa_column_kwargs={"onupdate": utcnow})


class Scan(SQLModel, table=True):
    __tablename__ = "scans"

    id: int | None = Field(default=None, primary_key=True)
    subnet: str = Field(max_length=18, index=True)
    profile: str = Field(max_length=20)
    status: ScanStatus = Field(default=ScanStatus.queued, sa_type=_enum(ScanStatus, "scan_status"))
    started_at: datetime | None = None
    finished_at: datetime | None = None
    error: str | None = Field(default=None, max_length=500)  # Safe user-facing message only


class Observation(SQLModel, table=True):
    """One host seen in one scan: what was observed, exactly as observed."""

    __tablename__ = "observations"

    id: int | None = Field(default=None, primary_key=True)
    scan_id: int = Field(foreign_key="scans.id", ondelete="CASCADE", index=True)
    # NULL when identity cannot safely be determined (no MAC reported).
    device_id: int | None = Field(default=None, foreign_key="devices.id", ondelete="SET NULL", index=True)
    ip: str = Field(max_length=15, index=True)
    mac: str | None = Field(default=None, max_length=17)  # Snapshot of the MAC at observation time
    hostname: str | None = Field(default=None, max_length=253)
    vendor: str | None = Field(default=None, max_length=100)
    observed_at: datetime = Field(default_factory=utcnow)


class Event(SQLModel, table=True):
    __tablename__ = "events"
    # One event of each type per device per scan: the database itself blocks duplicates.
    __table_args__ = (sa.UniqueConstraint("device_id", "scan_id", "type", name="uq_event_device_scan_type"),)

    id: int | None = Field(default=None, primary_key=True)
    device_id: int = Field(foreign_key="devices.id", ondelete="CASCADE", index=True)
    scan_id: int = Field(foreign_key="scans.id", ondelete="CASCADE", index=True)
    type: EventType = Field(sa_type=_enum(EventType, "event_type"))
    detail: str = Field(max_length=500)
    created_at: datetime = Field(default_factory=utcnow)
    acknowledged: bool = Field(default=False)


class PortScan(SQLModel, table=True):
    """Optional port discovery of one authorized device (ENABLE_PORT_DISCOVERY=true)."""

    __tablename__ = "port_scans"

    id: int | None = Field(default=None, primary_key=True)
    device_id: int = Field(foreign_key="devices.id", ondelete="CASCADE", index=True)
    ip: str = Field(max_length=15)  # the address that was scanned, after its MAC was confirmed
    status: ScanStatus = Field(default=ScanStatus.queued, sa_type=_enum(ScanStatus, "port_scan_status"))
    started_at: datetime | None = Field(default=None, index=True)
    finished_at: datetime | None = None
    error: str | None = Field(default=None, max_length=500)  # Safe user-facing message only


class OpenPort(SQLModel, table=True):
    __tablename__ = "open_ports"
    __table_args__ = (sa.UniqueConstraint("port_scan_id", "port", name="uq_open_port_scan_port"),)

    id: int | None = Field(default=None, primary_key=True)
    port_scan_id: int = Field(foreign_key="port_scans.id", ondelete="CASCADE", index=True)
    port: int
    service: str | None = Field(default=None, max_length=50)  # Nmap's guess from its port table; untrusted


class ServiceKind(str, Enum):
    http = "http"
    https = "https"
    tcp = "tcp"


class Service(SQLModel, table=True):
    """A home service the user registered (media server, router page, file share...).

    It belongs to a device (identity by MAC); the address checked is that device's latest observed IP,
    because IPs change. device_id NULL means "This PC" (checked at 127.0.0.1).
    """

    __tablename__ = "services"

    id: int | None = Field(default=None, primary_key=True)
    name: str = Field(max_length=60)
    device_id: int | None = Field(default=None, foreign_key="devices.id", ondelete="CASCADE", index=True)
    kind: ServiceKind = Field(sa_type=_enum(ServiceKind, "service_kind"))
    port: int
    path: str = Field(default="/", max_length=200)  # HTTP(S) only
    created_at: datetime = Field(default_factory=utcnow)
    # Result of the last on-demand check. Checks only run when the user asks.
    last_checked_at: datetime | None = None
    last_up: bool | None = None
    last_detail: str | None = Field(default=None, max_length=100)
    last_response_ms: int | None = None


class User(SQLModel, table=True):
    __tablename__ = "users"

    id: int | None = Field(default=None, primary_key=True)
    username: str = Field(max_length=50, unique=True)
    password_hash: str = Field(max_length=255)  # argon2 hash, never the password
    created_at: datetime = Field(default_factory=utcnow)
    is_active: bool = Field(default=True)  # False = disabled: cannot sign in
    # Admins run scans and manage family accounts. Users from scripts/create_user.py are admins;
    # family members added on the Family page are not.
    is_admin: bool = Field(default=True, sa_column_kwargs={"server_default": sa.true()})


class UserSession(SQLModel, table=True):
    """Login session. Only a SHA-256 hash of the opaque cookie token is stored, never the token."""

    __tablename__ = "sessions"

    token_hash: str = Field(primary_key=True, max_length=64)
    user_id: int = Field(foreign_key="users.id", ondelete="CASCADE", index=True)
    created_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime
    revoked_at: datetime | None = None
