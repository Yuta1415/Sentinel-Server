"""Small builders for synthetic test data."""

from ipaddress import IPv4Address
from pathlib import Path

from alembic import command
from alembic.config import Config

from app.database.engine import DEFAULT_DB_PATH, utcnow
from app.database.models import Device
from app.scanner.models import Device as ScannedDevice

ALEMBIC_INI = Path(__file__).resolve().parents[2] / "alembic.ini"


def migrate(db_path: Path, revision: str = "head") -> Config:
    """Build a database with the real Alembic migrations. Refuses the real data/sentinel.db."""
    assert Path(db_path).resolve() != DEFAULT_DB_PATH.resolve(), "tests must never use data/sentinel.db"
    cfg = Config(str(ALEMBIC_INI))
    cfg.attributes["db_path"] = db_path
    cfg.attributes["configure_logger"] = False
    command.upgrade(cfg, revision)
    return cfg


def make_device(mac: str) -> Device:
    now = utcnow()
    return Device(mac=mac, first_seen=now, last_seen=now)


def found(ip: str, mac: str | None = None, hostname: str | None = None, vendor: str | None = None) -> ScannedDevice:
    """A scanner result as the parser would produce it."""
    randomized = None if mac is None else bool(int(mac[:2], 16) & 0x02)
    return ScannedDevice(ip=IPv4Address(ip), mac=mac, vendor=None if randomized else vendor,
                         hostname=hostname, mac_randomized=randomized)


def settings_for_tests(**overrides):
    """Valid settings with a random secret, without reading .env or the real environment."""
    import secrets

    from app.config import Settings

    values = {"host": "127.0.0.1", "port": 8000, "session_secret": secrets.token_urlsafe(48),
              "scan_cooldown_seconds": 60, "scan_timeout_seconds": 60, "allow_lan_access": False}
    values.update(overrides)
    return Settings(**values)
