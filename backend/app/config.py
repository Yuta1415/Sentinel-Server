"""Settings from environment variables and the .env file in the repository root.

Real environment variables win over .env. Startup fails with a clear message if a setting is
missing, invalid, or unsafe (weak secret, LAN binding without ALLOW_LAN_ACCESS=true).
"""

import ipaddress
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ENV_FILE = REPO_ROOT / ".env"

MIN_SECRET_LENGTH = 32
PLACEHOLDER_MARKERS = ("change-me", "changeme", "replace", "example", "secret")


class ConfigError(ValueError):
    """Invalid configuration. The app refuses to start."""


@dataclass(frozen=True)
class Settings:
    host: str
    port: int
    session_secret: str
    scan_cooldown_seconds: int
    scan_timeout_seconds: int
    allow_lan_access: bool
    enable_api_docs: bool = False  # development only: /docs and /openapi.json
    mock_mode: bool = False  # SENTINEL_MOCK=1: synthetic devices, separate demo database, no Nmap
    enable_port_discovery: bool = False  # optional port discovery of authorized devices; off by default

    @property
    def allowed_hosts(self) -> list[str]:
        """Host header values accepted (blocks DNS-rebinding attacks from web pages)."""
        hosts = ["127.0.0.1", "localhost"]
        if self.allow_lan_access and self.host not in hosts:
            hosts.append(self.host)
        return hosts

    @property
    def allowed_origins(self) -> set[str]:
        return {f"http{s}://{h}:{self.port}" for h in self.allowed_hosts for s in ("", "s")}


def read_env_file(path: Path) -> dict[str, str]:
    """Minimal .env reader: KEY=VALUE lines, # comments, optional surrounding quotes."""
    values = {}
    if not path.is_file():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def _int(values, name, default, low, high) -> int:
    raw = values.get(name, str(default))
    try:
        number = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be a whole number, got {raw!r}.") from None
    if not low <= number <= high:
        raise ConfigError(f"{name} must be between {low} and {high}, got {number}.")
    return number


def _bool(values, name, default: bool) -> bool:
    raw = values.get(name, str(default)).strip().lower()
    if raw in ("true", "1", "yes"):
        return True
    if raw in ("false", "0", "no"):
        return False
    raise ConfigError(f"{name} must be true or false, got {raw!r}.")


def check_secret(secret: str) -> None:
    lowered = secret.lower()
    if (len(secret) < MIN_SECRET_LENGTH or len(set(secret)) < 10
            or any(marker in lowered for marker in PLACEHOLDER_MARKERS)):
        raise ConfigError(
            f"SESSION_SECRET is missing or weak (need {MIN_SECRET_LENGTH}+ random characters). Generate one:\n"
            '  python -c "import secrets; print(secrets.token_urlsafe(48))"\n'
            "and put it in .env as SESSION_SECRET=...")


def load_settings(environ: Mapping[str, str] | None = None, env_file: Path | None = ENV_FILE) -> Settings:
    values = read_env_file(env_file) if env_file else {}
    values.update(os.environ if environ is None else environ)

    host = values.get("HOST", "127.0.0.1").strip()
    allow_lan = _bool(values, "ALLOW_LAN_ACCESS", False)
    try:
        host_ip = ipaddress.ip_address(host)
    except ValueError:
        raise ConfigError(f"HOST must be an IP address, got {host!r}.") from None
    if host_ip.is_unspecified:
        raise ConfigError("HOST=0.0.0.0 is not allowed. Use 127.0.0.1, or this PC's LAN IP with ALLOW_LAN_ACCESS=true.")
    if not host_ip.is_loopback and not allow_lan:
        raise ConfigError(f"HOST={host} would expose the app to your network. "
                          "Set ALLOW_LAN_ACCESS=true only if you really want that.")
    if allow_lan and not host_ip.is_private:
        raise ConfigError("HOST must be a private LAN address. Never expose this app to the internet.")

    enable_docs = _bool(values, "ENABLE_API_DOCS", False)
    if enable_docs and allow_lan:
        raise ConfigError("ENABLE_API_DOCS=true is only allowed without LAN access (development on this PC).")

    secret = values.get("SESSION_SECRET", "")
    check_secret(secret)

    return Settings(
        host=host,
        port=_int(values, "PORT", 8000, 1024, 65535),
        session_secret=secret,
        scan_cooldown_seconds=_int(values, "SCAN_COOLDOWN_SECONDS", 60, 0, 86400),
        scan_timeout_seconds=_int(values, "SCAN_TIMEOUT_SECONDS", 300, 10, 600),
        allow_lan_access=allow_lan,
        enable_api_docs=enable_docs,
        mock_mode=_bool(values, "SENTINEL_MOCK", False),
        enable_port_discovery=_bool(values, "ENABLE_PORT_DISCOVERY", False),
    )
