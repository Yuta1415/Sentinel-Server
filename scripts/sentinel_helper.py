"""Helper for start.ps1 / stop.ps1 / status.ps1. Not meant to be run by hand.

    python scripts\\sentinel_helper.py check         -> checks Python and packages, reads .env through the
                                                       app's own settings loader, prints non-secret
                                                       settings as JSON (never SESSION_SECRET)
    python scripts\\sentinel_helper.py health URL  -> exit 0 if URL/api/health answers "ok". For https the
                                                       certificate must be the one in data\\tls (verified,
                                                       never skipped)
    python scripts\\sentinel_helper.py interrupt PID  -> sends Ctrl+C to the console of process PID, so the
                                                       server shuts down gracefully (like pressing Ctrl+C)

Messages go to stdout; a non-zero exit code means failure.
"""

import importlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

REQUIRED_MODULES = ["fastapi", "uvicorn", "pydantic", "sqlmodel", "sqlalchemy", "alembic", "defusedxml", "argon2"]


def check() -> int:
    if sys.version_info[:2] != (3, 12):
        print(f"Python 3.12 is required, the virtual environment has {sys.version.split()[0]}.")
        return 1
    for name in REQUIRED_MODULES:
        try:
            importlib.import_module(name)
        except ImportError:
            print(f"Missing Python package '{name}'. Run: python -m pip install -r backend\\requirements.txt")
            return 1

    from app.config import ConfigError, load_settings

    try:
        settings = load_settings()
    except ConfigError as exc:
        print(f"Configuration error: {exc}")
        return 1

    print(json.dumps({
        "host": settings.host,
        "port": settings.port,
        "allow_lan_access": settings.allow_lan_access,
        "mock_mode": settings.mock_mode,
        "https": settings.https,
        "url": settings.base_url,
        "enable_port_discovery": settings.enable_port_discovery,
        "frontend_built": (REPO_ROOT / "frontend" / "dist" / "index.html").is_file(),
    }))
    return 0


def health(url: str, tls_dir: Path = REPO_ROOT / "data" / "tls", timeout: float = 10) -> int:
    """Ask the running server for /api/health. HTTPS is verified against our own certificate, so a wrong
    or outdated certificate (for example after the PC's address changed) is reported, not ignored."""
    import ssl
    import urllib.request

    context = ssl.create_default_context(cafile=str(tls_dir / "cert.pem")) if url.startswith("https://") else None
    try:
        with urllib.request.urlopen(f"{url}/api/health", timeout=timeout, context=context) as response:
            ok = json.loads(response.read(10_000)).get("status") == "ok"
    except (OSError, ValueError) as exc:
        # urllib wraps TLS errors in URLError; the certificate problem is in .reason.
        if isinstance(getattr(exc, "reason", exc), ssl.SSLCertVerificationError):
            print("The HTTPS certificate does not match this address. Make a new one: .\\scripts\\make_certificate.ps1")
        return 1
    return 0 if ok else 1


def interrupt(pid: int) -> int:
    """Ctrl+C for a process in another (hidden) console: attach to that console and send the event.
    Every process on that console is part of the started server (the venv launcher and Python)."""
    import ctypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.FreeConsole()  # leave our own console, so the user's terminal gets nothing
    if not kernel32.AttachConsole(pid):
        print(f"Could not attach to the console of process {pid} (error {ctypes.get_last_error()}).")
        return 1
    kernel32.SetConsoleCtrlHandler(None, True)  # this helper ignores the Ctrl+C it is about to send
    sent = kernel32.GenerateConsoleCtrlEvent(0, 0)  # 0 = CTRL_C_EVENT, 0 = all processes on this console
    kernel32.FreeConsole()
    if not sent:
        print(f"Could not send Ctrl+C (error {ctypes.get_last_error()}).")
        return 1
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "check":
        sys.exit(check())
    if len(sys.argv) == 3 and sys.argv[1] == "health" and sys.argv[2].startswith(("http://", "https://")):
        sys.exit(health(sys.argv[2]))
    if len(sys.argv) == 3 and sys.argv[1] == "interrupt" and sys.argv[2].isdigit():
        sys.exit(interrupt(int(sys.argv[2])))
    print(__doc__)
    sys.exit(2)
