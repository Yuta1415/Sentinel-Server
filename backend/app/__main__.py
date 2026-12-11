"""Start the server with the HOST and PORT from .env (this is what scripts\\start.ps1 runs):

    cd backend
    python -m app

Server messages (startup, errors, requests) go to the console and to logs\\server.log, so a server
started in the background by start.ps1 still leaves a readable log.
"""

import logging
import sys
from logging.handlers import RotatingFileHandler

import uvicorn

from app.config import REPO_ROOT, ConfigError, load_settings

try:
    settings = load_settings()
except ConfigError as exc:
    sys.exit(f"Configuration error: {exc}")

log_dir = REPO_ROOT / "logs"
log_dir.mkdir(exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    handlers=[logging.StreamHandler(),
              RotatingFileHandler(log_dir / "server.log", maxBytes=1_000_000, backupCount=3, encoding="utf-8")],
)

if sys.platform == "win32":
    # Windows passes "ignore Ctrl+C" from a parent process to its children. Restore normal Ctrl+C
    # handling, so scripts\stop.ps1 can always ask the server to shut down gracefully.
    import ctypes

    ctypes.windll.kernel32.SetConsoleCtrlHandler(None, False)

# proxy_headers=False: never trust X-Forwarded-For / X-Forwarded-Proto. There is no proxy in front
# of this app, and trusting those headers would let anyone fake their IP to dodge the login limit.
# No reload: this is the normal way to run the app. log_config=None: use the logging set up above.
# HTTPS=true: TLS with the certificate from scripts\make_certificate.ps1 (checked by load_settings).
tls = {"ssl_certfile": str(settings.tls_dir / "cert.pem"), "ssl_keyfile": str(settings.tls_dir / "key.pem")} \
    if settings.https else {}
uvicorn.run("app.main:app", host=settings.host, port=settings.port, proxy_headers=False,
            server_header=False, log_config=None, **tls)
