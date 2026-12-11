"""Start the server with the HOST and PORT from .env:

    cd backend
    python -m app
"""

import sys

import uvicorn

from app.config import ConfigError, load_settings

try:
    settings = load_settings()
except ConfigError as exc:
    sys.exit(f"Configuration error: {exc}")

# proxy_headers=False: never trust X-Forwarded-For / X-Forwarded-Proto. There is no proxy in front
# of this app, and trusting those headers would let anyone fake their IP to dodge the login limit.
uvicorn.run("app.main:app", host=settings.host, port=settings.port, proxy_headers=False,
            server_header=False, log_level="info")
