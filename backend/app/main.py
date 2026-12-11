"""ASGI entry point: `app` for uvicorn. Settings come from environment variables and .env.

Start (from the repository root):
    python -m app              (run inside backend\\, uses HOST/PORT from .env, safest)
    uvicorn app.main:app --app-dir backend --no-proxy-headers --reload   (development)
"""

from app.config import ConfigError, load_settings
from app.factory import FRONTEND_DIST, create_app

try:
    app = create_app(load_settings(), frontend_dist=FRONTEND_DIST)
except ConfigError as exc:
    # A clear one-line message instead of a long traceback.
    raise SystemExit(f"Configuration error: {exc}") from None
