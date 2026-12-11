"""ASGI entry point: `app` for uvicorn. Settings come from environment variables and .env.

Start (from the repository root):
    python -m app              (run inside backend\\, uses HOST/PORT from .env, safest)
    uvicorn app.main:app --app-dir backend --no-proxy-headers --reload   (development)
"""

from app.config import load_settings
from app.factory import create_app

app = create_app(load_settings())
