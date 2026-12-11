"""Build the FastAPI app. app/main.py calls create_app() with settings from .env; tests pass their own."""

import logging
from contextlib import asynccontextmanager
from logging.handlers import RotatingFileHandler
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api import auth, devices, dns_insights, port_scans, scans, services, system, users
from app.config import REPO_ROOT, ConfigError, Settings
from app.database.engine import DEFAULT_DB_PATH, DEMO_DB_PATH, create_db_engine, migrate_to_head, utcnow
from app.services import server_metrics
from app.services.auth import LoginRateLimiter
from app.services.scan_manager import ScanManager

logger = logging.getLogger("app")

LOG_FILE = REPO_ROOT / "logs" / "sentinel.log"
FRONTEND_DIST = REPO_ROOT / "frontend" / "dist"
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; object-src 'none'; "
                               "base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
}
# Only for /docs when ENABLE_API_DOCS=true: FastAPI's Swagger page loads its files from cdn.jsdelivr.net
# and uses an inline script.
DOCS_CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "img-src 'self' data: https://fastapi.tiangolo.com; object-src 'none'; base-uri 'none'; "
            "frame-ancestors 'none'")


def setup_logging(log_file: Path | None) -> None:
    """Rotating local log: 1 MB per file, 5 old files kept. Never logs passwords, cookies or tokens."""
    if log_file is None or any(isinstance(h, RotatingFileHandler) for h in logger.handlers):
        return
    log_file.parent.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(log_file, maxBytes=1_000_000, backupCount=5, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


def create_app(settings: Settings, db_path: Path | None = None, log_file: Path | None = LOG_FILE,
               frontend_dist: Path | None = None) -> FastAPI:
    setup_logging(log_file)
    if settings.mock_mode:
        # Synthetic results live in their own database and can never mix with real history.
        if db_path is None:
            db_path = DEMO_DB_PATH
            migrate_to_head(db_path)
        if Path(db_path).resolve() == DEFAULT_DB_PATH.resolve():
            raise ConfigError("SENTINEL_MOCK=1 must not use the real database data/sentinel.db.")
        logger.warning("Mock scan mode: synthetic demo data in %s, Nmap is never started", db_path)
    engine = create_db_engine(db_path)
    manager = ScanManager(engine, settings.scan_timeout_seconds, settings.scan_cooldown_seconds,
                          mock_mode=settings.mock_mode)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        manager.recover_stale_scans()
        logger.info("Home Network Sentinel started")
        yield
        manager.shutdown()
        engine.dispose()
        logger.info("Home Network Sentinel stopped")

    # Interactive docs only with ENABLE_API_DOCS=true (development). No CORS middleware at all:
    # the frontend is served from the same origin, so no cross-origin access is allowed.
    docs = settings.enable_api_docs
    app = FastAPI(title="Home Network Sentinel", lifespan=lifespan, redoc_url=None,
                  docs_url="/docs" if docs else None, openapi_url="/openapi.json" if docs else None)
    app.state.settings = settings
    app.state.engine = engine
    app.state.scan_manager = manager
    app.state.login_limiter = LoginRateLimiter(limit=5, window=60)
    app.state.started_at = utcnow()
    server_metrics.start_cpu_measurement()

    @app.middleware("http")
    async def origin_check_and_headers(request: Request, call_next):
        # Browsers send Origin on cross-site POST/PATCH/...; refuse any origin that is not this app.
        if request.method in UNSAFE_METHODS:
            origin = request.headers.get("origin")
            if (origin is not None and origin not in settings.allowed_origins) or \
                    request.headers.get("sec-fetch-site") == "cross-site":
                response = JSONResponse({"detail": "Cross-origin request refused."}, status_code=403)
            else:
                response = await call_next(request)
        else:
            response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if docs and request.url.path == "/docs":
            response.headers["Content-Security-Policy"] = DOCS_CSP
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    # Only accept our own host names (blocks DNS rebinding). Added last, so it runs first.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_request: Request, exc: StarletteHTTPException):
        detail = exc.detail if isinstance(exc.detail, str) else "Request failed."
        return JSONResponse({"detail": detail}, status_code=exc.status_code, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request: Request, exc: RequestValidationError):
        # Field location and message only. FastAPI's default echoes the input, which could be a password.
        errors = [{"field": ".".join(str(p) for p in e["loc"] if p != "body"), "message": e["msg"]}
                  for e in exc.errors()]
        return JSONResponse({"detail": "Invalid request.", "errors": errors}, status_code=422)

    @app.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception):
        logger.error("Unhandled error on %s %s", request.method, request.url.path, exc_info=exc)
        return JSONResponse({"detail": "Internal server error."}, status_code=500)

    @app.get("/api/health", tags=["health"])
    def health():
        return {"status": "ok", "demo": settings.mock_mode, "port_discovery": settings.enable_port_discovery,
                "dns_insights": settings.dns_insights_enabled}

    app.include_router(auth.router)
    app.include_router(scans.router)
    app.include_router(devices.router)
    app.include_router(port_scans.router)
    app.include_router(services.router)
    app.include_router(dns_insights.router)
    app.include_router(system.router)
    app.include_router(users.router)
    # Registered after every API route, so the frontend fallback can never shadow one.
    if frontend_dist is not None and (frontend_dist / "index.html").is_file():
        serve_frontend(app, frontend_dist)
    return app


def serve_frontend(app: FastAPI, dist: Path) -> None:
    """Serve the built React app (npm run build) on the same origin as the API."""
    dist = dist.resolve()
    app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def frontend(path: str):
        # Unknown API paths get a JSON 404, never the HTML page.
        if path == "api" or path.startswith("api/"):
            raise HTTPException(status_code=404, detail="Not found.")
        file = (dist / path).resolve()
        if path and file.is_file() and file.is_relative_to(dist):  # blocks ../ path traversal
            return FileResponse(file)
        # The app uses #/hash routes, so every other path is the single page. no-cache: always
        # revalidate index.html so a rebuilt frontend is picked up; hashed assets can be cached.
        return FileResponse(dist / "index.html", headers={"Cache-Control": "no-cache"})
