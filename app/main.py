import logging
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from app import __version__, api, auth, ingest, pwa, web, web_containers, web_hosts
from app.auth import NotAuthenticated, not_authenticated_response
from app.config import Config, get_config
from app.db import init_engine, session_factory
from app.scheduler import apply_schedule, create_scheduler, schedule_startup_jobs
from app.settings import load_settings
from app.templating import STATIC_DIR

log = logging.getLogger("moni")

CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self' {oidc}"
)


def _session_secret(cfg: Config) -> str:
    """Secret aus Konfiguration, sonst einmalig erzeugen und im Datenordner ablegen."""
    configured = cfg.session_secret.get_secret_value()
    if configured:
        return configured
    db_path = cfg.database_url.removeprefix("sqlite:///")
    path = Path(db_path).parent / ".session_secret" if cfg.database_url.startswith("sqlite:///") else None
    if path is None or db_path == ":memory:":
        return secrets.token_urlsafe(48)
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.write_text(secrets.token_urlsafe(48))
        path.chmod(0o600)
    return path.read_text().strip()


def create_app(cfg: Config | None = None, *, start_scheduler: bool = True) -> FastAPI:
    cfg = cfg or get_config()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # keine Request-Zeilen (URLs) im Log
    if cfg.auth_disabled:
        log.warning("MONI_AUTH_DISABLED ist gesetzt – Login abgeschaltet. Nur für die Entwicklung!")

    init_engine(cfg.database_url)
    from app import containers, synology

    containers.register()
    synology.register()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        scheduler = None
        if start_scheduler:
            scheduler = create_scheduler(cfg)
            with session_factory()() as session:
                apply_schedule(scheduler, cfg, load_settings(session))
            schedule_startup_jobs(scheduler, cfg)
            scheduler.start()
        app.state.scheduler = scheduler
        yield
        if scheduler is not None:
            scheduler.shutdown(wait=False)

    app = FastAPI(
        title="Moni",
        version=__version__,
        description="Homelab Update-Dashboard (nur lesend)",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,  # nur nach Login, siehe api.docs_router
        lifespan=lifespan,
    )
    app.dependency_overrides[get_config] = lambda: cfg
    app.state.cfg = cfg

    https = (cfg.base_url or "").startswith("https://")
    app.add_middleware(
        SessionMiddleware,
        secret_key=_session_secret(cfg),
        session_cookie="moni_session",
        max_age=cfg.session_days * 24 * 3600,
        same_site="lax",
        https_only=https,
    )

    oidc_origin = ""
    if cfg.oidc_issuer:
        parts = urlsplit(cfg.oidc_issuer)
        oidc_origin = f"{parts.scheme}://{parts.netloc}"
    csp = CSP.format(oidc=oidc_origin).strip()

    @app.middleware("http")
    async def security(request: Request, call_next):
        # Einfacher CSRF-Schutz zusätzlich zu SameSite=Lax: fremde Origins abweisen.
        if request.url.path == "/api/v1/ingest":
            length = request.headers.get("content-length", "")
            if length.isdigit() and int(length) > ingest.MAX_BODY:
                return PlainTextResponse("Zu groß", status_code=413)
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin")
            if origin and urlsplit(origin).netloc != request.headers.get("host"):
                return PlainTextResponse("Fremde Herkunft abgelehnt", status_code=403)
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("X-Frame-Options", "DENY")
        if not request.url.path.startswith("/api/docs"):
            response.headers.setdefault("Content-Security-Policy", csp)
        if request.url.path.startswith("/static/"):
            response.headers.setdefault("Cache-Control", "public, max-age=604800")
        elif "Cache-Control" not in response.headers:
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(NotAuthenticated)
    async def _not_authenticated(request: Request, _exc: NotAuthenticated):
        return not_authenticated_response(request)

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return JSONResponse({"status": "ok"})

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    app.include_router(pwa.router)
    app.include_router(auth.router)
    app.include_router(api.router)
    app.include_router(api.docs_router)
    app.include_router(ingest.router)
    app.include_router(web_hosts.router)
    app.include_router(web_containers.router)
    app.include_router(web.router)
    return app
