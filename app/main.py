import logging
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from app import __version__, api, auth, i18n, ingest, pwa, repos, secretbox, web, web_containers, web_hosts, web_repos, web_setup
from app.auth import NotAuthenticated, not_authenticated_response
from app.config import Config, get_config
from app.connections import effective_config
from app.db import get_session, init_engine, session_factory
from app.scheduler import apply_schedule, create_scheduler, schedule_startup_jobs
from app.settings import load_settings, request_language
from app.templating import STATIC_DIR

log = logging.getLogger("moni")

CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self' {oidc}"
)


def create_app(cfg: Config | None = None, *, start_scheduler: bool = True) -> FastAPI:
    cfg = cfg or get_config()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # keine Request-Zeilen (URLs) im Log
    if cfg.auth_disabled:
        log.warning("MONI_AUTH_DISABLED ist gesetzt – Login abgeschaltet. Nur für die Entwicklung!")

    if cfg.oidc_configured and not cfg.auth_disabled and not cfg.allowed_groups:
        log.warning("MONI_OIDC_ALLOWED_GROUPS ist leer – jeder Pocket-ID-Benutzer darf sich anmelden "
                    "und Zugangsdaten ändern. Besser auf eine Gruppe beschränken.")

    init_engine(cfg.database_url)
    from app import containers, synology

    containers.register()
    synology.register()
    repos.register()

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
    def effective_cfg(db: Session = Depends(get_session)) -> Config:
        # Umgebung + in der Oberfläche gepflegte Verbindungen (Login-Daten nur aus der Umgebung)
        return effective_config(db, cfg)

    app.dependency_overrides[get_config] = effective_cfg
    app.state.cfg = cfg

    https = (cfg.base_url or "").startswith("https://")
    app.add_middleware(
        SessionMiddleware,
        secret_key=secretbox.session_secret(cfg),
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

    @app.middleware("http")
    async def language(request: Request, call_next):
        # Sprache der Oberfläche: Einstellung, bei „automatisch“ der Browser (Accept-Language)
        if request.url.path.startswith("/static/") or request.url.path == "/api/v1/ingest":
            return await call_next(request)
        with session_factory()() as session:
            lang = request_language(session, request.headers.get("accept-language"))
        token = i18n.set_language(lang)
        try:
            response = await call_next(request)
        finally:
            i18n.reset(token)
        response.headers.setdefault("Content-Language", lang)
        response.headers.setdefault("Vary", "Accept-Language")
        return response

    # Ganz außen: Push-Endpunkt prüft Token und Größe, bevor irgendetwas den Body liest
    app.add_middleware(ingest.IngestGuard)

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
    app.include_router(web_setup.router)
    app.include_router(web_repos.router)
    app.include_router(web.router)
    return app
