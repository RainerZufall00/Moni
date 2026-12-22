"""REST-API (OpenAPI unter /api/docs) – Grundlage für eine spätere iOS-App.

Aktuell mit derselben Sitzung wie die Web-UI abgesichert; Bearer-Tokens für
Apps kommen, wenn die App ein Thema wird.
"""

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import __version__, connections, notify
from app.auth import current_user
from app.config import Config, get_config
from app.db import get_session
from app.models import Host, NotificationLog
from app.scheduler import apply_schedule
from app.settings import AppSettings, load_settings, save_settings

router = APIRouter(prefix="/api/v1", tags=["v1"])
docs_router = APIRouter(include_in_schema=False)


class Health(BaseModel):
    status: str
    version: str


class User(BaseModel):
    sub: str | None
    name: str
    email: str
    groups: list[str]


class Notification(BaseModel):
    id: int
    created_at: datetime
    kind: str
    priority: int
    title: str
    ok: bool
    error: str | None

    model_config = {"from_attributes": True}


class SendResult(BaseModel):
    ok: bool
    error: str | None = None


@router.get("/health", response_model=Health)
def health():
    return Health(status="ok", version=__version__)


@router.get("/me", response_model=User)
def me(user: dict = Depends(current_user)):
    return User(**user)


@router.get("/settings", response_model=AppSettings)
def get_settings(user: dict = Depends(current_user), db: Session = Depends(get_session)):
    return load_settings(db)


@router.put("/settings", response_model=AppSettings)
def put_settings(body: AppSettings, request: Request, user: dict = Depends(current_user),
                 db: Session = Depends(get_session), cfg: Config = Depends(get_config)):
    base: Config = request.app.state.cfg
    before = (load_settings(db).ntfy.url or base.ntfy_url).rstrip("/")
    if (body.ntfy.url or base.ntfy_url).rstrip("/") != before:  # Token gehört zum bisherigen Server
        conn = connections.load(db, base)
        if conn.ntfy_token:
            conn.ntfy_token = ""
            connections.save(db, base, conn)
    save_settings(db, body)
    scheduler = getattr(request.app.state, "scheduler", None)
    if scheduler is not None:
        apply_schedule(scheduler, cfg, body)
    return body


@router.get("/notifications", response_model=list[Notification])
def list_notifications(limit: int = 50, user: dict = Depends(current_user), db: Session = Depends(get_session)):
    limit = max(1, min(limit, 500))
    return db.scalars(select(NotificationLog).order_by(NotificationLog.created_at.desc()).limit(limit)).all()


@router.post("/notifications/test", response_model=SendResult)
async def test_notification(user: dict = Depends(current_user), db: Session = Depends(get_session),
                            cfg: Config = Depends(get_config)):
    result = await notify.send(db, notify.resolve_target(cfg, load_settings(db)), kind="test",
                               title="Moni: Test-Push", message="Die Verbindung zu ntfy funktioniert.")
    return SendResult(ok=result.ok, error=result.error)


class HostCVEOut(BaseModel):
    cve: str
    source: str
    fixed_version: str
    urgency: str
    first_seen: datetime

    model_config = {"from_attributes": True}


class HostPackageOut(BaseModel):
    name: str
    source: str
    arch: str
    installed: str
    candidate: str
    origin: str

    model_config = {"from_attributes": True}


class HostOut(BaseModel):
    id: int
    name: str
    stage: int
    last_seen_at: datetime | None
    os_pretty: str
    os_codename: str
    kernel: str
    reboot_required: bool
    updates: int
    open_cves: int


class HostDetailOut(HostOut):
    packages: list[HostPackageOut]
    cves: list[HostCVEOut]


def _host_out(h: Host, detail: bool = False):
    open_cves = [c for c in h.cves if c.resolved_at is None]
    base = dict(id=h.id, name=h.name, stage=h.stage, last_seen_at=h.last_seen_at, os_pretty=h.os_pretty,
                os_codename=h.os_codename, kernel=h.kernel, reboot_required=h.reboot_required,
                updates=len(h.packages), open_cves=len(open_cves))
    if not detail:
        return HostOut(**base)
    return HostDetailOut(**base, packages=h.packages, cves=sorted(open_cves, key=lambda c: c.cve))


@router.get("/hosts", response_model=list[HostOut])
def list_hosts(user: dict = Depends(current_user), db: Session = Depends(get_session)):
    return [_host_out(h) for h in db.scalars(select(Host).order_by(Host.name))]


@router.get("/hosts/{host_id}", response_model=HostDetailOut)
def get_host(host_id: int, user: dict = Depends(current_user), db: Session = Depends(get_session)):
    host = db.get(Host, host_id)
    if host is None:
        raise HTTPException(status_code=404, detail="Host nicht gefunden")
    return _host_out(host, detail=True)


@docs_router.get("/api/openapi.json")
def openapi_schema(request: Request, user: dict = Depends(current_user)):
    return request.app.openapi()


# Swagger UI vom CDN mit fester Version und Prüfsumme: Der Browser verwirft veränderte Dateien.
# Neue Version: openssl dgst -sha384 -binary <Datei aus dem npm-Paket> | base64
SWAGGER = "https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.36.0/"
SWAGGER_FILES = {
    "swagger-ui-bundle.js": "sha384-fUpRgC19yPykTqzdrUbdAg8NTiu16NEKf9U12J+IJWCg8/1mEI8f2+PEIz60Wyd+",
    "swagger-ui.css": "sha384-z/AtSaOHGn5MJ5auAHXUypohywlIWLBZo1jeGmhdpVIbCnFhxAH92cwdV41oyINc",
}


@docs_router.get("/api/docs", response_class=HTMLResponse)
def swagger(user: dict = Depends(current_user)):
    page = get_swagger_ui_html(openapi_url="/api/openapi.json", title="Moni API",
                               swagger_js_url=SWAGGER + "swagger-ui-bundle.js",
                               swagger_css_url=SWAGGER + "swagger-ui.css").body.decode()
    for name, digest in SWAGGER_FILES.items():
        page = page.replace(f'{SWAGGER}{name}"', f'{SWAGGER}{name}" integrity="{digest}" crossorigin="anonymous"')
    return HTMLResponse(page)
