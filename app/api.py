"""REST-API (OpenAPI unter /api/docs) – Grundlage für eine spätere iOS-App.

Aktuell mit derselben Sitzung wie die Web-UI abgesichert; Bearer-Tokens für
Apps kommen, wenn die App ein Thema wird.
"""

from datetime import datetime

from fastapi import APIRouter, Depends, Request
from fastapi.openapi.docs import get_swagger_ui_html
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import __version__, notify
from app.auth import current_user
from app.config import Config, get_config
from app.db import get_session
from app.models import NotificationLog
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


@docs_router.get("/api/docs")
def swagger(user: dict = Depends(current_user)):
    return get_swagger_ui_html(openapi_url="/api/openapi.json", title="Moni API")
