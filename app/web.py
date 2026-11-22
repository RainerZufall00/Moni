"""Server-gerenderte Web-UI (Jinja + htmx)."""

from datetime import datetime
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app import notify
from app.auth import current_user, optional_user, safe_next
from app.config import Config, get_config
from app.db import get_session
from app.debian import URGENCY_RANK
from app.models import Host, HostCVE, NotificationLog
from app.scheduler import REPORT_JOB, apply_schedule, run_daily_report
from app.settings import (
    PRIORITY_LABELS,
    RULE_TEXTS,
    STAGE_LABELS,
    AppSettings,
    form_to_dict,
    load_settings,
    merge_invalid,
    save_settings,
)
from app.templating import local_dt, templates

router = APIRouter(include_in_schema=False)

KIND_LABELS = {"test": "Test", "report": "Sammelbericht", "kev": "KEV", "high_risk": "Hohes Risiko",
               "image": "Neues Image", "dsm": "DSM-Advisory", "stale": "Host still"}


def next_report_text(request: Request) -> str | None:
    scheduler = getattr(request.app.state, "scheduler", None)
    job = scheduler.get_job(REPORT_JOB) if scheduler else None
    # Vor dem Start des Schedulers haben Jobs noch keinen next_run_time
    next_run = getattr(job, "next_run_time", None) if job else None
    return local_dt(next_run) if next_run else None


def render(request: Request, name: str, ctx: dict, **kwargs) -> HTMLResponse:
    return templates.TemplateResponse(request, name, ctx, **kwargs)


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, next: str | None = None, error: str | None = None,
               logged_out: str | None = None, cfg: Config = Depends(get_config),
               user: dict | None = Depends(optional_user)):
    message, kind = None, "info"
    if error == "forbidden":
        message, kind = "Dein Konto ist für Moni nicht freigegeben (Gruppe fehlt).", "crit"
    elif error == "oidc":
        message, kind = "Anmeldung bei Pocket ID fehlgeschlagen. Bitte erneut versuchen.", "crit"
    elif logged_out:
        message = "Du bist abgemeldet."
    return render(request, "login.html", {
        "user": user, "next": safe_next(next) if next else None, "message": message,
        "message_kind": kind, "oidc_configured": cfg.oidc_configured,
    })


@router.get("/offline", response_class=HTMLResponse)
def offline_page(request: Request):
    return render(request, "offline.html", {"user": None})


@router.get("/", response_class=HTMLResponse)
def dashboard(request: Request, user: dict = Depends(current_user), db: Session = Depends(get_session),
              cfg: Config = Depends(get_config)):
    from app.web_hosts import STAGE_BADGE, STAGE_SHORT, URGENCY_BADGE, URGENCY_LABEL, host_view

    settings = load_settings(db)
    pushes = db.scalars(select(NotificationLog).order_by(NotificationLog.created_at.desc()).limit(5)).all()
    stand = datetime.now(ZoneInfo(cfg.timezone)).strftime("Stand %H:%M")
    hosts = db.scalars(select(Host).order_by(Host.name)
                       .options(selectinload(Host.packages), selectinload(Host.cves))).all()
    views = sorted((host_view(h, settings) for h in hosts),
                   key=lambda v: ({"still": 0, "ok": 1, "wartet": 2}[v.status], v.host.name))
    open_cves = db.execute(
        select(HostCVE, Host).join(Host).where(HostCVE.resolved_at.is_(None))
    ).all()
    open_cves.sort(key=lambda r: (r.Host.stage, URGENCY_RANK.get(r.HostCVE.urgency, 9), r.HostCVE.first_seen))
    return render(request, "dashboard.html", {
        "user": user, "active": "risk", "page_title": "Risiko", "settings": settings, "pushes": pushes,
        "counts": {"kev": None, "high": None, "report": len(open_cves), "unfixed": None},
        "next_report": next_report_text(request) if settings.report.enabled else None,
        "stand": stand, "views": views, "cve_rows": open_cves[:50], "cve_more": max(0, len(open_cves) - 50),
        "stage_short": STAGE_SHORT, "stage_badge": STAGE_BADGE,
        "urgency_label": URGENCY_LABEL, "urgency_badge": URGENCY_BADGE,
    })


@router.get("/container", response_class=HTMLResponse)
def containers(request: Request, user: dict = Depends(current_user)):
    return render(request, "placeholder.html", {
        "user": user, "active": "containers", "page_title": "Container",
        "subtitle": "Dockhand-Umgebungen und Image-Vergleich",
        "empty_icon": "box", "empty_title": "Noch nicht angebunden",
        "empty_text": "Dockhand und der Trivy-Vergleich folgen in einem späteren Schritt.",
    })


@router.get("/pushes", response_class=HTMLResponse)
def pushes(request: Request, user: dict = Depends(current_user), db: Session = Depends(get_session)):
    rows = db.scalars(select(NotificationLog).order_by(NotificationLog.created_at.desc()).limit(200)).all()
    return render(request, "pushes.html", {
        "user": user, "active": "pushes", "page_title": "Pushes", "pushes": rows, "kind_labels": KIND_LABELS,
    })


def _settings_ctx(request: Request, cfg: Config, s: AppSettings, **extra) -> dict:
    return {
        "s": s,
        "priority_labels": PRIORITY_LABELS,
        "stage_labels": STAGE_LABELS,
        "rule_texts": RULE_TEXTS,
        "next_report": next_report_text(request) if s.report.enabled else None,
        "defaults": {
            "ntfy_url": cfg.ntfy_url,
            "ntfy_topic": cfg.ntfy_topic,
            "ntfy_token_set": bool(cfg.ntfy_token.get_secret_value()),
            "timezone": cfg.timezone,
        },
        **extra,
    }


@router.get("/einstellungen", response_class=HTMLResponse)
def settings_page(request: Request, user: dict = Depends(current_user), db: Session = Depends(get_session),
                  cfg: Config = Depends(get_config)):
    ctx = _settings_ctx(request, cfg, load_settings(db), user=user, active="settings", page_title="Einstellungen")
    return render(request, "settings.html", ctx)


@router.post("/einstellungen", response_class=HTMLResponse)
async def settings_save(request: Request, user: dict = Depends(current_user), db: Session = Depends(get_session),
                        cfg: Config = Depends(get_config)):
    form = await request.form()
    data = form_to_dict(form)
    try:
        new = AppSettings.model_validate(data)
    except ValidationError as exc:
        errors = {".".join(str(p) for p in e["loc"]): e["msg"].removeprefix("Value error, ") for e in exc.errors()}
        shown = merge_invalid(data, load_settings(db), [tuple(e["loc"]) for e in exc.errors()])
        return render(request, "_settings_form.html", _settings_ctx(request, cfg, shown, errors=errors))
    save_settings(db, new)
    scheduler = getattr(request.app.state, "scheduler", None)
    if scheduler is not None:
        apply_schedule(scheduler, cfg, new)
    return render(request, "_settings_form.html", _settings_ctx(request, cfg, new, saved=True))


def _toast(request: Request, ok: bool, text: str) -> HTMLResponse:
    return render(request, "_toast.html", {"ok": ok, "text": text})


@router.post("/einstellungen/test-push", response_class=HTMLResponse)
async def settings_test_push(request: Request, user: dict = Depends(current_user),
                             db: Session = Depends(get_session), cfg: Config = Depends(get_config)):
    settings = load_settings(db)
    result = await notify.send(
        db, notify.resolve_target(cfg, settings), kind="test", title="Moni: Test-Push",
        message="Die Verbindung zu ntfy funktioniert.", priority=3, tags=["white_check_mark"],
        click=cfg.base_url or None,
    )
    return _toast(request, result.ok, "Test-Push gesendet." if result.ok else result.error or "Fehler")


@router.post("/einstellungen/bericht-senden", response_class=HTMLResponse)
async def settings_send_report(request: Request, user: dict = Depends(current_user),
                               cfg: Config = Depends(get_config)):
    result = await run_daily_report(cfg, force=True)
    ok = bool(result and result.ok)
    return _toast(request, ok, "Sammelbericht gesendet." if ok else (result.error if result else "Fehler"))
