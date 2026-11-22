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
from app import rules
from app.models import Host, NotificationLog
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


# Container-Quelle trägt hier die Zahl offener CVEs ohne Fix bei (nur Anzeige)
UNFIXED_PROVIDERS: list = []


def unfixed_count(db: Session) -> int | None:
    if not UNFIXED_PROVIDERS:
        return None
    return sum(p(db) for p in UNFIXED_PROVIDERS)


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
    data = rules.summary(db, settings)
    findings = data["findings"]
    return render(request, "dashboard.html", {
        "user": user, "active": "risk", "page_title": "Risiko", "settings": settings, "pushes": pushes,
        "counts": {"kev": data["counts"]["kev"], "high": data["counts"]["high"],
                   "report": data["counts"]["report"], "unfixed": unfixed_count(db)},
        "next_report": next_report_text(request) if settings.report.enabled else None,
        "stand": stand, "views": views, "findings": findings[:60], "more": max(0, len(findings) - 60),
        "states": data["states"], "classify": lambda f: rules.classify(f, settings),
        "instant": lambda f: rules.instant_level(f, settings),
        "stage_short": STAGE_SHORT, "stage_badge": STAGE_BADGE,
        "urgency_label": URGENCY_LABEL, "urgency_badge": URGENCY_BADGE,
    })


@router.get("/cve/{cve_id}", response_class=HTMLResponse)
def cve_detail(cve_id: str, request: Request, user: dict = Depends(current_user), db: Session = Depends(get_session)):
    from fastapi import HTTPException

    from app.models import CveInfo, DebianCVE, KevEntry, NotificationState
    from app.web_hosts import STAGE_BADGE

    cve_id = cve_id.upper()
    if not cve_id.startswith("CVE-") or len(cve_id) > 32:
        raise HTTPException(status_code=404)
    settings = load_settings(db)
    findings = [f for f in rules.all_findings(db) if f.cve == cve_id]
    info = db.get(CveInfo, cve_id)
    kev = db.get(KevEntry, cve_id)
    debian_cve = db.get(DebianCVE, cve_id)
    states = {n.subject: n for n in db.scalars(select(NotificationState).where(NotificationState.item == cve_id))}
    if not findings and info is None and kev is None and debian_cve is None:
        raise HTTPException(status_code=404, detail="CVE unbekannt")
    return render(request, "cve.html", {
        "user": user, "active": "risk", "page_title": cve_id, "cve": cve_id, "findings": findings,
        "info": info, "kev": kev, "debian": debian_cve, "states": states, "stage_badge": STAGE_BADGE,
        "instant": lambda f: rules.instant_level(f, settings),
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
    ctx["conn_cards"] = [_conn_ctx(request, db, sec) for sec in CONN_SECTIONS]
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


CONN_SECTIONS = ["general", "proxmox", "homeassistant", "synology", "dockhand"]


def _conn_ctx(request: Request, db: Session, section: str, **extra) -> dict:
    from app import connections

    base = request.app.state.cfg
    env = {
        "ntfy_token": bool(base.ntfy_token.get_secret_value()), "nvd_api_key": bool(base.nvd_api_key.get_secret_value()),
        "trivy_server": base.trivy_server, "scans_per_run": base.scans_per_run,
        "proxmox_url": base.proxmox_url, "proxmox_token": bool(base.proxmox_token.get_secret_value()),
        "proxmox_ca": bool(base.proxmox_ca.get_secret_value()), "proxmox_verify_tls": base.proxmox_verify_tls,
        "ha_url": base.ha_url, "ha_token": bool(base.ha_token.get_secret_value()), "ha_verify_tls": base.ha_verify_tls,
        "synology_url": base.synology_url, "synology_user": base.synology_user,
        "synology_password": bool(base.synology_password.get_secret_value()),
        "synology_verify_tls": base.synology_verify_tls,
        "dockhand_url": base.dockhand_url, "dockhand_token": bool(base.dockhand_token.get_secret_value()),
        "dockhand_verify_tls": base.dockhand_verify_tls, "dockhand_auth_header": base.dockhand_auth_header,
        "dockhand_auth_prefix": base.dockhand_auth_prefix,
    }
    return {"section": section, "conn": extra.pop("conn", None) or connections.load(db, base), "env": env, **extra}


@router.post("/einstellungen/verbindungen/{section}", response_class=HTMLResponse)
async def connection_save(section: str, request: Request, user: dict = Depends(current_user),
                          db: Session = Depends(get_session)):
    from fastapi import HTTPException
    from fastapi.concurrency import run_in_threadpool

    from app import connections
    from app.scheduler import trigger_after_change, trigger_poll

    if section not in CONN_SECTIONS:
        raise HTTPException(status_code=404)
    base = request.app.state.cfg
    current = connections.load(db, base)
    try:
        updated = connections.apply_form(current, section, await request.form())
    except ValidationError as exc:
        msg = "; ".join(e["msg"].removeprefix("Value error, ") for e in exc.errors())
        return render(request, "_conn_card.html", _conn_ctx(request, db, section, conn=current, errors=msg))
    connections.save(db, base, updated)
    eff = connections.effective_config(db, base)
    result = await run_in_threadpool(connections.check, section, eff)
    if section != "general" and result[0]:
        if not trigger_poll(section, base):
            pass  # ohne laufenden Scheduler (Tests) keine Hintergrund-Abfrage
        result = (True, result[1] + " – erste Abfrage läuft im Hintergrund")
    elif section == "general":
        trigger_after_change(base, delay=1)
    return render(request, "_conn_card.html", _conn_ctx(request, db, section, conn=updated, result=result))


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
