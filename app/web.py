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
from app.models import Container, Host, NotificationLog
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
from app.i18n import N_, _
from app.templating import local_dt, templates
from app.web_setup import overview
from app.report import important as report_important

router = APIRouter(include_in_schema=False)

KIND_LABELS = {"test": N_("Test"), "report": N_("Sammelbericht"), "kev": "KEV", "high_risk": N_("Hohes Risiko"),
               "image": N_("Neues Image"), "own": N_("Eigenes Image"), "repo": N_("Repository"),
               "dsm": N_("DSM-Advisory"), "stale": N_("Host still")}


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
        message, kind = _("Dein Konto ist für Moni nicht freigegeben (Gruppe fehlt)."), "crit"
    elif error == "oidc":
        message, kind = _("Anmeldung bei Pocket ID fehlgeschlagen. Bitte erneut versuchen."), "crit"
    elif logged_out:
        message = _("Du bist abgemeldet.")
    return render(request, "login.html", {
        "user": user, "next": safe_next(next) if next else None, "message": message,
        "message_kind": kind, "oidc_configured": cfg.oidc_configured,
    })


@router.get("/offline", response_class=HTMLResponse)
def offline_page(request: Request):
    return render(request, "offline.html", {"user": None})


@router.get("/", response_class=HTMLResponse)
def dashboard(request: Request, user: dict = Depends(current_user), db: Session = Depends(get_session),
              cfg: Config = Depends(get_config), filter: str | None = None):
    from app.web_hosts import STAGE_BADGE, STAGE_SHORT, URGENCY_BADGE, URGENCY_LABEL, host_view

    settings = load_settings(db)
    pushes = db.scalars(select(NotificationLog).order_by(NotificationLog.created_at.desc()).limit(5)).all()
    stand = _("Stand {time}").format(time=datetime.now(ZoneInfo(cfg.timezone)).strftime("%H:%M"))
    hosts = db.scalars(select(Host).order_by(Host.name)
                       .options(selectinload(Host.packages), selectinload(Host.cves))).all()
    views = sorted((host_view(h, settings) for h in hosts),
                   key=lambda v: ({"still": 0, "ok": 1, "wartet": 2}[v.status], v.host.name))
    data = rules.summary(db, settings)
    findings = data["findings"]
    # Klick auf eine Kachel: Liste auf genau die Funde dieser Kachel einschränken
    matches = {
        "kev": lambda f: rules.classify(f, settings) == "kev",
        "instant": lambda f: rules.classify(f, settings) in ("high", "instant"),
        "report": (lambda f: report_important(f, settings)) if settings.report.detail != "full"
        else (lambda f: rules.classify(f, settings) == "report"),
    }
    if filter not in matches:
        filter = None
    shown = [f for f in findings if matches[filter](f)] if filter else findings
    first_run = not hosts and db.scalar(select(Container.id).limit(1)) is None
    return render(request, "dashboard.html", {
        "first_run": first_run, **(overview(request, db) if first_run else {}),
        "user": user, "active": "risk", "page_title": _("Risiko"), "settings": settings, "pushes": pushes,
        "counts": {"kev": data["counts"]["kev"], "high": data["counts"]["high"], "instant": data["counts"]["instant"],
                   "levels": {k.removeprefix("level_"): v for k, v in data["counts"].items() if k.startswith("level_")},
                   "report": data["counts"]["report"], "unfixed": unfixed_count(db),
                   "report_systems": len({f.subject for f in findings if report_important(f, settings)})},
        "filter": filter, "total": len(findings),
        "next_report": next_report_text(request) if settings.report.enabled else None,
        "stand": stand, "views": views, "findings": shown[:60], "more": max(0, len(shown) - 60),
        "states": data["states"], "classify": lambda f: rules.classify(f, settings),
        "instant": lambda f: rules.instant_level(f, settings),
        "report_reason": lambda f: rules.report_reason(f, settings),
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
def pushes(request: Request, user: dict = Depends(current_user), db: Session = Depends(get_session),
           cfg: Config = Depends(get_config)):
    rows = db.scalars(select(NotificationLog).order_by(NotificationLog.created_at.desc()).limit(200)).all()
    target = notify.resolve_target(cfg, load_settings(db))
    return render(request, "pushes.html", {
        "user": user, "active": "pushes", "page_title": _("Pushes"), "pushes": rows, "kind_labels": KIND_LABELS,
        "topic_url": f"{target.url}/{target.topic}" if target.configured else "", "topic": target.topic,
    })


@router.post("/pushes/{log_id}/erneut", response_class=HTMLResponse)
async def push_resend(log_id: int, request: Request, user: dict = Depends(current_user),
                      db: Session = Depends(get_session), cfg: Config = Depends(get_config)):
    """Push mit gleichem Inhalt noch einmal senden – zum Prüfen, ob er ankommt."""
    entry = db.get(NotificationLog, log_id)
    if entry is None:
        return _toast(request, False, _("Push nicht gefunden"))
    result = await notify.send(db, notify.resolve_target(cfg, load_settings(db)), kind=entry.kind,
                               title=entry.title + " " + _("(erneut)"), message=entry.message, priority=entry.priority,
                               subject=entry.subject, click=cfg.base_url or None)
    text = _("Erneut gesendet – ntfy-ID {id}").format(id=result.ntfy_id) if result.ok else (result.error or _("Fehler"))
    return _toast(request, result.ok, text)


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
    ctx = _settings_ctx(request, cfg, load_settings(db), user=user, active="settings", page_title=_("Einstellungen"))
    ctx.update(overview(request, db))
    return render(request, "settings.html", ctx)


@router.post("/einstellungen", response_class=HTMLResponse)
async def settings_save(request: Request, user: dict = Depends(current_user), db: Session = Depends(get_session),
                        cfg: Config = Depends(get_config)):
    form = await request.form()
    data = form_to_dict(form)
    data["ntfy"] = load_settings(db).ntfy.model_dump()  # wird unter Einrichtung → Benachrichtigungen gepflegt
    try:
        new = AppSettings.model_validate(data)
    except ValidationError as exc:
        errors = {".".join(str(p) for p in e["loc"]): e["msg"].removeprefix("Value error, ") for e in exc.errors()}
        shown = merge_invalid(data, load_settings(db), [tuple(e["loc"]) for e in exc.errors()])
        return render(request, "_settings_form.html", _settings_ctx(request, cfg, shown, errors=errors,
                                                                    **overview(request, db)))
    language_changed = load_settings(db).language != new.language
    save_settings(db, new)
    scheduler = getattr(request.app.state, "scheduler", None)
    if scheduler is not None:
        apply_schedule(scheduler, cfg, new)
    if language_changed:  # ganze Seite in der neuen Sprache laden
        return HTMLResponse("", headers={"HX-Refresh": "true"})
    return render(request, "_settings_form.html", _settings_ctx(request, cfg, new, saved=True, **overview(request, db)))


def _toast(request: Request, ok: bool, text: str) -> HTMLResponse:
    return render(request, "_toast.html", {"ok": ok, "text": text})


@router.post("/einstellungen/test-push", response_class=HTMLResponse)
async def settings_test_push(request: Request, user: dict = Depends(current_user),
                             db: Session = Depends(get_session), cfg: Config = Depends(get_config)):
    settings = load_settings(db)
    result = await notify.send(
        db, notify.resolve_target(cfg, settings), kind="test", title=_("Moni: Test-Push"),
        message=_("Die Verbindung zu ntfy funktioniert."), priority=3, tags=["white_check_mark"],
        click=cfg.base_url or None,
    )
    return _toast(request, result.ok, _("Test-Push gesendet.") if result.ok else result.error or _("Fehler"))


@router.post("/einstellungen/bericht-senden", response_class=HTMLResponse)
async def settings_send_report(request: Request, user: dict = Depends(current_user),
                               cfg: Config = Depends(get_config)):
    result = await run_daily_report(cfg, force=True)
    ok = bool(result and result.ok)
    return _toast(request, ok, _("Sammelbericht gesendet.") if ok else (result.error if result else _("Fehler")))
