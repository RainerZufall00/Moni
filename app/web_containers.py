"""Web-UI: Container aus Dockhand und der Trivy-Image-Vergleich."""

from collections import defaultdict

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app import dockhand, rules
from app.auth import current_user
from app.config import Config, get_config
from app.db import get_session, session_factory
from app.models import Container, FeedStatus, NotificationState
from app.scheduler import poll_dockhand
from app.settings import load_settings
from app.i18n import _
from app.templating import templates
from app.web_hosts import STAGE_BADGE, STAGE_LONG, STAGE_SHORT

router = APIRouter(include_in_schema=False)


def _render(request: Request, name: str, ctx: dict) -> HTMLResponse:
    return templates.TemplateResponse(request, name, ctx)


def counts(c: Container) -> dict:
    """Eindeutige CVEs je Status (eine CVE in libssl3 und libcrypto3 zählt einmal)."""
    seen: dict[str, set] = defaultdict(set)
    for v in c.cves:
        seen[f"{v.status}_{v.severity.lower()}"].add(v.cve)
        seen[v.status].add(v.cve)
    out = defaultdict(int)
    out.update({k: len(v) for k, v in seen.items()})
    return out


def dockhand_ctx(db: Session, cfg: Config) -> dict:
    return {"dh_configured": cfg.dockhand_configured, "dh_url": cfg.dockhand_url,
            "dh_status": db.get(FeedStatus, dockhand.FEED_NAME), "trivy_server": cfg.trivy_server,
            "scanner_url": cfg.scanner_url}


@router.get("/container", response_class=HTMLResponse)
def container_list(request: Request, user: dict = Depends(current_user), db: Session = Depends(get_session),
                   cfg: Config = Depends(get_config)):
    rows = db.scalars(select(Container).options(selectinload(Container.cves))
                      .order_by(Container.env_name, Container.has_update.desc(), Container.name)).all()
    envs: dict[str, list] = defaultdict(list)
    for c in rows:
        envs[c.env_name or c.env_id].append((c, counts(c)))
    return _render(request, "containers.html", {
        "user": user, "active": "containers", "page_title": _("Container"), "envs": dict(envs),
        "total": len(rows), "updates": sum(1 for c in rows if c.has_update),
        "unrated": sum(1 for c in rows if not c.stage_source),
        "stage_short": STAGE_SHORT, "stage_long": STAGE_LONG, "stage_badge": STAGE_BADGE, **dockhand_ctx(db, cfg),
    })


@router.post("/container/abfragen", response_class=HTMLResponse)
async def container_poll(request: Request, user: dict = Depends(current_user), cfg: Config = Depends(get_config)):
    """Abfrage anstoßen. Scans können dauern – sie laufen im Hintergrund weiter."""
    from app import scheduler

    sched = scheduler._scheduler
    if sched is not None and sched.running:
        from datetime import datetime

        from apscheduler.triggers.date import DateTrigger

        sched.add_job(poll_dockhand, DateTrigger(run_date=datetime.now(sched.timezone)), args=[cfg],
                      id="dockhand_manual", replace_existing=True)
        text, ok = _("Abfrage gestartet – Scans laufen im Hintergrund, Seite in ein paar Minuten neu laden."), True
    else:
        def run():
            with session_factory()() as s:
                return dockhand.poll(s, cfg)

        errors = await run_in_threadpool(run)
        text, ok = (_("Abfrage abgeschlossen.") if not errors else "; ".join(errors)), not errors
    return templates.TemplateResponse(request, "_toast.html", {"ok": ok, "text": text})


def _load(db: Session, cid: int) -> Container:
    c = db.scalar(select(Container).where(Container.id == cid).options(selectinload(Container.cves)))
    if c is None:
        raise HTTPException(status_code=404, detail=_("Container nicht gefunden"))
    return c


def _detail(request: Request, user: dict, db: Session, c: Container, **extra) -> HTMLResponse:
    settings = load_settings(db)
    by_cve = {f.cve: f for f in rules.all_findings(db) if f.subject == f"ctr:{c.id}"}
    states = {n.item: n for n in db.scalars(select(NotificationState).where(NotificationState.subject == f"ctr:{c.id}"))}
    groups = defaultdict(list)
    for v in sorted(c.cves, key=lambda v: (v.severity != "CRITICAL", -(v.cvss or 0), v.cve)):
        groups[v.status].append(v)
    return _render(request, "container_detail.html", {
        "user": user, "active": "containers", "page_title": c.name, "c": c, "n": counts(c), "groups": groups,
        "scores": by_cve, "states": states, "stage_short": STAGE_SHORT, "stage_long": STAGE_LONG,
        "stage_badge": STAGE_BADGE, "instant": lambda f: rules.instant_level(f, settings),
        "fixed_kev": sum(1 for v in groups["fixed"] if v.cve in by_cve and by_cve[v.cve].kev), **extra,
    })


@router.get("/container/{cid}", response_class=HTMLResponse)
def container_detail(cid: int, request: Request, user: dict = Depends(current_user),
                     db: Session = Depends(get_session)):
    return _detail(request, user, db, _load(db, cid))


@router.post("/container/{cid}", response_class=HTMLResponse)
async def container_stage(cid: int, request: Request, user: dict = Depends(current_user),
                          db: Session = Depends(get_session)):
    c = _load(db, cid)
    form = await request.form()
    saved = _set_stage(db, c, str(form.get("stage", "")), request.app.state.cfg)
    return templates.TemplateResponse(request, "_container_stage.html", {
        "c": c, "stage_long": STAGE_LONG, "saved": saved})


def _set_stage(db: Session, c: Container, stage: str, cfg: Config) -> bool:
    from app.scheduler import trigger_after_change

    if stage not in {"1", "2", "3", "4"}:
        return False
    c.stage, c.stage_source = int(stage), "user"
    db.commit()
    trigger_after_change(cfg)  # Pushes nach neuer Einstufung neu bewerten
    return True


@router.post("/container/{cid}/eigenes-image", response_class=HTMLResponse)
async def container_watch(cid: int, request: Request, user: dict = Depends(current_user),
                          db: Session = Depends(get_session)):
    from app.scheduler import trigger_after_change, trigger_poll

    c = _load(db, cid)
    c.watch_all = "watch_all" in await request.form()
    if c.watch_all:
        c.scanned_at = None  # beim nächsten Lauf scannen
    db.commit()
    cfg = request.app.state.cfg
    if c.watch_all:
        trigger_poll("dockhand", cfg)
    trigger_after_change(cfg)
    return templates.TemplateResponse(request, "_container_watch.html", {"c": c, "saved": True})


@router.post("/container/{cid}/stufe", response_class=HTMLResponse)
async def container_stage_inline(cid: int, request: Request, user: dict = Depends(current_user),
                                 db: Session = Depends(get_session)):
    c = _load(db, cid)
    saved = _set_stage(db, c, str((await request.form()).get("stage", "")), request.app.state.cfg)
    return templates.TemplateResponse(request, "_container_stage_cell.html", {
        "c": c, "stage_short": STAGE_SHORT, "saved": saved})
