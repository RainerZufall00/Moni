"""Web-UI: Debian-Hosts anlegen, Token/Install-Befehl, Paket- und CVE-Ansicht."""

import re
from dataclasses import dataclass

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.auth import current_user
from app.config import Config, get_config
from app.db import get_session, session_factory
from app.debian import FEED_NAME, URGENCY_RANK, cves_by_source
from app import guests, homeassistant, proxmox, rules, synology, ubuntu
from app.hosts import AGENT_VERSION, AutoUpdates, auto_updates, default_interval, effective_interval, is_stale, release_known, set_token, valid_name
from app.ingest import agent_update_command, base_url, install_command
from app.models import FeedStatus, Host
from app.scheduler import trigger_after_change
from app.settings import AppSettings, load_settings
from app.i18n import N_, _
from app.templating import templates

templates.env.globals["agent_update_cmd"] = agent_update_command

router = APIRouter(include_in_schema=False)

STAGE_SHORT = {1: N_("1 · öffentlich"), 2: N_("2 · mit Login"), 3: N_("3 · privat"), 4: N_("4 · intern")}
STAGE_LONG = {
    1: N_("Stufe 1 · öffentlich ohne Anmeldung (oder mit Bypass-Regeln)"),
    2: N_("Stufe 2 · öffentlich mit Anmeldung (Pocket ID)"),
    3: N_("Stufe 3 · private Pangolin-Ressource (nur mit Client)"),
    4: N_("Stufe 4 · nicht über Pangolin erreichbar"),
}
# Debian-Hosts: es zählt nur, ob der Host selbst im Internet steht – Dienste in Containern
# werden einzeln eingestuft.
HOST_EXPOSURE = {
    1: (N_("Aus dem Internet erreichbar"), N_("eigene öffentliche IP oder Portfreigaben, z. B. ein VPS")),
    4: (N_("Nur im Heimnetz"), N_("keine Portfreigabe – erreichbar höchstens über Pangolin-Ressourcen")),
}
STAGE_BADGE = {1: "crit", 2: "med", 3: "info", 4: "neutral"}
URGENCY_LABEL = {"critical": N_("kritisch"), "high": N_("hoch"), "medium": N_("mittel"), "low": N_("niedrig"),
                 "unimportant": N_("unwichtig"), "negligible": N_("unwichtig"),
                 "not yet assigned": N_("nicht bewertet"), "end-of-life": "EOL"}
URGENCY_BADGE = {"critical": "crit", "high": "crit", "medium": "high", "low": "med"}
_URL_RE = re.compile(r"^https?://[A-Za-z0-9.:/_-]+$")


@dataclass
class HostView:
    host: Host
    updates: int
    security_pkgs: int
    open_cves: int
    top_urgency: str
    stale: bool
    interval: int
    auto: AutoUpdates | None = None

    @property
    def status(self) -> str:
        if self.host.last_seen_at is None:
            return "wartet"
        return "still" if self.stale else "ok"


def host_view(host: Host, settings: AppSettings) -> HostView:
    by_source = cves_by_source(host)
    open_cves = sum(len(v) for v in by_source.values())
    security = sum(1 for p in host.packages if p.source in by_source or p.from_security_repo)
    urgencies = [c.urgency for lst in by_source.values() for c in lst]
    top = min(urgencies, key=lambda u: URGENCY_RANK.get(u, 9)) if urgencies else ""
    interval = effective_interval(host, default_interval(host, settings))
    stale = is_stale(host, default_interval(host, settings), settings.rules.host_stale.factor)
    return HostView(host, len(host.packages), security, open_cves, top, stale, interval, auto_updates(host))




def _ctx(request: Request, user: dict, **extra) -> dict:
    return {
        "user": user, "active": "systems", "stage_short": STAGE_SHORT, "stage_long": STAGE_LONG,
        "host_exposure": HOST_EXPOSURE, "agent_version": AGENT_VERSION,
        "stage_badge": STAGE_BADGE, "urgency_label": URGENCY_LABEL, "urgency_badge": URGENCY_BADGE,
        **extra,
    }


def _load_host(db: Session, host_id: int) -> Host:
    host = db.scalar(select(Host).where(Host.id == host_id)
                     .options(selectinload(Host.packages), selectinload(Host.cves)))
    if host is None:
        raise HTTPException(status_code=404, detail=_("Host nicht gefunden"))
    return host


def _render(request: Request, name: str, ctx: dict, **kw) -> HTMLResponse:
    return templates.TemplateResponse(request, name, ctx, **kw)


# ---------------------------------------------------------------------------
# Liste und Tracker
# ---------------------------------------------------------------------------


def tracker_ctx(db: Session, cfg: Config | None = None) -> dict:
    from app.debian import BINARIES_FEED
    from app.enrich import KEV_FEED, relevant_cves
    from app.models import CveInfo

    cves = relevant_cves(db)
    infos = db.scalars(select(CveInfo).where(CveInfo.cve.in_(cves))).all() if cves else []
    return {
        "tracker": db.get(FeedStatus, FEED_NAME),
        "feeds": [("Debian Security Tracker", db.get(FeedStatus, FEED_NAME)),
                  (_("Debian-Paketindizes (Proxmox)"), db.get(FeedStatus, BINARIES_FEED)),
                  ("CISA KEV", db.get(FeedStatus, KEV_FEED))],
        "cve_total": len(cves),
        "scored": sum(1 for i in infos if i.cvss is not None),
        "epss_count": sum(1 for i in infos if i.epss is not None),
        "nvd_key": bool(cfg and cfg.nvd_api_key.get_secret_value()),
    }


def proxmox_ctx(db: Session, cfg: Config) -> dict:
    nodes = db.scalars(select(Host).where(Host.kind == "proxmox").order_by(Host.name)).all()
    return {"pve_configured": cfg.proxmox_configured, "pve_url": cfg.proxmox_url, "pve_nodes": nodes,
            "pve_insecure": cfg.proxmox_configured and not cfg.proxmox_verify_tls
            and not cfg.proxmox_ca.get_secret_value()}


def ha_ctx(db: Session, cfg: Config) -> dict:
    return {"ha_configured": cfg.ha_configured, "ha_url": cfg.ha_url,
            "ha_host": db.scalar(select(Host).where(Host.kind == "homeassistant")),
            "ha_feed": db.get(FeedStatus, homeassistant.FEED_NAME)}


def syno_ctx(db: Session, cfg: Config) -> dict:
    return {"syno_configured": cfg.synology_configured, "syno_url": cfg.synology_url,
            "syno_host": db.scalar(select(Host).where(Host.kind == "synology")),
            "syno_feed": db.get(FeedStatus, synology.FEED_NAME)}


@router.post("/systeme/synology", response_class=HTMLResponse)
async def syno_poll_now(request: Request, user: dict = Depends(current_user),
                        db: Session = Depends(get_session), cfg: Config = Depends(get_config)):
    def run():
        with session_factory()() as session:
            synology.refresh_rss(session)
            return synology.poll(session, cfg)

    errors = await run_in_threadpool(run)
    trigger_after_change(cfg, delay=1)
    db.expire_all()
    return _render(request, "_synology_card.html", {**syno_ctx(db, cfg), "poll_errors": errors, "polled": True})


@router.post("/systeme/homeassistant", response_class=HTMLResponse)
async def ha_poll_now(request: Request, user: dict = Depends(current_user),
                      db: Session = Depends(get_session), cfg: Config = Depends(get_config)):
    def run():
        with session_factory()() as session:
            homeassistant.refresh_advisories(session)
            return homeassistant.poll(session, cfg)

    errors = await run_in_threadpool(run)
    trigger_after_change(cfg, delay=1)
    db.expire_all()
    return _render(request, "_ha_card.html", {**ha_ctx(db, cfg), "poll_errors": errors, "polled": True})


@router.post("/systeme/proxmox", response_class=HTMLResponse)
async def proxmox_poll_now(request: Request, user: dict = Depends(current_user),
                           db: Session = Depends(get_session), cfg: Config = Depends(get_config)):
    def run():
        with session_factory()() as session:
            return proxmox.poll(session, cfg)

    errors = await run_in_threadpool(run)
    trigger_after_change(cfg, delay=1)
    db.expire_all()
    return _render(request, "_proxmox_card.html", {**proxmox_ctx(db, cfg), "poll_errors": errors, "polled": True})


@router.get("/systeme", response_class=HTMLResponse)
def systems(request: Request, user: dict = Depends(current_user), db: Session = Depends(get_session),
            cfg: Config = Depends(get_config)):
    settings = load_settings(db)
    hosts = db.scalars(select(Host).order_by(Host.name)
                       .options(selectinload(Host.packages), selectinload(Host.cves))).all()
    views = [host_view(h, settings) for h in hosts]
    views.sort(key=lambda v: (-v.open_cves, v.host.stage, v.host.name))
    return _render(request, "systems.html", _ctx(request, user, page_title=_("Systeme"), views=views,
                                                  unmonitored=guests.unmonitored(db),
                                                  **tracker_ctx(db, cfg), **proxmox_ctx(db, cfg), **ha_ctx(db, cfg),
                                                  **syno_ctx(db, cfg)))


def _refresh_and_recompute(cfg: Config) -> None:
    from app.scheduler import refresh_feeds

    refresh_feeds(cfg, nvd=False)


@router.post("/systeme/tracker", response_class=HTMLResponse)
async def tracker_refresh(request: Request, user: dict = Depends(current_user),
                          db: Session = Depends(get_session)):
    await run_in_threadpool(_refresh_and_recompute, request.app.state.cfg)
    trigger_after_change(request.app.state.cfg, delay=1)
    db.expire_all()
    return _render(request, "_tracker_card.html", tracker_ctx(db, request.app.state.cfg))


# ---------------------------------------------------------------------------
# Anlegen
# ---------------------------------------------------------------------------


def _default_url(request: Request, cfg: Config) -> str:
    return (cfg.base_url or base_url(request)).rstrip("/")


@router.get("/systeme/neu", response_class=HTMLResponse)
def host_new(request: Request, name: str = "", user: dict = Depends(current_user), db: Session = Depends(get_session),
             cfg: Config = Depends(get_config)):
    settings = load_settings(db)
    form = {"name": name if valid_name(name) else "", "stage": 4, "interval": settings.schedule.host_interval_hours,
            "moni_url": _default_url(request, cfg)}
    return _render(request, "host_new.html", _ctx(request, user, page_title=_("Host hinzufügen"),
                                                   form=form, errors={}, host=None))


def _validate_host_form(db: Session, form, host: Host | None = None) -> tuple[dict, dict]:
    data = {
        "name": str(form.get("name", "")).strip(),
        "stage": str(form.get("stage", "3")),
        "interval": str(form.get("interval", "")).strip(),
        "moni_url": str(form.get("moni_url", "")).strip().rstrip("/"),
    }
    errors: dict[str, str] = {}
    if not valid_name(data["name"]):
        errors["name"] = _("Buchstaben, Ziffern, Punkt, - und _ (max. 64), z. B. vps-1")
    else:
        other = db.scalar(select(Host).where(Host.name == data["name"]))
        if other is not None and other is not host:
            errors["name"] = _("Diesen Namen gibt es schon")
    data["stage"] = int(data["stage"]) if data["stage"] in {"1", "2", "3", "4"} else 3
    if host is not None and host.kind != "agent":  # Intervall/Adresse gelten nur für Push-Hosts
        data["interval"], data["moni_url"] = None, ""
        return data, errors
    if not data["interval"].isdigit() or not 1 <= int(data["interval"]) <= 48:
        errors["interval"] = _("1 bis 48 Stunden")
    else:
        data["interval"] = int(data["interval"])
    if not _URL_RE.match(data["moni_url"]):
        errors["moni_url"] = _("z. B. https://moni.example.org oder http://192.168.1.50:8000")
    return data, errors


def _detail_response(request: Request, user: dict, db: Session, host: Host, **extra) -> HTMLResponse:
    settings = load_settings(db)
    view = host_view(host, settings)
    from app.connections import effective_config

    cfg: Config = effective_config(db, request.app.state.cfg)
    if host.kind == "proxmox":
        extra.setdefault("guest_rows", guests.coverage(db, host))
        extra.setdefault("guest_systems", db.scalars(select(Host).where(Host.kind != "proxmox").order_by(Host.name)).all())
    if view.stale:
        extra["guest"] = guests.find(db, host)
    ctx = _ctx(request, user, page_title=host.name, v=view, host=host, by_source=cves_by_source(host),
               release_known=release_known(db, host.os_codename), tracker=db.get(FeedStatus, FEED_NAME),
               ubuntu=ubuntu.ecosystem(host),
               default_interval=default_interval(host, settings), pve_url=cfg.proxmox_url,
               scores={f.cve: f for f in rules.all_findings(db) if f.subject == f"host:{host.id}"},
               advisories=synology.relevant(db, host, days=365) if host.kind == "synology" else [], **extra)
    if extra.get("token"):
        ctx["install_cmd"] = install_command(host.moni_url, extra["token"], view.interval)
    resp = _render(request, "host_detail.html", ctx)
    if extra.get("push_url"):
        resp.headers["HX-Push-Url"] = extra["push_url"]
    return resp


@router.post("/systeme/neu", response_class=HTMLResponse)
async def host_create(request: Request, user: dict = Depends(current_user), db: Session = Depends(get_session)):
    data, errors = _validate_host_form(db, await request.form())
    if errors:
        return _render(request, "host_new.html", _ctx(request, user, page_title=_("Host hinzufügen"),
                                                       form=data, errors=errors, host=None))
    settings = load_settings(db)
    host = Host(name=data["name"], stage=data["stage"], moni_url=data["moni_url"],
                interval_hours=None if data["interval"] == settings.schedule.host_interval_hours
                else data["interval"])
    token = set_token(host)
    db.add(host)
    db.commit()
    host = _load_host(db, host.id)
    view = host_view(host, settings)
    # Token nur in dieser Antwort – gespeichert wird nur der Hash.
    resp = _render(request, "host_new.html", _ctx(
        request, user, page_title=_("Host hinzufügen"), host=host, interval=view.interval,
        install_cmd=install_command(host.moni_url, token, view.interval)))
    resp.headers["HX-Push-Url"] = f"/systeme/{host.id}"
    return resp


@router.get("/systeme/{host_id}/erstmeldung", response_class=HTMLResponse)
def host_first_report(host_id: int, request: Request, user: dict = Depends(current_user),
                      db: Session = Depends(get_session)):
    return _render(request, "_first_report.html", {"host": _load_host(db, host_id)})


# ---------------------------------------------------------------------------
# Detail
# ---------------------------------------------------------------------------


@router.get("/systeme/{host_id}", response_class=HTMLResponse)
def host_detail(host_id: int, request: Request, user: dict = Depends(current_user),
                db: Session = Depends(get_session)):
    return _detail_response(request, user, db, _load_host(db, host_id))


@router.post("/systeme/{host_id}", response_class=HTMLResponse)
async def host_update(host_id: int, request: Request, user: dict = Depends(current_user),
                      db: Session = Depends(get_session)):
    host = _load_host(db, host_id)
    data, errors = _validate_host_form(db, await request.form(), host)
    settings = load_settings(db)
    if not errors:
        host.name = data["name"]
        host.stage = data["stage"]
        if host.kind == "agent":
            host.moni_url = data["moni_url"]
            host.interval_hours = (None if data["interval"] == settings.schedule.host_interval_hours
                                   else data["interval"])
        db.commit()
    return _render(request, "_host_settings.html", _ctx(
        request, user, host=host, errors=errors, saved=not errors,
        form=data if errors else None, default_interval=default_interval(host, settings),
        interval=effective_interval(host, default_interval(host, settings)),
    ))


@router.post("/systeme/{host_id}/token", response_class=HTMLResponse)
def host_rotate_token(host_id: int, request: Request, user: dict = Depends(current_user),
                      db: Session = Depends(get_session)):
    host = _load_host(db, host_id)
    if host.kind != "agent":
        raise HTTPException(status_code=400, detail=_("Nur für Hosts mit Push-Script"))
    token = set_token(host)
    db.commit()
    return _detail_response(request, user, db, host, token=token, rotated=True)


def _guests_response(request: Request, db: Session, pve: Host) -> HTMLResponse:
    systems = db.scalars(select(Host).where(Host.kind != "proxmox").order_by(Host.name)).all()
    return _render(request, "_guests_card.html", {"host": pve, "guest_rows": guests.coverage(db, pve),
                                                   "guest_systems": systems})


@router.post("/systeme/{host_id}/gast", response_class=HTMLResponse)
async def host_guest_link(host_id: int, request: Request, user: dict = Depends(current_user),
                          db: Session = Depends(get_session)):
    """Gast einem System zuordnen, ausblenden oder die Zuordnung aufheben."""
    pve = _load_host(db, host_id)
    form = await request.form()
    key, choice = str(form.get("key", "")), str(form.get("system", ""))
    if pve.kind != "proxmox" or key not in {f"{pve.node}/{g['vmid']}" for g in pve.guests or []}:
        raise HTTPException(status_code=400)
    if choice == "ignore":
        guests.set_link(db, key, 0)
    elif choice.isdigit() and db.get(Host, int(choice)) is not None:
        guests.set_link(db, key, int(choice))
    else:
        guests.set_link(db, key, None)
    return _guests_response(request, db, pve)


@router.post("/systeme/{host_id}/loeschen")
def host_delete(host_id: int, user: dict = Depends(current_user), db: Session = Depends(get_session)):
    host = _load_host(db, host_id)
    rules.forget_subject(db, f"host:{host.id}")
    db.delete(host)
    db.commit()
    return Response(status_code=204, headers={"HX-Redirect": "/systeme"})
