"""Einstellungen → Verbindungen: eingerichtete Quellen mit Status, Auswahl neuer Quellen,
Formular zum Einrichten/Bearbeiten und Entfernen."""

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse
from pydantic import ValidationError
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app import connections, dockhand
from app.auth import current_user
from app.config import Config
from app.db import get_session
from app.models import Container, FeedStatus, Host
from app.templating import templates

router = APIRouter(include_in_schema=False)

SOURCES = {
    "proxmox": {"title": "Proxmox VE", "icon": "server",
                "desc": "Updates des Proxmox-Hosts per API, nur lesend (PVEAuditor)"},
    "homeassistant": {"title": "Home Assistant", "icon": "home",
                      "desc": "Core, Supervisor, OS und Add-ons per REST-API"},
    "synology": {"title": "Synology DSM", "icon": "hard-drive",
                 "desc": "DSM- und Paket-Updates, Synology-Sicherheitshinweise"},
    "dockhand": {"title": "Dockhand", "icon": "box",
                 "desc": "Container-Updates und Image-Vergleich mit Trivy"},
}
HOST_KIND = {"proxmox": "proxmox", "homeassistant": "homeassistant", "synology": "synology"}
SECTIONS = ["general", *SOURCES]


def _render(request: Request, name: str, ctx: dict, headers: dict | None = None) -> HTMLResponse:
    resp = templates.TemplateResponse(request, name, ctx)
    for k, v in (headers or {}).items():
        resp.headers[k] = v
    return resp


def env_info(base: Config) -> dict:
    """Was aus Umgebungsvariablen kommt (Werte nur für Nicht-Geheimnisse)."""
    s = lambda v: bool(v.get_secret_value())  # noqa: E731
    return {
        "ntfy_token": s(base.ntfy_token), "nvd_api_key": s(base.nvd_api_key),
        "trivy_server": base.trivy_server, "scans_per_run": base.scans_per_run,
        "proxmox_url": base.proxmox_url, "proxmox_token": s(base.proxmox_token), "proxmox_ca": s(base.proxmox_ca),
        "proxmox_verify_tls": base.proxmox_verify_tls,
        "ha_url": base.ha_url, "ha_token": s(base.ha_token), "ha_verify_tls": base.ha_verify_tls,
        "synology_url": base.synology_url, "synology_user": base.synology_user,
        "synology_password": s(base.synology_password), "synology_verify_tls": base.synology_verify_tls,
        "dockhand_url": base.dockhand_url, "dockhand_token": s(base.dockhand_token),
        "dockhand_verify_tls": base.dockhand_verify_tls, "dockhand_auth_header": base.dockhand_auth_header,
        "dockhand_auth_prefix": base.dockhand_auth_prefix,
    }


def _configured(key: str, cfg: Config) -> bool:
    return {"proxmox": cfg.proxmox_configured, "homeassistant": cfg.ha_configured,
            "synology": cfg.synology_configured, "dockhand": cfg.dockhand_configured}[key]


def _status(db: Session, key: str) -> tuple[str, str, datetime | None]:
    """(Zustand ok|error|pending, Text, letzte Abfrage)."""
    if key == "dockhand":
        st = db.get(FeedStatus, dockhand.FEED_NAME)
        if st is None or st.checked_at is None:
            return "pending", "noch nicht abgefragt", None
        if st.error:
            return "error", st.error, st.checked_at
        return "ok", f"{st.entries} Container", st.checked_at
    hosts = db.scalars(select(Host).where(Host.kind == HOST_KIND[key])).all()
    if not hosts:
        return "pending", "noch nicht abgefragt", None
    errors = [h.poll_error for h in hosts if h.poll_error]
    last = max((h.last_seen_at for h in hosts if h.last_seen_at), default=None)
    if errors:
        return "error", errors[0], last
    detail = {"proxmox": f"{len(hosts)} Knoten" if len(hosts) != 1 else "1 Knoten"}.get(key, hosts[0].os_pretty)
    return ("ok" if last else "pending"), detail or "verbunden", last


def section_ctx(request: Request, db: Session, notice: tuple[bool, str] | None = None) -> dict:
    base: Config = request.app.state.cfg
    conn = connections.load(db, base)
    eff = connections.effective_config(db, base)
    configured, available = [], []
    for key, meta in SOURCES.items():
        item = {"key": key, **meta}
        if _configured(key, eff):
            ui_url = getattr(conn, key).url
            item.update(via_env=not ui_url, url=ui_url or getattr(eff, {"homeassistant": "ha"}.get(key, key) + "_url"))
            item["state"], item["detail"], item["last"] = _status(db, key)
            configured.append(item)
        else:
            available.append(item)
    return {"configured": configured, "available": available, "notice": notice,
            "general": {"section": "general", "conn": conn, "env": env_info(base)}}


def form_ctx(request: Request, db: Session, section: str, **extra) -> dict:
    base: Config = request.app.state.cfg
    conn = extra.pop("conn", None) or connections.load(db, base)
    return {"section": section, "conn": conn, "env": env_info(base), "meta": SOURCES.get(section, {}), **extra}


def _check_section(section: str) -> None:
    if section not in SECTIONS:
        raise HTTPException(status_code=404)


@router.get("/einstellungen/verbindungen", response_class=HTMLResponse)
def connections_section(request: Request, user: dict = Depends(current_user), db: Session = Depends(get_session)):
    return _render(request, "_connections.html", section_ctx(request, db))


@router.get("/einstellungen/verbindungen/{section}/formular", response_class=HTMLResponse)
def connection_form(section: str, request: Request, user: dict = Depends(current_user),
                    db: Session = Depends(get_session)):
    _check_section(section)
    return _render(request, "_conn_card.html", form_ctx(request, db, section, editor=True))


@router.post("/einstellungen/verbindungen/{section}", response_class=HTMLResponse)
async def connection_save(section: str, request: Request, user: dict = Depends(current_user),
                          db: Session = Depends(get_session)):
    from app.scheduler import trigger_after_change, trigger_poll

    _check_section(section)
    base: Config = request.app.state.cfg
    current = connections.load(db, base)
    try:
        updated = connections.apply_form(current, section, await request.form())
    except ValidationError as exc:
        msg = "; ".join(e["msg"].removeprefix("Value error, ") for e in exc.errors())
        return _render(request, "_conn_card.html", form_ctx(request, db, section, conn=current, errors=msg, editor=True))
    connections.save(db, base, updated)

    if section == "general":
        trigger_after_change(base, delay=1)
        return _render(request, "_conn_card.html", form_ctx(request, db, section, conn=updated,
                                                            result=(True, "Gespeichert")))

    eff = connections.effective_config(db, base)
    ok, msg = await run_in_threadpool(connections.check, section, eff)
    if not ok:  # gespeichert, aber Prüfung fehlgeschlagen → Formular mit Fehler offen lassen
        return _render(request, "_conn_card.html", form_ctx(request, db, section, conn=updated,
                                                            result=(False, msg), editor=True))
    trigger_poll(section, base)
    notice = (True, f"{SOURCES[section]['title']}: {msg} – erste Abfrage läuft im Hintergrund.")
    return _render(request, "_connections.html", section_ctx(request, db, notice),
                   headers={"HX-Retarget": "#connections", "HX-Reswap": "outerHTML"})


@router.post("/einstellungen/verbindungen/{section}/entfernen", response_class=HTMLResponse)
def connection_remove(section: str, request: Request, user: dict = Depends(current_user),
                      db: Session = Depends(get_session)):
    if section not in SOURCES:
        raise HTTPException(status_code=404)
    base: Config = request.app.state.cfg
    conn = connections.load(db, base)
    setattr(conn, section, type(getattr(conn, section))())  # Abschnitt auf leer zurücksetzen
    connections.save(db, base, conn)
    eff = connections.effective_config(db, base)
    title = SOURCES[section]["title"]
    if _configured(section, eff):
        notice = (False, f"{title} ist weiter über Umgebungsvariablen eingerichtet – dort entfernen.")
    else:
        # Systeme dieser Quelle entfernen, sonst meldet Moni sie bald als „still“
        if section == "dockhand":
            db.execute(delete(Container))
            st = db.get(FeedStatus, dockhand.FEED_NAME)
            if st:
                db.delete(st)
        else:
            for host in db.scalars(select(Host).where(Host.kind == HOST_KIND[section])):
                db.delete(host)
        db.commit()
        notice = (True, f"{title} entfernt.")
    return _render(request, "_connections.html", section_ctx(request, db, notice))
