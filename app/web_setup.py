"""Einrichtung: Übersicht aller Quellen mit Status und je Quelle eine Seite mit
Schritt-für-Schritt-Anleitung, Formular und Verbindungstest."""

import secrets
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import ValidationError
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app import connections, dockhand, notify
from app.i18n import N_, _, ngettext
from app.auth import current_user
from app.config import Config
from app.db import get_session
from app.hosts import default_interval, is_stale
from app.models import Container, FeedStatus, Host, NotificationLog
from app.settings import AppSettings, NtfySettings, load_settings, save_settings
from app.templating import templates

router = APIRouter(include_in_schema=False)

SETUP: dict[str, dict] = {
    "ntfy": {"title": "ntfy", "icon": "bell", "group": "notify",
             "desc": N_("Pushes aufs iPhone oder iPad"), "minutes": 3},
    "debian": {"title": N_("Debian- und Ubuntu-Hosts"), "icon": "terminal", "group": "sources",
               "desc": N_("VMs, LXCs und VPS melden ihre Updates per Push-Script"), "minutes": 2},
    "proxmox": {"title": "Proxmox VE", "icon": "server", "group": "sources",
                "desc": N_("Updates der Proxmox-Knoten, nur lesend"), "minutes": 3},
    "homeassistant": {"title": "Home Assistant", "icon": "home", "group": "sources",
                      "desc": N_("Core, Supervisor, OS und Add-ons"), "minutes": 3},
    "synology": {"title": "Synology DSM", "icon": "hard-drive", "group": "sources",
                 "desc": N_("DSM- und Paket-Updates, Sicherheitshinweise"), "minutes": 3},
    "dockhand": {"title": "Dockhand", "icon": "box", "group": "sources",
                 "desc": N_("Container-Updates mit Trivy-Vergleich"), "minutes": 3},
    "github": {"title": N_("GitHub-Repositories"), "icon": "code", "group": "sources",
               "desc": N_("Abhängigkeiten eigener Apps, z. B. iOS-Apps"), "minutes": 4},
    "nvd": {"title": N_("NVD-API-Key"), "icon": "key", "group": "extras",
            "desc": N_("Schnellere CVSS-Bewertung"), "minutes": 2},
    "registries": {"title": N_("Private Registries"), "icon": "lock", "group": "extras",
                   "desc": N_("Damit Trivy private und selbst gebaute Images scannen kann"), "minutes": 3},
}
GROUPS = [("notify", N_("Benachrichtigungen")), ("sources", N_("Quellen")), ("extras", N_("Optional"))]
API_SOURCES = ("proxmox", "homeassistant", "synology", "dockhand")
HOST_KIND = {"proxmox": "proxmox", "homeassistant": "homeassistant", "synology": "synology"}
URL_ATTR = {"proxmox": "proxmox_url", "homeassistant": "ha_url", "synology": "synology_url",
            "dockhand": "dockhand_url"}
NEXT = {  # Weiter-Knopf nach erfolgreicher Prüfung
    "ntfy": ("/einrichtung", N_("Weiter: Quellen verbinden")),
    "proxmox": ("/systeme", N_("Zu den Systemen")),
    "homeassistant": ("/systeme", N_("Zu den Systemen")),
    "synology": ("/systeme", N_("Zu den Systemen")),
    "dockhand": ("/container", N_("Zu den Containern")),
    "nvd": ("/einrichtung", N_("Zur Einrichtung")),
    "registries": ("/container", N_("Zu den Containern")),
    "github": ("/repos", N_("Zu den Repositories")),
}
PVE_TOKEN_ID = "moni@pve!moni"


@dataclass
class Status:
    state: str  # ok | error | pending | warn | off
    label: str  # Text der Plakette
    detail: str = ""  # Zeile unter dem Titel
    last: datetime | None = None
    via_env: bool = False

    @property
    def configured(self) -> bool:
        return self.state != "off"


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
        "dockhand_auth_prefix": base.dockhand_auth_prefix, "github_token": s(base.github_token),
    }


def _configured(key: str, cfg: Config) -> bool:
    return {"proxmox": cfg.proxmox_configured, "homeassistant": cfg.ha_configured,
            "synology": cfg.synology_configured, "dockhand": cfg.dockhand_configured}[key]


def _short_url(url: str) -> str:
    parts = urlsplit(url)
    return parts.netloc or url


def _api_status(db: Session, key: str, eff: Config, conn: connections.Connections) -> Status:
    if not _configured(key, eff):
        return Status("off", _("Einrichten"))
    via_env = not getattr(conn, key).url
    url = _short_url(getattr(eff, URL_ATTR[key]))
    if key == "dockhand":
        st = db.get(FeedStatus, dockhand.FEED_NAME)
        if st is None or st.checked_at is None:
            return Status("pending", _("Wartet"), _("{url} · noch nicht abgefragt").format(url=url), via_env=via_env)
        if st.error:
            return Status("error", _("Fehler"), st.error, st.checked_at, via_env)
        n = st.entries or 0
        return Status("ok", _("Verbunden"), _("{url} · {n} Container").format(url=url, n=n), st.checked_at, via_env)
    hosts = db.scalars(select(Host).where(Host.kind == HOST_KIND[key])).all()
    errors = [h.poll_error for h in hosts if h.poll_error]
    last = max((h.last_seen_at for h in hosts if h.last_seen_at), default=None)
    if errors:
        return Status("error", _("Fehler"), errors[0], last, via_env)
    if not hosts or last is None:
        return Status("pending", _("Wartet"), _("{url} · noch nicht abgefragt").format(url=url), via_env=via_env)
    if key == "proxmox":
        what = ngettext("{n} Knoten", "{n} Knoten", len(hosts)).format(n=len(hosts))
    else:
        what = hosts[0].os_pretty or _("verbunden")
    return Status("ok", _("Verbunden"), f"{url} · {what}", last, via_env)


def source_status(db: Session, key: str, base: Config, eff: Config, conn: connections.Connections,
                  settings: AppSettings) -> Status:
    if key in API_SOURCES:
        return _api_status(db, key, eff, conn)
    if key == "ntfy":
        target = notify.resolve_target(eff, settings)
        if not target.topic:
            return Status("off", _("Einrichten"))
        via_env = not settings.ntfy.topic
        where = f"{_short_url(target.url)} · {target.topic}"
        last = db.scalars(select(NotificationLog).order_by(NotificationLog.created_at.desc()).limit(1)).first()
        if last is None:
            return Status("pending", _("Ungetestet"), _("{where} · noch kein Push gesendet").format(where=where),
                          via_env=via_env)
        if not last.ok:
            return Status("error", _("Fehler"), last.error or _("Senden fehlgeschlagen"), last.created_at, via_env)
        return Status("ok", _("Verbunden"), where, last.created_at, via_env)
    if key == "debian":
        hosts = db.scalars(select(Host).where(Host.kind == "agent")).all()
        if not hosts:
            return Status("off", _("Einrichten"))
        n = ngettext("{n} Host", "{n} Hosts", len(hosts)).format(n=len(hosts))
        stale = [h for h in hosts if is_stale(h, default_interval(h, settings), settings.rules.host_stale.factor)]
        waiting = [h for h in hosts if h.last_seen_at is None]
        last = max((h.last_seen_at for h in hosts if h.last_seen_at), default=None)
        if stale:
            return Status("warn", _("{n} still").format(n=len(stale)),
                          _("{hosts} · {names} meldet sich nicht").format(hosts=n, names=", ".join(h.name for h in stale[:3])),
                          last)
        if len(waiting) == len(hosts):
            return Status("pending", _("Wartet"), _("{hosts} · noch keine Meldung").format(hosts=n))
        extra = " · " + _("{n} wartet").format(n=len(waiting)) if waiting else ""
        return Status("ok", _("Aktiv"), n + extra, last)
    if key == "github":
        if not eff.github_token.get_secret_value():
            return Status("off", _("Einrichten"))
        if not conn.github.repos:
            return Status("pending", _("Auswählen"), _("Token gespeichert – noch keine Repositories ausgewählt"))
        st = db.get(FeedStatus, "github-repos")
        n = len(conn.github.repos)
        what = ngettext("{n} Repository", "{n} Repositories", n).format(n=n)
        if st is None or st.checked_at is None:
            return Status("pending", _("Wartet"), _("{what} · noch nicht geprüft").format(what=what))
        if st.error:
            return Status("error", _("Fehler"), st.error, st.checked_at)
        return Status("ok", _("Verbunden"), what, st.checked_at)
    if key == "registries":
        hosts = sorted(eff.registry_credentials())
        if not hosts:
            return Status("off", _("Optional"), _("nur nötig für private Images, z. B. auf ghcr.io"))
        return Status("ok", _("Hinterlegt"), ", ".join(hosts), via_env=not conn.registries)
    if key == "nvd":
        if not eff.nvd_api_key.get_secret_value():
            return Status("off", _("Optional"), _("ohne Key: 5 Abfragen je 30 Sekunden"))
        return Status("ok", _("Hinterlegt"), _("CVSS-Abfragen mit erhöhtem Limit"),
                      via_env=not conn.nvd_api_key)
    raise KeyError(key)


def overview(request: Request, db: Session) -> dict:
    """Alle Einträge der Einrichtung, gruppiert, mit Status."""
    base: Config = request.app.state.cfg
    conn = connections.load(db, base)
    eff = connections.effective_config(db, base)
    settings = load_settings(db)
    items = {key: {"key": key, **meta, "status": source_status(db, key, base, eff, conn, settings)}
             for key, meta in SETUP.items()}
    groups = [(title, [i for i in items.values() if i["group"] == g]) for g, title in GROUPS]
    sources_ok = [i for i in items.values() if i["group"] == "sources" and i["status"].configured]
    return {"setup_groups": groups, "setup_items": items, "sources_configured": len(sources_ok),
            "open_login": open_login(base)}


def open_login(cfg: Config) -> bool:
    """Login ohne Gruppenbeschränkung: jeder Pocket-ID-Benutzer hat volle Rechte in Moni."""
    return cfg.oidc_configured and not cfg.auth_disabled and not cfg.allowed_groups


# ---------------------------------------------------------------------------
# Hinweise bei fehlgeschlagener Prüfung
# ---------------------------------------------------------------------------


def hints(key: str, msg: str) -> list[str]:
    m = msg.lower()
    out: list[str] = []
    if "certificate" in m or "ssl" in m:
        out.append({"proxmox": _("Das Zertifikat ist selbst signiert: die CA aus Schritt 3 eintragen oder "
                                 "„TLS-Zertifikat prüfen“ abwählen.")}
                   .get(key, _("Selbst signiertes Zertifikat? Dann „TLS-Zertifikat prüfen“ abwählen.")))
    elif any(s in m for s in ("timed out", "timeout", "refused", "name or service", "nodename", "no route",
                              "all connection attempts failed", "nicht erreichbar", "unreachable", "connecterror")):
        out.append(_("Moni erreicht die Adresse nicht. Stimmen IP, Port und http/https? Die Adresse muss von der "
                     "Docker-VM aus erreichbar sein – testen mit curl -k <Adresse> auf der VM."))
    if any(s in m for s in ("401", "403", "ungültig", "lehnt", "invalid", "rejects", "unauthorized", "forbidden")):
        out.append({
            "proxmox": _("Token-ID und Geheimnis prüfen. Fehlt die Rolle, die Befehle aus Schritt 1 einfach noch "
                         "einmal ausführen (bis auf „token add“)."),
            "homeassistant": _("Den Token neu erzeugen und vollständig einfügen – er ist sehr lang und beginnt mit eyJ."),
            "dockhand": _("Token prüfen. Erwartet Dockhand ihn in einem anderen Header, unter „Erweitert“ anpassen."),
            "ntfy": _("Das Topic ist geschützt: einen Token mit Schreibrecht eintragen (Schritt 3)."),
            "registries": _("Das Token braucht das Recht read:packages (GitHub) bzw. Read-only (Docker Hub); "
                            "Benutzer ist dein Benutzername bei der Registry."),
            "github": _("Token prüfen: Feingranularer Token mit Recht „Contents: Read-only“ und den gewünschten "
                        "Repositories freigegeben – oder abgelaufen?"),
            "nvd": _("Den Key aus der Bestätigungs-Mail noch einmal kopieren – er wird erst nach dem Klick auf "
                     "den Link in der Mail aktiv."),
        }.get(key, _("Zugangsdaten prüfen.")))
    if key == "homeassistant" and ("nicht sichtbar" in m or "not visible" in m):
        out.append(_("Für Supervisor- und OS-Updates braucht der Moni-Benutzer Administratorrechte (Schritt 1)."))
    return out


# ---------------------------------------------------------------------------
# Seiten
# ---------------------------------------------------------------------------


def _check_key(key: str) -> None:
    if key not in SETUP or key == "debian":
        raise HTTPException(status_code=404)


@router.get("/einrichtung", response_class=HTMLResponse)
def setup_page(request: Request, entfernt: str | None = None, user: dict = Depends(current_user),
               db: Session = Depends(get_session)):
    ctx = {"user": user, "active": "settings", "page_title": _("Einrichtung"), **overview(request, db)}
    if entfernt in SETUP:
        ctx["notice"] = _("{name} wurde entfernt.").format(name=SETUP[entfernt]["title"])
    return _render(request, "setup.html", ctx)


@router.get("/einrichtung/debian")
def setup_debian():
    return RedirectResponse("/systeme/neu", status_code=303)


def _page_ctx(request: Request, db: Session, key: str, user: dict) -> dict:
    base: Config = request.app.state.cfg
    conn = connections.load(db, base)
    eff = connections.effective_config(db, base)
    settings = load_settings(db)
    token = conn.proxmox.token or eff.proxmox_token.get_secret_value()
    return {
        "user": user, "active": "settings", "page_title": SETUP[key]["title"],
        "key": key, "meta": SETUP[key], "status": source_status(db, key, base, eff, conn, settings),
        "conn": conn, "env": env_info(base), "settings": settings,
        "ntfy_defaults": {"url": base.ntfy_url, "topic": base.ntfy_topic},
        "pve_token_id": token.split("=", 1)[0] if "=" in token else PVE_TOKEN_ID,
        "topic_suggestion": f"moni-{secrets.token_hex(4)}",
        **(_github_ctx(eff, conn) if key == "github" else {}),
    }


def _github_ctx(eff: Config, conn: connections.Connections) -> dict:
    from app import repos

    token = eff.github_token.get_secret_value()
    if not token:
        return {"gh_repos": None, "gh_error": "", "gh_selected": conn.github.repos}
    try:
        available = repos.list_accessible(token, timeout=10)
        return {"gh_repos": available, "gh_error": "", "gh_selected": conn.github.repos}
    except repos.GitHubError as exc:
        return {"gh_repos": [], "gh_error": str(exc), "gh_selected": conn.github.repos}


@router.get("/einrichtung/{key}", response_class=HTMLResponse)
def setup_source(key: str, request: Request, user: dict = Depends(current_user),
                 db: Session = Depends(get_session)):
    _check_key(key)
    return _render(request, "setup_source.html", _page_ctx(request, db, key, user))


def _proxmox_token(form: dict, current: connections.Connections, moved: bool = False) -> dict:
    """Token-ID und Geheimnis zum Proxmox-Token „id=geheimnis“ zusammensetzen."""
    token_id = form.pop("proxmox.token_id", "").strip() or PVE_TOKEN_ID
    secret = form.get("proxmox.token", "").strip()
    old = current.proxmox.token
    if secret and "=" not in secret:
        form["proxmox.token"] = f"{token_id}={secret}"
    elif not secret and not moved and "=" in old and old.split("=", 1)[0] != token_id:
        form["proxmox.token"] = f"{token_id}={old.split('=', 1)[1]}"  # nur die ID geändert
    return form


async def _save_and_check(request: Request, db: Session, key: str) -> tuple[bool, str]:
    from app.scheduler import trigger_after_change, trigger_poll

    base: Config = request.app.state.cfg
    form = {k: str(v) for k, v in (await request.form()).multi_items()}
    current = connections.load(db, base)

    if key == "ntfy":
        settings = load_settings(db)
        before = (settings.ntfy.url or base.ntfy_url).rstrip("/")
        try:
            settings.ntfy = NtfySettings(url=form.get("ntfy.url", ""), topic=form.get("ntfy.topic", "").strip())
            updated = connections.apply_form(current, "general", form)
        except ValidationError as exc:
            return False, "; ".join(e["msg"].removeprefix("Value error, ") for e in exc.errors())
        if (settings.ntfy.url or base.ntfy_url).rstrip("/") != before and not form.get("general.ntfy_token", "").strip():
            updated.ntfy_token = ""  # Token gehört zum bisherigen Server
        save_settings(db, settings)
        connections.save(db, base, updated)
        eff = connections.effective_config(db, base)
        target = notify.resolve_target(eff, settings)
        if not target.topic:
            return False, _("Bitte ein Topic eintragen.")
        result = await notify.send(db, target, kind="test", title=_("Moni: Test-Push"),
                                   message=_("Die Verbindung zu ntfy funktioniert."), priority=3,
                                   tags=["white_check_mark"], click=eff.base_url or None)
        if result.ok:
            return True, _("Test-Push gesendet – ist er auf deinem Gerät angekommen? Wenn nicht: Topic in der App prüfen.")
        return False, result.error or _("Senden fehlgeschlagen")

    if key == "github":
        raw = await request.form()
        token = form.get("github.token", "").strip()
        gh = current.github.model_copy()
        if "github.token.clear" in form:
            gh.token = ""
        elif token:
            gh.token = token
        if "github.repos_sent" in form:  # Auswahl war auf der Seite (sonst nur Token gespeichert)
            gh.repos = [str(r) for r in raw.getlist("github.repos")]
        try:
            updated = current.model_copy(update={"github": connections.GitHub.model_validate(gh.model_dump())})
        except ValidationError as exc:
            return False, "; ".join(e["msg"] for e in exc.errors())
        connections.save(db, base, updated)
        eff = connections.effective_config(db, base)
        ok, msg = await run_in_threadpool(connections.check, "github", eff)
        if ok and updated.github.repos:
            trigger_poll("github", base)
            msg += " – " + _("{n} ausgewählt, die Prüfung läuft im Hintergrund.").format(n=len(updated.github.repos))
        elif ok:
            trigger_poll("github", base)  # räumt abgewählte Repositories gleich auf
            msg += " – " + _("jetzt in Schritt 3 die Repositories auswählen.")
        return ok, msg

    if key == "registries":
        try:
            updated = _apply_registries(current, form)
        except ValidationError as exc:
            return False, "; ".join(e["msg"].removeprefix("Value error, ") for e in exc.errors())
        except ValueError as exc:
            return False, str(exc)
        connections.save(db, base, updated)
        _rescan_failed(db)
        eff = connections.effective_config(db, base)
        ok, msg = await run_in_threadpool(connections.check, "registries", eff)
        if ok:
            trigger_poll("dockhand", base)
            msg += " – fehlgeschlagene Image-Scans laufen jetzt erneut."
        return ok, msg

    moved = connections.url_moved(current, key, form, base)
    if key == "proxmox":
        form = _proxmox_token(form, current, moved)
    try:
        updated = current
        if key in API_SOURCES:
            updated = connections.apply_form(updated, key, form, base)
        if key in ("nvd", "dockhand"):  # NVD-Key bzw. Trivy-Einstellungen
            updated = connections.apply_form(updated, "general", form)
    except ValidationError as exc:
        return False, "; ".join(e["msg"].removeprefix("Value error, ") for e in exc.errors())
    connections.save(db, base, updated)
    if key in ("nvd", "dockhand"):
        trigger_after_change(base, delay=1)
    eff = connections.effective_config(db, base)
    ok, msg = await run_in_threadpool(connections.check, key, eff)
    if moved and not ok and not _configured(key, eff):
        msg = (_("Adresse geändert – aus Sicherheitsgründen gelten gespeicherte Zugangsdaten nur für die "
                 "bisherige Adresse. Bitte das Passwort für die neue Adresse eintragen.") if key == "synology" else
               _("Adresse geändert – aus Sicherheitsgründen gelten gespeicherte Zugangsdaten nur für die "
                 "bisherige Adresse. Bitte den Token für die neue Adresse eintragen."))
    if ok and key in API_SOURCES:
        trigger_poll(key, base)
        msg = msg.removeprefix(_("Verbunden") + " – ") + " – " + _("die erste Abfrage läuft im Hintergrund.")
    return ok, msg


def _apply_registries(current: connections.Connections, form: dict) -> connections.Connections:
    """Einträge entfernen (registries.remove.<host>) und einen neuen hinzufügen bzw. ersetzen."""
    regs = [r for r in current.registries if f"registries.remove.{r.host}" not in form]
    host = form.get("registries.host", "").strip()
    user = form.get("registries.user", "").strip()
    token = form.get("registries.token", "").strip()
    if host or user or token:
        new = connections.Registry(host=host or "ghcr.io", user=user, token=token)
        old = next((r for r in regs if r.host == new.host), None)
        if old and not token:
            new.token = old.token  # nur Benutzer geändert
        if not new.user or not new.token:
            raise ValueError(_("Für eine Registry Benutzer und Token eintragen."))
        regs = [r for r in regs if r.host != new.host] + [new]
    return current.model_copy(update={"registries": regs})


def _rescan_failed(db: Session) -> None:
    """Container mit Scan-Fehler (z. B. fehlender Zugang) beim nächsten Lauf neu scannen."""
    for c in db.scalars(select(Container).where(Container.scan_error.is_not(None))):
        c.scanned_at = None
    db.commit()


@router.post("/einrichtung/{key}", response_class=HTMLResponse)
async def setup_save(key: str, request: Request, user: dict = Depends(current_user),
                     db: Session = Depends(get_session)):
    _check_key(key)
    ok, msg = await _save_and_check(request, db, key)
    if key == "github" and ok and not connections.load(db, request.app.state.cfg).github.repos:
        # Token gerade gespeichert: Seite neu laden, damit die Repository-Auswahl erscheint
        return HTMLResponse("", headers={"HX-Refresh": "true"})
    ctx = _page_ctx(request, db, key, user)
    ctx.update(ok=ok, msg=msg, hints=[] if ok else hints(key, msg), next=NEXT.get(key))
    return _render(request, "_setup_result.html", ctx)


@router.post("/einrichtung/{key}/entfernen", response_class=HTMLResponse)
def setup_remove(key: str, request: Request, user: dict = Depends(current_user),
                 db: Session = Depends(get_session)):
    _check_key(key)
    base: Config = request.app.state.cfg
    conn = connections.load(db, base)
    if key == "ntfy":
        settings = load_settings(db)
        settings.ntfy = NtfySettings()
        save_settings(db, settings)
        conn.ntfy_token = ""
    elif key == "nvd":
        conn.nvd_api_key = ""
    elif key == "registries":
        conn.registries = []
    elif key == "github":
        from app.models import Repo

        conn.github = connections.GitHub()
        for repo in db.scalars(select(Repo)):
            db.delete(repo)
        db.commit()
    else:
        setattr(conn, key, type(getattr(conn, key))())  # Abschnitt auf leer zurücksetzen
    connections.save(db, base, conn)
    eff = connections.effective_config(db, base)
    if key in API_SOURCES and _configured(key, eff):  # weiter über Umgebungsvariablen eingerichtet
        target = f"/einrichtung/{key}"
    elif key in API_SOURCES:
        # Systeme dieser Quelle entfernen, sonst meldet Moni sie bald als „still“
        if key == "dockhand":
            db.execute(delete(Container))
            st = db.get(FeedStatus, dockhand.FEED_NAME)
            if st:
                db.delete(st)
        else:
            for host in db.scalars(select(Host).where(Host.kind == HOST_KIND[key])):
                db.delete(host)
        db.commit()
        from app.rules import forget_orphans

        forget_orphans(db)
        target = f"/einrichtung?entfernt={key}"
    else:
        target = f"/einrichtung?entfernt={key}"
    if request.headers.get("hx-request"):
        return HTMLResponse("", headers={"HX-Redirect": target})
    return RedirectResponse(target, status_code=303)
