"""Synology DSM: Updates per Web-API und Sicherheitshinweise aus dem Synology-RSS.

DSM-API (eigener Account nur für Moni; Admin-Rechte nötig, 2FA aus):
- ``SYNO.API.Auth`` login/logout
- ``SYNO.DSM.Info`` getinfo                 – Modell, DSM-Version
- ``SYNO.Core.Upgrade.Server`` check        – DSM-Update verfügbar?
- ``SYNO.Core.Package`` list                – installierte Pakete
- ``SYNO.Core.Package.Server`` list         – Paketkatalog (neuere Versionen)

Sicherheitshinweise (keine Versionslogik): neue Einträge im RSS, die DSM oder ein installiertes
Paket nennen, werden gemeldet – nur aus den letzten 30 Tagen, damit der erste Start nicht den
ganzen Altbestand meldet. Einträge „None of Synology's products are affected“ werden ignoriert.
"""

import logging
import re
import secrets
import xml.etree.ElementTree as ET
from datetime import timedelta
from email.utils import parsedate_to_datetime

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Config
from app.hosts import Upgradable, hash_token, replace_packages
from app.models import FeedStatus, Host, SynologyAdvisory, utcnow
from app.rules import Finding

log = logging.getLogger(__name__)

RSS_URL = "https://www.synology.com/api/rssfeed/security/en-uk"
FEED_NAME = "synology-rss"
RECENT_DAYS = 30

# In Tests ersetzbar
transport: httpx.BaseTransport | None = None


class DsmError(Exception):
    pass


# ---------------------------------------------------------------------------
# RSS
# ---------------------------------------------------------------------------


def parse_rss(xml_text: str) -> list[dict]:
    root = ET.fromstring(xml_text)
    out = []
    for item in root.iter("item"):
        title = (item.findtext("title") or "").strip()
        m = re.match(r"(Synology-SA-\d+:\d+)\s*(.*)", title)
        if not m:
            continue
        desc = (item.findtext("description") or "").strip()
        published = None
        if item.findtext("pubDate"):
            try:
                published = parsedate_to_datetime(item.findtext("pubDate"))
            except (TypeError, ValueError):
                published = None
        out.append({
            "id": m.group(1),
            "title": title[:255],
            "products": [p.strip() for p in m.group(2).split(",") if p.strip()],
            "link": link if (link := (item.findtext("link") or "").strip()[:255]).startswith("https://") else "",
            "published": published,
            "summary": desc[:1000],
            "cves": sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", desc)))[:50],
            "not_affected": "none of synology's products are affected" in desc.lower(),
        })
    return out


def refresh_rss(session: Session) -> FeedStatus:
    status = session.get(FeedStatus, FEED_NAME) or FeedStatus(name=FEED_NAME)
    session.add(status)
    status.checked_at = utcnow()
    try:
        with httpx.Client(transport=transport, timeout=30, headers={"User-Agent": "moni-homelab-dashboard"}) as c:
            resp = c.get(RSS_URL)
            resp.raise_for_status()
        items = parse_rss(resp.text)
        if not items:
            raise ValueError("RSS ohne Einträge – Format geändert?")
        for a in items:
            session.merge(SynologyAdvisory(**a))
        status.entries = len(items)
        status.updated_at = utcnow()
        status.error = None
    except (httpx.HTTPError, ValueError, ET.ParseError) as exc:
        status.error = f"{type(exc).__name__}: {exc}"[:500]
        log.warning("Synology-RSS: %s", exc)
    session.commit()
    return status


def normalize_product(name: str) -> str:
    name = re.sub(r"\(.*?\)", "", name or "").strip().lower()
    return re.sub(r"^synology\s+", "", name).strip()


def matches(advisory: SynologyAdvisory, installed: set[str]) -> list[str]:
    """Welche Produkte des Hinweises betreffen diese NAS? (DSM oder installiertes Paket)"""
    hits = []
    for product in advisory.products:
        norm = normalize_product(product)
        if norm == "dsm" or norm.startswith("dsm ") or norm in installed:
            hits.append(product)
    return hits


# ---------------------------------------------------------------------------
# DSM-API
# ---------------------------------------------------------------------------


def _call(c: httpx.Client, api: str, method: str, version: int, sid: str | None = None, **params) -> dict:
    data = {"api": api, "method": method, "version": str(version), **params}
    if sid:
        data["_sid"] = sid
    try:
        resp = c.post("/webapi/entry.cgi", data=data)
        resp.raise_for_status()
        body = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise DsmError(f"DSM nicht erreichbar ({api}): {exc}") from exc
    if not body.get("success"):
        code = (body.get("error") or {}).get("code")
        hint = {400: "Benutzer oder Passwort falsch", 401: "Konto deaktiviert", 402: "Keine Berechtigung",
                403: "2-Faktor-Anmeldung aktiv – für das Moni-Konto abschalten", 105: "Keine Berechtigung (Admin nötig)",
                119: "Sitzung ungültig"}.get(code, "")
        raise DsmError(f"DSM-Fehler {code} bei {api}.{method}" + (f": {hint}" if hint else ""))
    return body.get("data") or {}


def _version_key(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v or ""))


def fetch(cfg: Config, timeout: float = 60) -> dict:
    with httpx.Client(base_url=cfg.synology_url.rstrip("/"), verify=cfg.synology_verify_tls, timeout=timeout,
                      transport=transport) as c:
        login = _call(c, "SYNO.API.Auth", "login", 6, account=cfg.synology_user,
                      passwd=cfg.synology_password.get_secret_value(), session="Moni", format="sid")
        sid = login.get("sid")
        if not sid:
            raise DsmError("DSM-Anmeldung ohne Sitzungs-ID")
        try:
            info = _call(c, "SYNO.DSM.Info", "getinfo", 2, sid)
            try:
                upgrade = _call(c, "SYNO.Core.Upgrade.Server", "check", 1, sid)
            except DsmError as exc:
                log.info("DSM-Update-Prüfung nicht möglich: %s", exc)
                upgrade = {}
            installed = _call(c, "SYNO.Core.Package", "list", 2, sid)
            try:
                catalog = _call(c, "SYNO.Core.Package.Server", "list", 2, sid, blforcereload="false",
                                blloadothers="false")
            except DsmError as exc:
                log.info("Paketkatalog nicht abrufbar: %s", exc)
                catalog = {}
        finally:
            try:
                _call(c, "SYNO.API.Auth", "logout", 6, sid, session="Moni")
            except DsmError:
                pass
    return {"info": info, "upgrade": upgrade, "installed": installed, "catalog": catalog}


def dsm_update(upgrade: dict) -> str:
    """Neue DSM-Version aus der Antwort von SYNO.Core.Upgrade.Server/check (tolerant gelesen)."""
    upd = upgrade.get("update") if isinstance(upgrade.get("update"), dict) else upgrade
    available = upd.get("available", upgrade.get("available"))
    if not available:
        return ""
    version = upd.get("version") or upd.get("version_string") or upd.get("versionStr") or ""
    if not version and upd.get("major") is not None:
        version = f"DSM {upd.get('major')}.{upd.get('minor', 0)}"
    return str(version) or "neue Version"


def package_updates(installed: dict, catalog: dict) -> list[dict]:
    cat = {}
    for p in catalog.get("packages") or catalog.get("data") or []:
        pid = p.get("id") or p.get("package")
        if pid:
            cat[pid] = p
    out = []
    for p in installed.get("packages") or []:
        pid = p.get("id")
        name = p.get("name") or p.get("dname") or pid
        cur = p.get("version", "")
        new = (cat.get(pid) or {}).get("version", "")
        if new and _version_key(new) > _version_key(cur):
            out.append({"id": pid, "name": name, "installed": cur, "candidate": new})
    return out


def _host(session: Session) -> Host:
    host = session.scalar(select(Host).where(Host.kind == "synology"))
    if host is None:
        name = "nas" if session.scalar(select(Host).where(Host.name == "nas")) is None else "synology"
        host = Host(name=name, kind="synology", stage=3, moni_url="",
                    token_hash=hash_token(secrets.token_hex(32)), token_hint="")
        session.add(host)
        session.flush()
    return host


def apply(session: Session, data: dict) -> Host:
    now = utcnow()
    host = _host(session)
    info = data["info"]
    version = info.get("version_string") or f"DSM {info.get('version', '')}".strip()
    host.last_seen_at = now
    host.stale_notified_at = None
    host.poll_error = None
    host.os_pretty = f"{version} · {info.get('model', '')}".strip(" ·")
    host.hostname = str(info.get("model", ""))
    host.os_codename = ""
    host.kernel = ""
    host.reboot_required = False
    items = []
    new_dsm = dsm_update(data["upgrade"])
    if new_dsm:
        items.append(Upgradable(name="DSM", origin="DSM", candidate=new_dsm, arch="", installed=version, source="DSM"))
    for p in package_updates(data["installed"], data["catalog"]):
        items.append(Upgradable(name=p["name"][:128], origin="Synology-Paket", candidate=p["candidate"], arch="",
                                installed=p["installed"], source=p["name"][:128]))
    replace_packages(host, items, now)
    names = {normalize_product(p.get("name") or p.get("dname") or p.get("id") or "")
             for p in data["installed"].get("packages") or []}
    host.installed_names = sorted(n for n in names if n)  # für den Abgleich mit dem RSS
    session.commit()
    return host


def poll(session: Session, cfg: Config) -> list[str]:
    status = session.get(FeedStatus, FEED_NAME)
    if status is None or status.updated_at is None or utcnow() - status.updated_at > timedelta(hours=6):
        refresh_rss(session)
    if not cfg.synology_configured:
        return ["Synology ist nicht konfiguriert"]
    try:
        apply(session, fetch(cfg))
    except DsmError as exc:
        host = _host(session)
        host.poll_error = str(exc)[:500]
        session.commit()
        log.warning("Synology: %s", exc)
        return [str(exc)]
    return []


# ---------------------------------------------------------------------------
# Funde für die Regeln
# ---------------------------------------------------------------------------


def relevant(session: Session, host: Host, days: int = RECENT_DAYS) -> list[tuple[SynologyAdvisory, list[str]]]:
    installed = set(host.installed_names or [])
    since = utcnow() - timedelta(days=days)
    out = []
    for a in session.scalars(select(SynologyAdvisory).order_by(SynologyAdvisory.published.desc())):
        if a.not_affected or (a.published and a.published < since):
            continue
        hits = matches(a, installed)
        if hits:
            out.append((a, hits))
    return out


def dsm_findings(session: Session) -> list[Finding]:
    findings = []
    for host in session.scalars(select(Host).where(Host.kind == "synology", Host.last_seen_at.is_not(None))):
        for a, hits in relevant(session, host):
            findings.append(Finding(
                subject=f"host:{host.id}", subject_name=host.name, url=f"/systeme/{host.id}", stage=host.stage,
                cve=a.id, fix=", ".join(hits), first_seen=a.published or utcnow(), kind="dsm",
                description=a.summary[:300], extra={"link": a.link, "cves": a.cves},
            ))
    return findings


def report_sections(session: Session, s) -> list:
    from app.report import ReportSection

    section = ReportSection(f"Synology-Sicherheitshinweise (letzte {RECENT_DAYS} Tage)")
    for host in session.scalars(select(Host).where(Host.kind == "synology", Host.last_seen_at.is_not(None))):
        for a, hits in relevant(session, host):
            section.lines.append(f"{host.name}: {a.id} – {', '.join(hits)}")
    return [section]


def register() -> None:
    from app import report, rules

    if dsm_findings not in rules.FINDING_PROVIDERS:
        rules.FINDING_PROVIDERS.append(dsm_findings)
        report.REPORT_PROVIDERS.append(report_sections)
