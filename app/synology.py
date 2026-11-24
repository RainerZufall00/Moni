"""Synology DSM: Updates per Web-API und Sicherheitshinweise aus dem Synology-RSS.

DSM-API (eigener Account nur für Moni; Admin-Rechte nötig, 2FA aus):
- ``SYNO.API.Auth`` login/logout
- ``SYNO.DSM.Info`` getinfo                 – Modell, DSM-Version
- ``SYNO.Core.Upgrade.Server`` check        – DSM-Update verfügbar?
- ``SYNO.Core.Package`` list                – installierte Pakete
- ``SYNO.Core.Package.Server`` list         – Paketkatalog (neuere Versionen)

Sicherheitshinweise: Einträge im RSS, die DSM oder ein installiertes Paket nennen. Für jeden lädt
Moni die Detailseite und liest die Tabelle „Affected Products“ (Produkt, Schwere, „Upgrade to
7.2.2-72806-10 or above“ / „OnGoing“ / „Not affected“) und vergleicht sie mit der installierten
DSM- bzw. Paketversion:

- installierte Version älter als der Fix → betroffen (Fund, Push)
- „OnGoing“ mit empfohlener Version (z. B. Wechsel auf DSM 7.3) → betroffen, Empfehlung als Fix
- „OnGoing“ ohne Empfehlung → nur Anzeige und Bericht (es gibt nichts einzuspielen)
- Version aktuell, „Not affected“ oder Zweig nicht aufgeführt → nicht betroffen
- Detailseite nicht lesbar → wie bisher: gemeldet, mit Hinweis „Version nicht prüfbar“

Gemeldet wird nur, was in den letzten 30 Tagen veröffentlicht wurde, damit der erste Start nicht
den ganzen Altbestand meldet. Einträge „None of Synology's products are affected“ werden ignoriert.
"""

import html
import logging
import re
import secrets
from dataclasses import dataclass, field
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
from app.i18n import _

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
            row = session.get(SynologyAdvisory, a["id"])
            if row is None:
                session.add(SynologyAdvisory(**a))
            else:  # Details (Tabelle) behalten
                for k, v in a.items():
                    setattr(row, k, v)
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


def _is_dsm(norm: str) -> bool:
    """„DSM“ oder „DSM 7.2“ – nicht „DSM UC“ oder „DSM Enterprise“."""
    return norm == "dsm" or re.fullmatch(r"dsm \d+(\.\d+)*", norm) is not None


def matches(advisory: SynologyAdvisory, installed: set[str]) -> list[str]:
    """Welche Produkte des Hinweises betreffen diese NAS? (DSM oder installiertes Paket)"""
    hits = []
    for product in advisory.products:
        norm = normalize_product(product)
        if _is_dsm(norm) or norm in installed:
            hits.append(product)
    return hits


# ---------------------------------------------------------------------------
# Detailseite: betroffene Versionen
# ---------------------------------------------------------------------------

FIX_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?-(\d+)(?:-(\d+))?")
INSTALLED_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?-(\d+)(?:\s*Update\s*(\d+))?", re.I)
DETAIL_PREFIX = "https://www.synology.com/"


def parse_version(text: str, installed: bool = False) -> tuple | None:
    """'DSM 7.2.2-72806 Update 3' bzw. '7.2.2-72806-3' → (7, 2, 2, 72806, 3)."""
    m = (INSTALLED_RE if installed else FIX_RE).search(text or "")
    return tuple(int(g or 0) for g in m.groups()) if m else None


def _cell(raw: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", raw))).strip()


def parse_affected(page: str) -> list[dict]:
    start = page.find("Affected Products")
    if start < 0:
        return []
    table = page[start:page.find("</table>", start)]
    rows = []
    for tr in re.findall(r"<tr[^>]*>(.*?)</tr>", table, re.S):
        cells = [_cell(c) for c in re.findall(r"<td[^>]*>(.*?)</td>", tr, re.S)]
        if len(cells) < 3 or not cells[0]:
            continue
        product, severity, fixed = cells[:3]
        low = fixed.lower()
        if "not affected" in severity.lower() or "not affected" in low:
            status = "not_affected"
        elif low.startswith("ongoing"):
            status = "ongoing"
        elif FIX_RE.search(fixed):
            status = "fixed"
        else:
            status = "unknown"
        rows.append({"product": product[:80], "severity": severity[:40], "status": status,
                     "fixed": [m.group(0) for m in FIX_RE.finditer(fixed)][:6], "note": fixed[:200]})
    return rows


def refresh_details(session: Session, limit: int = 15) -> int:
    """Detailseiten der Hinweise laden, die DSM oder ein installiertes Paket betreffen könnten.
    Einmalig; Hinweise mit „OnGoing“ alle 12 Stunden erneut (Synology ergänzt dann den Fix)."""
    now = utcnow()
    installed: set[str] = set()
    for host in session.scalars(select(Host).where(Host.kind == "synology")):
        installed |= set(host.installed_names or [])
    done = 0
    for a in session.scalars(select(SynologyAdvisory).order_by(SynologyAdvisory.published.desc())):
        if done >= limit:
            break
        if a.not_affected or not a.link.startswith(DETAIL_PREFIX) or not matches(a, installed):
            continue
        if a.published and a.published < now - timedelta(days=365):
            continue
        ongoing = any(r.get("status") == "ongoing" for r in a.affected or [])
        if a.details_at and not ((ongoing or a.affected is None) and now - a.details_at > timedelta(hours=12)):
            continue
        a.details_at = now
        done += 1
        try:
            with httpx.Client(transport=transport, timeout=30, follow_redirects=True,
                              headers={"User-Agent": "moni-homelab-dashboard"}) as c:
                resp = c.get(a.link)
                resp.raise_for_status()
            rows = parse_affected(resp.text)
            a.affected = rows or None
            if not rows:
                log.info("Synology %s: keine Tabelle „Affected Products“ gefunden", a.id)
        except httpx.HTTPError as exc:
            log.info("Synology %s: Detailseite nicht abrufbar (%s)", a.id, exc)
    session.commit()
    return done


@dataclass
class Assessment:
    state: str  # affected | ongoing | unknown | pending | ok
    lines: list[str] = field(default_factory=list)  # je betroffenem Produkt eine Zeile
    fix: str = ""  # für Fund und Push

    @property
    def notify(self) -> bool:
        return self.state in ("affected", "unknown") or (self.state == "ongoing" and bool(self.fix))


STATE_RANK = {"affected": 0, "ongoing": 1, "unknown": 2, "pending": 3, "ok": 4}


def _is_fixed(inst: tuple, fixes: list[tuple]) -> bool:
    same = [f for f in fixes if f[:3] == inst[:3]]  # gleicher Zweig, z. B. 7.2.2
    return inst >= min(same) if same else inst >= max(fixes)


def assess(advisory: SynologyAdvisory, host: Host) -> Assessment:
    installed = set(host.installed_names or [])
    hits = matches(advisory, installed)
    if not advisory.affected and advisory.details_at is None:
        return Assessment("pending", [_("{products}: Detailseite wird noch gelesen").format(products=", ".join(hits))])
    if not advisory.affected:
        return Assessment("unknown", [", ".join(hits)],
                          _("{products} – Version nicht prüfbar, Hinweis lesen").format(products=", ".join(hits)))
    versions = host.installed_versions or {}
    results: list[tuple[str, str, str]] = []
    for row in advisory.affected:
        norm = normalize_product(row["product"])
        m = re.fullmatch(r"(.*?)\s*(\d+(?:\.\d+)*)", norm)
        base, branch = (m.group(1).strip(), tuple(int(x) for x in m.group(2).split("."))) if m else (norm, ())
        if base == "dsm":
            text, is_dsm = versions.get("dsm", ""), True
        elif base in installed:
            text, is_dsm = versions.get(base, ""), False
        else:
            continue
        inst = parse_version(text, installed=is_dsm)
        if inst is None:
            if not branch:
                results.append(("unknown", _("{product}: installierte Version unbekannt").format(product=row["product"]), ""))
            continue
        if branch and inst[:len(branch)] != branch:
            continue  # anderer Zweig, z. B. Zeile „DSM 7.3“ bei DSM 7.2
        shown = text.removeprefix("DSM ").strip()
        if row["status"] == "not_affected":
            results.append(("ok", _("{product}: nicht betroffen").format(product=row["product"]), ""))
        elif row["status"] == "ongoing":
            rec = row["fixed"][0] if row["fixed"] else ""
            line = _("{product}: noch kein Patch").format(product=row["product"])
            if rec:
                line += " – " + _("Synology empfiehlt {version}").format(version=rec)
            results.append(("ongoing", line, _("Wechsel auf {version} empfohlen (kein Patch für {product})").format(
                version=rec, product=row["product"]) if rec else ""))
        elif row["status"] == "fixed":
            fixes = [v for v in (parse_version(f) for f in row["fixed"]) if v]
            if _is_fixed(inst, fixes):
                results.append(("ok", _("{product}: {version} ist aktuell (behoben ab {fixed})").format(
                    product=row["product"], version=shown, fixed=", ".join(row["fixed"])), ""))
            else:
                target = next((f for f, p in zip(row["fixed"], fixes) if p[:3] == inst[:3]), row["fixed"][-1])
                results.append(("affected", _("{product}: {version} betroffen – behoben ab {fixed}").format(
                                    product=row["product"], version=shown, fixed=target),
                                _("{product} auf {version} aktualisieren").format(product=row["product"], version=target)))
        else:
            results.append(("unknown", f"{row['product']}: {row['note'] or _('unklar')}", ""))
    if not results:
        return Assessment("ok", [_("{products}: deine Version ist nicht aufgeführt").format(products=", ".join(hits))])
    state = min((r[0] for r in results), key=STATE_RANK.get)
    fixes = [r[2] for r in results if r[0] == state and r[2]]
    fix = "; ".join(fixes) or (_("{products} – Hinweis lesen").format(products=", ".join(hits)) if state == "unknown" else "")
    return Assessment(state, [r[1] for r in results], fix)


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
        raise DsmError(_("DSM nicht erreichbar ({api}): {error}").format(api=api, error=exc)) from exc
    if not body.get("success"):
        code = (body.get("error") or {}).get("code")
        hint = {400: _("Benutzer oder Passwort falsch"), 401: _("Konto deaktiviert"), 402: _("Keine Berechtigung"),
                403: _("2-Faktor-Anmeldung aktiv – für das Moni-Konto abschalten"), 105: _("Keine Berechtigung (Admin nötig)"),
                119: _("Sitzung ungültig")}.get(code, "")
        raise DsmError(_("DSM-Fehler {code} bei {call}").format(code=code, call=f"{api}.{method}") + (f": {hint}" if hint else ""))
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
            raise DsmError(_("DSM-Anmeldung ohne Sitzungs-ID"))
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
    versions = {"dsm": version}
    for p in data["installed"].get("packages") or []:
        name = normalize_product(p.get("name") or p.get("dname") or p.get("id") or "")
        if name and p.get("version"):
            versions[name] = str(p["version"])[:64]
    host.installed_versions = versions
    session.commit()
    return host


def poll(session: Session, cfg: Config) -> list[str]:
    status = session.get(FeedStatus, FEED_NAME)
    if status is None or status.updated_at is None or utcnow() - status.updated_at > timedelta(hours=6):
        refresh_rss(session)
    if not cfg.synology_configured:
        return [_("Synology ist nicht konfiguriert")]
    try:
        apply(session, fetch(cfg))
    except DsmError as exc:
        host = _host(session)
        host.poll_error = str(exc)[:500]
        session.commit()
        log.warning("Synology: %s", exc)
        return [str(exc)]
    refresh_details(session)
    return []


# ---------------------------------------------------------------------------
# Funde für die Regeln
# ---------------------------------------------------------------------------


def relevant(session: Session, host: Host, days: int = RECENT_DAYS) -> list[tuple[SynologyAdvisory, Assessment]]:
    """Hinweise zu DSM oder installierten Paketen mit Bewertung gegen die installierten Versionen."""
    installed = set(host.installed_names or [])
    since = utcnow() - timedelta(days=days)
    out = []
    for a in session.scalars(select(SynologyAdvisory).order_by(SynologyAdvisory.published.desc())):
        if a.not_affected or (a.published and a.published < since):
            continue
        if matches(a, installed):
            out.append((a, assess(a, host)))
    return out


def dsm_findings(session: Session) -> list[Finding]:
    findings = []
    for host in session.scalars(select(Host).where(Host.kind == "synology", Host.last_seen_at.is_not(None))):
        for a, res in relevant(session, host):
            if not res.notify:
                continue  # aktuell, nicht betroffen oder noch nichts einzuspielen
            findings.append(Finding(
                subject=f"host:{host.id}", subject_name=host.name, url=f"/systeme/{host.id}", stage=host.stage,
                cve=a.id, fix=res.fix, first_seen=a.published or utcnow(), kind="dsm",
                description=a.summary[:300], extra={"link": a.link, "cves": a.cves},
            ))
    return findings


def report_sections(session: Session, s) -> list:
    from app.report import ReportSection

    section = ReportSection(_("Synology-Sicherheitshinweise (letzte {n} Tage)").format(n=RECENT_DAYS))
    for host in session.scalars(select(Host).where(Host.kind == "synology", Host.last_seen_at.is_not(None))):
        for a, res in relevant(session, host):
            if res.state in ("ok", "pending"):
                continue
            prefix = {"ongoing": _("noch kein Patch") + " – ", "unknown": _("Version nicht prüfbar") + " – "}.get(res.state, "")
            section.lines.append(f"{host.name}: {a.id} – {prefix}{'; '.join(res.lines)}")
    return [section]


def register() -> None:
    from app import report, rules

    if dsm_findings not in rules.FINDING_PROVIDERS:
        rules.FINDING_PROVIDERS.append(dsm_findings)
        report.REPORT_PROVIDERS.append(report_sections)
