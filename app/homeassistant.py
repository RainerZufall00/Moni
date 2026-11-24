"""Home Assistant (HAOS) per REST-API abfragen und mit Sicherheitshinweisen abgleichen.

- ``GET /api/config``  – Core-Version
- ``GET /api/states``  – ``update.*``-Entities (Core, Supervisor, OS, Add-ons, HACS) mit
  ``installed_version`` und ``latest_version``

Sicherheitshinweise:
- Core: OSV.dev (PyPI-Paket ``homeassistant``, spiegelt die GitHub-Advisories)
- Supervisor und Operating System: GitHub Security Advisories der jeweiligen Repositories

Eine CVE gilt als „vom Update behoben“, wenn die installierte Version betroffen ist und die
verfügbare Version den Fix enthält. HA wird als System mit ``kind="homeassistant"`` geführt;
Updates erscheinen als Pakete, Funde als HostCVE (gleiche Regeln wie bei den Hosts).
"""

import logging
import re
import secrets
import time
from dataclasses import dataclass
from datetime import timedelta

import httpx
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.config import Config
from app.hosts import Upgradable, hash_token, replace_packages
from app.models import FeedStatus, HaAdvisory, Host, HostCVE, utcnow
from app.i18n import _

log = logging.getLogger(__name__)

OSV_URL = "https://api.osv.dev/v1/query"
GITHUB_ADVISORIES = "https://api.github.com/repos/home-assistant/{repo}/security-advisories"
REPOS = {"supervisor": "supervisor", "os": "operating-system"}
FEED_NAME = "ha-advisories"
COMPONENT_LABEL = {"core": "Home Assistant Core", "supervisor": "Home Assistant Supervisor",
                   "os": "Home Assistant Operating System"}

# In Tests ersetzbar
transport: httpx.BaseTransport | None = None


class HaError(Exception):
    pass


# ---------------------------------------------------------------------------
# Versionen (CalVer wie 2025.11.2, OS wie 16.3, Supervisor wie 2025.11.5)
# ---------------------------------------------------------------------------


def vkey(version: str) -> tuple:
    parts = []
    for p in re.split(r"[.\-]", str(version).strip().lstrip("v")):
        m = re.match(r"(\d+)(.*)", p)
        if m:
            parts.append((int(m.group(1)), m.group(2)))
        elif p:
            parts.append((-1, p))  # z. B. "dev", "rc"
    while parts and parts[-1] == (0, ""):
        parts.pop()
    return tuple(parts)


def in_range(version: str, introduced: str, fixed: str) -> bool:
    v = vkey(version)
    if introduced and introduced != "0" and v < vkey(introduced):
        return False
    return not fixed or v < vkey(fixed)


def parse_github_range(expr: str) -> list[tuple[str, str]]:
    """'>= 2023.1.0, < 2023.3.1' → [('2023.1.0', '2023.3.1')]; '< 9.5' → [('0', '9.5')]."""
    introduced, fixed = "0", ""
    for part in (expr or "").split(","):
        part = part.strip()
        m = re.match(r"(>=|>|<=|<|=)\s*(\S+)", part)
        if not m:
            continue
        op, ver = m.groups()
        if op in (">=", ">"):
            introduced = ver
        elif op == "<":
            fixed = ver
        elif op in ("<=", "="):
            fixed = ver + ".9999"  # inklusiv: alles bis einschließlich ver
    return [(introduced, fixed)] if fixed or introduced != "0" else []


# ---------------------------------------------------------------------------
# Hinweise laden
# ---------------------------------------------------------------------------


def _client(cfg: Config | None = None, timeout: float = 30) -> httpx.Client:
    return httpx.Client(transport=transport, timeout=timeout, follow_redirects=True,
                        headers={"User-Agent": "moni-homelab-dashboard"})


RETRY_DELAYS = (3, 10)  # Sekunden; in Tests auf 0 gesetzt


def _request(c: httpx.Client, method: str, url: str, **kw) -> httpx.Response:
    """Anfrage mit zwei Wiederholungen bei vorübergehenden Fehlern (502/503/504, Zeitüberschreitung)."""
    for attempt in range(len(RETRY_DELAYS) + 1):
        try:
            resp = c.request(method, url, **kw)
            if resp.status_code not in (502, 503, 504) or attempt == len(RETRY_DELAYS):
                resp.raise_for_status()
                return resp
        except (httpx.TimeoutException, httpx.NetworkError):
            if attempt == len(RETRY_DELAYS):
                raise
        time.sleep(RETRY_DELAYS[attempt])
    raise AssertionError("unreachable")


def _short_error(exc: Exception) -> str:
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        if code >= 500:
            return _("Dienst antwortet gerade nicht (HTTP {code}) – vorhandene Hinweise bleiben, neuer Versuch bei der "
                     "nächsten Abfrage").format(code=code)
        if code in (403, 429):
            return _("Abfragelimit erreicht (HTTP {code}) – neuer Versuch bei der nächsten Abfrage").format(code=code)
        return f"HTTP {code}"
    if isinstance(exc, httpx.TimeoutException):
        return _("Zeitüberschreitung – neuer Versuch bei der nächsten Abfrage")
    return str(exc)[:200]


def fetch_core_advisories(c: httpx.Client) -> list[dict]:
    resp = _request(c, "POST", OSV_URL, json={"package": {"name": "homeassistant", "ecosystem": "PyPI"}})
    resp.raise_for_status()
    out = []
    for v in resp.json().get("vulns", []):
        ranges = []
        for aff in v.get("affected", []):
            if (aff.get("package") or {}).get("name", "").lower() != "homeassistant":
                continue
            for r in aff.get("ranges", []):
                intro = ""
                for ev in r.get("events", []):
                    if "introduced" in ev:
                        intro = ev["introduced"]
                    elif "fixed" in ev:
                        ranges.append([intro or "0", ev["fixed"]])
                        intro = ""
        if not ranges:
            continue
        aliases = v.get("aliases") or []
        cve = next((a for a in aliases if a.startswith("CVE-")), "")
        out.append({"id": v["id"], "component": "core", "cve": cve, "summary": (v.get("summary") or "")[:500],
                    "ranges": ranges, "cvss": None,
                    "url": f"https://osv.dev/vulnerability/{v['id']}"})
    return out


def fetch_github_advisories(c: httpx.Client, component: str) -> list[dict]:
    resp = _request(c, "GET", GITHUB_ADVISORIES.format(repo=REPOS[component]),
                    params={"state": "published", "per_page": 100},
                    headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
    out = []
    for a in resp.json():
        ranges = []
        for vuln in a.get("vulnerabilities") or []:
            for intro, fixed in parse_github_range(vuln.get("vulnerable_version_range") or ""):
                patched = (vuln.get("patched_versions") or "").split(",")[0].strip()
                ranges.append([intro, patched or fixed])
        if not ranges:
            continue
        sev = a.get("cvss_severities") or {}
        score = ((sev.get("cvss_v3") or {}).get("score") or (a.get("cvss") or {}).get("score")
                 or (sev.get("cvss_v4") or {}).get("score"))
        out.append({"id": a.get("ghsa_id") or a.get("cve_id"), "component": component, "cve": a.get("cve_id") or "",
                    "summary": (a.get("summary") or "")[:500], "ranges": ranges,
                    "cvss": float(score) if score else None, "url": a.get("html_url") or ""})
    return out


def refresh_advisories(session: Session) -> FeedStatus:
    status = session.get(FeedStatus, FEED_NAME) or FeedStatus(name=FEED_NAME)
    session.add(status)
    status.checked_at = utcnow()
    collected: list[dict] = []
    errors = []
    with _client() as c:
        try:
            collected += fetch_core_advisories(c)
        except (httpx.HTTPError, ValueError) as exc:
            errors.append(f"Core (OSV): {_short_error(exc)}")
        for component in REPOS:
            try:
                collected += fetch_github_advisories(c, component)
            except (httpx.HTTPError, ValueError) as exc:
                errors.append(f"{component} (GitHub): {_short_error(exc)}")
    components = {a["component"] for a in collected}
    if components:
        session.execute(delete(HaAdvisory).where(HaAdvisory.component.in_(components)))
        for a in collected:
            if a["id"]:
                session.merge(HaAdvisory(**a))
        status.updated_at = utcnow()
    status.entries = session.query(HaAdvisory).count()
    status.error = "; ".join(errors)[:500] or None
    session.commit()
    return status


# ---------------------------------------------------------------------------
# Home Assistant abfragen
# ---------------------------------------------------------------------------


@dataclass
class HaState:
    core_version: str
    updates: list[dict]  # entity_id, title, installed, latest, component
    location: str


def component_of(entity_id: str, title: str) -> str:
    text = f"{entity_id} {title}".lower()
    if "operating_system" in text or "operating system" in text:
        return "os"
    if "supervisor" in text:
        return "supervisor"
    if "home_assistant_core" in text or "home assistant core" in text:
        return "core"
    return "addon"


def fetch(cfg: Config, timeout: float = 30) -> HaState:
    headers = {"Authorization": f"Bearer {cfg.ha_token.get_secret_value()}"}
    try:
        with httpx.Client(base_url=cfg.ha_url.rstrip("/"), headers=headers, verify=cfg.ha_verify_tls,
                          timeout=timeout, transport=transport) as c:
            conf = c.get("/api/config")
            if conf.status_code in (401, 403):
                raise HaError(_("HTTP {code}: Token ungültig").format(code=conf.status_code))
            conf.raise_for_status()
            states = c.get("/api/states")
            states.raise_for_status()
    except httpx.HTTPError as exc:
        raise HaError(_("Home Assistant nicht erreichbar: {error}").format(error=exc)) from exc
    updates = []
    for st in states.json():
        eid = st.get("entity_id", "")
        if not eid.startswith("update."):
            continue
        attr = st.get("attributes") or {}
        title = attr.get("title") or attr.get("friendly_name") or eid
        updates.append({"entity_id": eid, "title": str(title), "installed": str(attr.get("installed_version") or ""),
                        "latest": str(attr.get("latest_version") or ""), "on": st.get("state") == "on",
                        "component": component_of(eid, str(title))})
    data = conf.json()
    return HaState(core_version=str(data.get("version", "")), updates=updates,
                   location=str(data.get("location_name", "")))


def _host(session: Session) -> Host:
    host = session.scalar(select(Host).where(Host.kind == "homeassistant"))
    if host is None:
        name = "homeassistant"
        if session.scalar(select(Host).where(Host.name == name)) is not None:
            name = "homeassistant-ha"
        host = Host(name=name, kind="homeassistant", stage=2, moni_url="",
                    token_hash=hash_token(secrets.token_hex(32)), token_hint="")
        session.add(host)
        session.flush()
    return host


def versions(state: HaState) -> dict[str, tuple[str, str]]:
    """Komponente → (installiert, verfügbar)."""
    out = {"core": (state.core_version, state.core_version)}
    for u in state.updates:
        if u["component"] in ("core", "supervisor", "os") and u["installed"]:
            out[u["component"]] = (u["installed"], u["latest"] if u["on"] and u["latest"] else u["installed"])
    return out


def fixed_by_update(advisories: list[HaAdvisory], comps: dict[str, tuple[str, str]]) -> list[tuple[HaAdvisory, str]]:
    found = []
    for a in advisories:
        if a.component not in comps:
            continue
        installed, available = comps[a.component]
        for intro, fixed in a.ranges:
            if fixed and in_range(installed, intro, fixed) and not in_range(available, intro, fixed):
                found.append((a, fixed))
                break
    return found


def apply(session: Session, state: HaState) -> int:
    now = utcnow()
    host = _host(session)
    comps = versions(state)
    host.last_seen_at = now
    host.stale_notified_at = None
    host.poll_error = None
    host.hostname = state.location
    host.os_pretty = f"Home Assistant {state.core_version}"
    if "os" in comps:
        host.os_pretty += f" · OS {comps['os'][0]}"
    host.os_codename = ""
    host.kernel = ""
    host.reboot_required = False
    items = []
    for u in state.updates:
        if not u["on"]:
            continue
        origin = {"core": "Core", "supervisor": "Supervisor", "os": "OS"}.get(u["component"], "Add-on")
        items.append(Upgradable(name=u["title"][:128], origin=f"Home Assistant {origin}" if origin != "Add-on" else "Add-on",
                                candidate=u["latest"], arch="", installed=u["installed"],
                                source=COMPONENT_LABEL.get(u["component"], u["title"][:128])))
    replace_packages(host, items, now)
    session.flush()

    advisories = session.scalars(select(HaAdvisory)).all()
    current = {(a.cve or a.id): (a, fixed) for a, fixed in fixed_by_update(advisories, comps)}
    existing = {c.cve: c for c in host.cves}
    for key, (a, fixed) in current.items():
        row = existing.get(key)
        source = COMPONENT_LABEL[a.component]
        if row is None:
            host.cves.append(HostCVE(cve=key, source=source, fixed_version=fixed, urgency="", first_seen=now, last_seen=now))
        else:
            if row.resolved_at is not None:
                row.resolved_at, row.first_seen = None, now
            row.last_seen, row.fixed_version, row.source = now, fixed, source
    for key, row in existing.items():
        if key not in current and row.resolved_at is None:
            row.resolved_at = now
    session.commit()
    return len(current)


def poll(session: Session, cfg: Config) -> list[str]:
    if not cfg.ha_configured:
        return [_("Home Assistant ist nicht konfiguriert")]
    status = session.get(FeedStatus, FEED_NAME)
    now = utcnow()
    retry = status is not None and status.error and status.checked_at and now - status.checked_at > timedelta(hours=1)
    if status is None or status.updated_at is None or now - status.updated_at > timedelta(hours=20) or retry:
        refresh_advisories(session)
    try:
        state = fetch(cfg)
    except (HaError, ValueError) as exc:
        host = _host(session)
        host.poll_error = str(exc)[:500]
        session.commit()
        log.warning("Home Assistant: %s", exc)
        return [str(exc)]
    count = apply(session, state)
    log.info("Home Assistant: %d Updates, %d Hinweise mit Fix", sum(u["on"] for u in state.updates), count)
    return []


def advisory_cvss(session: Session) -> dict[str, float]:
    """CVSS aus den Advisories (für Funde ohne NVD-Bewertung, z. B. GHSA ohne CVE)."""
    return {(a.cve or a.id): a.cvss for a in session.scalars(select(HaAdvisory)) if a.cvss is not None}
