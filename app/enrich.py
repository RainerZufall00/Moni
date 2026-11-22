"""CVE-Bewertung: CISA KEV, FIRST EPSS und CVSS aus der NVD.

- KEV: komplette Liste, täglich (≈ 2 MB)
- EPSS: gebündelt für alle relevanten CVEs (100 je Anfrage), täglich und für neue CVEs sofort
- CVSS: NVD-API je CVE, lokal gespeichert. Ohne API-Key erlaubt die NVD 5 Anfragen je 30 s,
  mit Key (Secret ``moni_nvd_api_key``) 50. Neue CVEs ohne Bewertung („Awaiting Analysis“)
  werden täglich erneut geprüft, bewertete wöchentlich.
"""

import logging
import time
from collections.abc import Iterable
from datetime import timedelta

import httpx
from sqlalchemy import delete, insert, select
from sqlalchemy.orm import Session

from app.models import CveInfo, FeedStatus, HostCVE, KevEntry, utcnow

log = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_FEED = "cisa-kev"
UA = {"User-Agent": "moni-homelab-dashboard"}

# In Tests ersetzbar
transport: httpx.BaseTransport | None = None
sleep = time.sleep


def _client(timeout: float = 60) -> httpx.Client:
    return httpx.Client(transport=transport, timeout=timeout, headers=UA, follow_redirects=True)


# ---------------------------------------------------------------------------
# Welche CVEs sind relevant?
# ---------------------------------------------------------------------------

# Weitere Quellen (Container, Home Assistant) registrieren hier ihre offenen CVEs.
CVE_PROVIDERS: list = []


def relevant_cves(session: Session) -> set[str]:
    cves = set(session.scalars(select(HostCVE.cve).where(HostCVE.resolved_at.is_(None))))
    for provider in CVE_PROVIDERS:
        cves |= set(provider(session))
    return {c for c in cves if c.startswith("CVE-")}


def _info(session: Session, cve: str) -> CveInfo:
    info = session.get(CveInfo, cve)
    if info is None:
        info = CveInfo(cve=cve)
        session.add(info)
    return info


# ---------------------------------------------------------------------------
# KEV
# ---------------------------------------------------------------------------


def refresh_kev(session: Session) -> FeedStatus:
    status = session.get(FeedStatus, KEV_FEED) or FeedStatus(name=KEV_FEED)
    session.add(status)
    status.checked_at = utcnow()
    try:
        with _client() as c:
            resp = c.get(KEV_URL)
            resp.raise_for_status()
            data = resp.json()
        rows = [
            {"cve": v["cveID"], "date_added": v.get("dateAdded", ""),
             "name": (v.get("vulnerabilityName") or "")[:255],
             "ransomware": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"}
            for v in data.get("vulnerabilities", []) if v.get("cveID")
        ]
        if not rows:
            raise ValueError("KEV-Liste leer – Format geändert?")
        session.execute(delete(KevEntry))
        session.execute(insert(KevEntry), rows)
        status.entries = len(rows)
        status.updated_at = utcnow()
        status.last_modified = str(data.get("catalogVersion", ""))
        status.error = None
        session.commit()
        log.info("KEV geladen: %d Einträge", len(rows))
    except Exception as exc:  # noqa: BLE001
        session.rollback()
        status = session.get(FeedStatus, KEV_FEED) or FeedStatus(name=KEV_FEED)
        session.add(status)
        status.checked_at = utcnow()
        status.error = f"{type(exc).__name__}: {exc}"[:500]
        session.commit()
        log.warning("KEV konnte nicht geladen werden: %s", exc)
    return status


def kev_set(session: Session, cves: Iterable[str] | None = None) -> set[str]:
    q = select(KevEntry.cve)
    if cves is not None:
        q = q.where(KevEntry.cve.in_(list(cves)))
    return set(session.scalars(q))


# ---------------------------------------------------------------------------
# EPSS
# ---------------------------------------------------------------------------


def refresh_epss(session: Session, cves: Iterable[str]) -> int:
    """EPSS für die genannten CVEs holen (100 je Anfrage). Gibt die Zahl der Treffer zurück."""
    cves = sorted(set(cves))
    found = 0
    now = utcnow()
    with _client() as c:
        for i in range(0, len(cves), 100):
            chunk = cves[i:i + 100]
            try:
                resp = c.get(EPSS_URL, params={"cve": ",".join(chunk), "limit": 100})
                resp.raise_for_status()
                data = {row["cve"]: row for row in resp.json().get("data", [])}
            except (httpx.HTTPError, ValueError) as exc:
                log.warning("EPSS-Abfrage fehlgeschlagen: %s", exc)
                break
            for cve in chunk:
                info = _info(session, cve)
                info.epss_checked_at = now
                row = data.get(cve)
                if row:
                    info.epss = float(row["epss"])
                    info.epss_percentile = float(row.get("percentile") or 0)
                    found += 1
            session.commit()
    return found


# ---------------------------------------------------------------------------
# NVD / CVSS
# ---------------------------------------------------------------------------


def pick_cvss(metrics: dict) -> tuple[float, str, str, str] | None:
    """Bevorzugt CVSS 3.1 der NVD (Primary), dann 3.1/3.0 anderer Quellen, dann 4.0, dann 2."""
    order = ["cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"]
    for key in order:
        entries = metrics.get(key) or []
        entries = sorted(entries, key=lambda e: 0 if e.get("type") == "Primary" else 1)
        for entry in entries:
            data = entry.get("cvssData") or {}
            score = data.get("baseScore")
            if score is not None:
                severity = data.get("baseSeverity") or entry.get("baseSeverity") or ""
                return float(score), str(data.get("version", "")), data.get("vectorString", ""), severity
    return None


def nvd_due(session: Session, cves: Iterable[str]) -> list[str]:
    """CVEs, deren CVSS (neu) abgefragt werden sollte."""
    now = utcnow()
    infos = {i.cve: i for i in session.scalars(select(CveInfo).where(CveInfo.cve.in_(list(cves))))}
    due = []
    for cve in cves:
        info = infos.get(cve)
        if info is None or info.nvd_checked_at is None:
            due.append(cve)
        elif info.cvss is None and now - info.nvd_checked_at > timedelta(hours=20):
            due.append(cve)  # noch nicht bewertet → täglich erneut
        elif now - info.nvd_checked_at > timedelta(days=7):
            due.append(cve)
    # nie abgefragte zuerst
    due.sort(key=lambda c: (infos.get(c) is not None and infos[c].nvd_checked_at is not None, c))
    return due


def refresh_nvd(session: Session, cves: list[str], api_key: str = "", limit: int = 200) -> int:
    """CVSS für bis zu ``limit`` CVEs aus der NVD holen (mit Rate-Limit)."""
    delay = 0.7 if api_key else 6.5
    headers = {"apiKey": api_key} if api_key else {}
    done = 0
    with _client(timeout=30) as c:
        for cve in cves[:limit]:
            try:
                resp = c.get(NVD_URL, params={"cveId": cve}, headers=headers)
                if resp.status_code in (403, 429, 503):  # Rate-Limit: später weiter
                    log.info("NVD-Rate-Limit erreicht (%s), Rest beim nächsten Lauf", resp.status_code)
                    break
                resp.raise_for_status()
                vulns = resp.json().get("vulnerabilities") or []
            except (httpx.HTTPError, ValueError) as exc:
                log.warning("NVD-Abfrage für %s fehlgeschlagen: %s", cve, exc)
                break
            info = _info(session, cve)
            info.nvd_checked_at = utcnow()
            if vulns:
                data = vulns[0].get("cve", {})
                info.nvd_status = (data.get("vulnStatus") or "")[:32]
                picked = pick_cvss(data.get("metrics") or {})
                if picked:
                    info.cvss, info.cvss_version, info.cvss_vector, info.severity = picked
                desc = next((d["value"] for d in data.get("descriptions", []) if d.get("lang") == "en"), "")
                if desc:
                    info.description = desc[:1000]
            else:
                info.nvd_status = "unbekannt"
            session.commit()
            done += 1
            sleep(delay)
    return done


# ---------------------------------------------------------------------------
# Abläufe
# ---------------------------------------------------------------------------


def enrich_new(session: Session, api_key: str = "", nvd_limit: int = 40) -> None:
    """Häufig (alle 30 min): EPSS und CVSS für neue CVEs, KEV falls älter als ein Tag."""
    status = session.get(FeedStatus, KEV_FEED)
    if status is None or status.updated_at is None or utcnow() - status.updated_at > timedelta(hours=24):
        refresh_kev(session)
    cves = relevant_cves(session)
    known_epss = set(session.scalars(
        select(CveInfo.cve).where(CveInfo.cve.in_(list(cves)), CveInfo.epss_checked_at.is_not(None))
    ))
    new = cves - known_epss
    if new:
        refresh_epss(session, new)
    never = [c for c in nvd_due(session, cves)
             if (session.get(CveInfo, c) is None or session.get(CveInfo, c).nvd_checked_at is None)]
    if never:
        refresh_nvd(session, never, api_key, limit=nvd_limit)


def enrich_daily(session: Session, api_key: str = "", nvd_limit: int = 300) -> None:
    """Täglich: KEV komplett, EPSS für alle relevanten CVEs, fällige CVSS-Abfragen."""
    refresh_kev(session)
    cves = relevant_cves(session)
    if cves:
        refresh_epss(session, cves)
        refresh_nvd(session, nvd_due(session, cves), api_key, limit=nvd_limit)
