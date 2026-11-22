"""Debian Security Tracker: lokale Kopie und CVE-Berechnung für ausstehende Updates.

Für jedes Paket mit ausstehendem Update gilt eine CVE als „vom Update behoben“, wenn
der Tracker für das Quellpaket im Release des Hosts eine behobene Version F nennt mit

    installiert < F <= Kandidat

Liegt F schon unter der installierten Version, ist der Host nicht betroffen; liegt F
über dem Kandidaten, behebt dieses Update die CVE (noch) nicht. CVEs ohne Fix im
Release (status open/undetermined) werden bei Hosts nicht erfasst.
"""

import logging
import tempfile
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime

import httpx
import ijson
from debian.debian_support import version_compare
from sqlalchemy import delete, insert, select
from sqlalchemy.orm import Session

from app.models import DebianCVE, DebianFix, FeedStatus, Host, HostCVE, HostPackage, utcnow

log = logging.getLogger(__name__)

TRACKER_URL = "https://security-tracker.debian.org/tracker/data/json"
FEED_NAME = "debian-tracker"
# sid ändert sich laufend und ist für Hosts nicht relevant
SKIP_RELEASES = {"sid", "experimental"}
DESCRIPTION_MAX = 600

# In Tests ersetzbar
transport: httpx.BaseTransport | None = None

URGENCY_RANK = {"high": 0, "medium": 1, "low": 2, "not yet assigned": 3, "unimportant": 4, "end-of-life": 5}


def vercmp(a: str, b: str) -> int:
    return version_compare(a, b)


# ---------------------------------------------------------------------------
# Tracker laden
# ---------------------------------------------------------------------------


def import_tracker(session: Session, fileobj) -> int:
    """Tracker-JSON als Datenstrom einlesen und die Tabellen ersetzen.

    Liest das ~90 MB große Dokument paketweise (ijson), damit der Speicherbedarf
    klein bleibt. Gibt die Zahl der gespeicherten Fix-Einträge zurück.
    """
    fixes: list[dict] = []
    cves: dict[str, dict] = {}
    for source, entries in ijson.kvitems(fileobj, "", use_float=True):
        if not isinstance(entries, dict):
            continue
        for cve, info in entries.items():
            if not cve.startswith("CVE-") or not isinstance(info, dict):
                continue
            if cve not in cves:
                cves[cve] = {
                    "cve": cve,
                    "description": (info.get("description") or "")[:DESCRIPTION_MAX],
                    "scope": info.get("scope") or "",
                }
            for release, rel in (info.get("releases") or {}).items():
                if release in SKIP_RELEASES or not isinstance(rel, dict):
                    continue
                fixed = rel.get("fixed_version")
                if rel.get("status") != "resolved" or not fixed or fixed == "0":
                    continue
                fixes.append({
                    "source": source, "release": release, "cve": cve,
                    "fixed_version": fixed, "urgency": rel.get("urgency") or "",
                })
    if not fixes:
        raise ValueError("Tracker-Daten enthalten keine behobenen CVEs – Format geändert?")

    session.execute(delete(DebianFix))
    session.execute(delete(DebianCVE))
    for i in range(0, len(fixes), 5000):
        session.execute(insert(DebianFix), fixes[i:i + 5000])
    rows = list(cves.values())
    for i in range(0, len(rows), 5000):
        session.execute(insert(DebianCVE), rows[i:i + 5000])
    return len(fixes)


def feed_status(session: Session) -> FeedStatus:
    status = session.get(FeedStatus, FEED_NAME)
    if status is None:
        status = FeedStatus(name=FEED_NAME)
        session.add(status)
    return status


def refresh_tracker(session: Session, *, force: bool = False) -> FeedStatus:
    """Tracker herunterladen (bedingt per If-Modified-Since) und importieren."""
    status = feed_status(session)
    status.checked_at = utcnow()
    headers = {"User-Agent": "moni-homelab-dashboard"}
    if status.last_modified and status.entries and not force:
        headers["If-Modified-Since"] = status.last_modified
    try:
        with tempfile.TemporaryFile() as tmp:
            with httpx.Client(transport=transport, timeout=120, follow_redirects=True) as client:
                with client.stream("GET", TRACKER_URL, headers=headers) as resp:
                    if resp.status_code == 304:
                        status.error = None
                        session.commit()
                        log.info("Debian-Tracker unverändert")
                        return status
                    resp.raise_for_status()
                    for chunk in resp.iter_bytes():
                        tmp.write(chunk)
                    last_modified = resp.headers.get("last-modified", "")
            tmp.seek(0)
            count = import_tracker(session, tmp)
        status.entries = count
        status.updated_at = utcnow()
        status.last_modified = last_modified
        status.error = None
        session.commit()
        log.info("Debian-Tracker importiert: %d Einträge", count)
    except Exception as exc:  # noqa: BLE001 - Fehler sichtbar machen, Altbestand behalten
        session.rollback()
        status = feed_status(session)
        status.checked_at = utcnow()
        status.error = f"{type(exc).__name__}: {exc}"[:500]
        session.commit()
        log.warning("Debian-Tracker konnte nicht geladen werden: %s", exc)
    return status


def tracker_ready(session: Session) -> bool:
    status = session.get(FeedStatus, FEED_NAME)
    return bool(status and status.entries)


# ---------------------------------------------------------------------------
# CVE-Berechnung
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FixedCVE:
    cve: str
    source: str
    fixed_version: str
    urgency: str


def fixed_cves(session: Session, release: str, packages: list[HostPackage]) -> list[FixedCVE]:
    """Alle CVEs, die die ausstehenden Updates dieser Pakete beheben."""
    if not release or not packages:
        return []
    by_source: dict[str, list[HostPackage]] = defaultdict(list)
    for pkg in packages:
        by_source[pkg.source].append(pkg)

    rows = session.execute(
        select(DebianFix).where(DebianFix.release == release, DebianFix.source.in_(by_source.keys()))
    ).scalars()

    found: dict[tuple[str, str], FixedCVE] = {}
    for fix in rows:
        for pkg in by_source[fix.source]:
            try:
                fixed_by_update = (
                    vercmp(pkg.installed, fix.fixed_version) < 0
                    and vercmp(fix.fixed_version, pkg.candidate) <= 0
                )
            except ValueError:
                log.warning("Ungültige Version bei %s: %s / %s", pkg.name, pkg.installed, fix.fixed_version)
                continue
            if fixed_by_update:
                found[(fix.cve, fix.source)] = FixedCVE(fix.cve, fix.source, fix.fixed_version, fix.urgency)
                break
    return sorted(found.values(), key=lambda f: (f.source, f.cve))


def update_host_cves(session: Session, host: Host, now: datetime | None = None) -> int:
    """HostCVE-Einträge an den aktuellen Paketstand anpassen. Gibt die Zahl offener CVEs zurück."""
    if not tracker_ready(session):
        return sum(1 for c in host.cves if c.resolved_at is None)
    now = now or utcnow()
    current = {(f.cve, f.source): f for f in fixed_cves(session, host.os_codename, host.packages)}
    existing = {(c.cve, c.source): c for c in host.cves}

    for key, fix in current.items():
        row = existing.get(key)
        if row is None:
            host.cves.append(HostCVE(cve=fix.cve, source=fix.source, fixed_version=fix.fixed_version,
                                     urgency=fix.urgency, first_seen=now, last_seen=now))
        else:
            if row.resolved_at is not None:  # wieder offen (z. B. Paket zurückgerollt)
                row.resolved_at = None
                row.first_seen = now
            row.last_seen = now
            row.fixed_version = fix.fixed_version
            row.urgency = fix.urgency

    for key, row in existing.items():
        if key not in current and row.resolved_at is None:
            row.resolved_at = now
    return len(current)


def recompute_all(session: Session) -> None:
    for host in session.scalars(select(Host)):
        update_host_cves(session, host)
    session.commit()


def cves_by_source(host: Host) -> dict[str, list[HostCVE]]:
    out: dict[str, list[HostCVE]] = defaultdict(list)
    for c in host.cves:
        if c.resolved_at is None:
            out[c.source].append(c)
    for lst in out.values():
        lst.sort(key=lambda c: (URGENCY_RANK.get(c.urgency, 9), c.cve))
    return out
