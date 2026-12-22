"""Debian Security Tracker: lokale Kopie und CVE-Berechnung für ausstehende Updates.

Für jedes Paket mit ausstehendem Update gilt eine CVE als „vom Update behoben“, wenn
der Tracker für das Quellpaket im Release des Hosts eine behobene Version F nennt mit

    installiert < F <= Kandidat

Liegt F schon unter der installierten Version, ist der Host nicht betroffen; liegt F
über dem Kandidaten, behebt dieses Update die CVE (noch) nicht. CVEs ohne Fix im
Release (status open/undetermined) werden bei Hosts nicht erfasst.
"""

import logging
import lzma
import re
import tempfile
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime

import httpx
import ijson
from debian.debian_support import version_compare
from sqlalchemy import delete, insert, select
from sqlalchemy.orm import Session

from app.models import DebianBinary, DebianCVE, DebianFix, FeedStatus, Host, HostCVE, HostPackage, utcnow

log = logging.getLogger(__name__)

TRACKER_URL = "https://security-tracker.debian.org/tracker/data/json"
FEED_NAME = "debian-tracker"
MIRROR = "https://deb.debian.org"
BINARIES_FEED = "debian-binaries"
# Proxmox VE → Debian-Release
PVE_RELEASES = {"7": "bullseye", "8": "bookworm", "9": "trixie", "10": "forky"}
# sid ändert sich laufend und ist für Hosts nicht relevant
SKIP_RELEASES = {"sid", "experimental"}
DESCRIPTION_MAX = 600

# In Tests ersetzbar
transport: httpx.BaseTransport | None = None

# Debian-Dringlichkeit und Ubuntu-Priorität (critical … negligible) in einer Rangfolge
URGENCY_RANK = {"critical": -1, "high": 0, "medium": 1, "low": 2, "not yet assigned": 3, "unimportant": 4,
                "negligible": 4, "end-of-life": 5}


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
# Binärpaket → Quellpaket (für Proxmox)
# ---------------------------------------------------------------------------


def parse_packages_index(lines) -> dict[str, str]:
    """Debian-``Packages``-Index lesen; liefert nur Binärpakete mit abweichendem Quellpaket.

    ``Source:`` kann eine Version enthalten (``Source: glibc (2.41-12)``) und fehlt,
    wenn das Quellpaket genauso heißt wie das Binärpaket.
    """
    out: dict[str, str] = {}
    package = source = ""
    for line in lines:
        if line.startswith("Package:"):
            package = line[8:].strip()
        elif line.startswith("Source:"):
            source = line[7:].strip().split(" ", 1)[0]
        elif not line.strip():
            if package and source and source != package:
                out[package] = source
            package = source = ""
    if package and source and source != package:
        out[package] = source
    return out


def index_urls(release: str, arch: str = "amd64") -> list[str]:
    return [
        f"{MIRROR}/debian/dists/{release}/main/binary-{arch}/Packages.xz",
        f"{MIRROR}/debian/dists/{release}-updates/main/binary-{arch}/Packages.xz",
        f"{MIRROR}/debian-security/dists/{release}-security/main/binary-{arch}/Packages.xz",
    ]


def refresh_binaries(session: Session, releases: set[str]) -> FeedStatus:
    """Quellpaket-Zuordnung für die genannten Releases neu laden (~10 MB je Release)."""
    status = session.get(FeedStatus, BINARIES_FEED) or FeedStatus(name=BINARIES_FEED)
    session.add(status)
    status.checked_at = utcnow()
    try:
        total = 0
        with httpx.Client(transport=transport, timeout=180, follow_redirects=True,
                          headers={"User-Agent": "moni-homelab-dashboard"}) as client:
            for release in sorted(releases):
                mapping: dict[str, str] = {}
                for url in index_urls(release):
                    resp = client.get(url)
                    if resp.status_code == 404:  # z. B. kein -updates bei sehr alten Releases
                        continue
                    resp.raise_for_status()
                    text_lines = lzma.decompress(resp.content).decode("utf-8", "replace").splitlines()
                    mapping.update(parse_packages_index(text_lines))
                if not mapping:
                    raise ValueError(f"Kein Paketindex für {release} gefunden")
                session.execute(delete(DebianBinary).where(DebianBinary.release == release))
                rows = [{"release": release, "binary": b, "source": s} for b, s in mapping.items()]
                for i in range(0, len(rows), 5000):
                    session.execute(insert(DebianBinary), rows[i:i + 5000])
                total += len(rows)
        status.entries = total
        status.updated_at = utcnow()
        status.error = None
        session.commit()
        log.info("Debian-Paketindizes geladen: %d Zuordnungen", total)
    except Exception as exc:  # noqa: BLE001
        session.rollback()
        status = session.get(FeedStatus, BINARIES_FEED) or FeedStatus(name=BINARIES_FEED)
        session.add(status)
        status.checked_at = utcnow()
        status.error = f"{type(exc).__name__}: {exc}"[:500]
        session.commit()
        log.warning("Debian-Paketindizes konnten nicht geladen werden: %s", exc)
    return status


_KERNEL_SOURCE = re.compile(r"linux-(?:signed|meta)(-.+?)??(?:-(?:amd64|arm64|i386))?")


def kernel_source(source: str) -> str:
    """Quellpaket, unter dem die Sicherheitsdaten Kernel-Lücken führen.

    Die installierbaren Kernel-Pakete kommen aus Hüllen um ``linux``: ``linux-signed-amd64`` (Debian),
    ``linux-meta``/``linux-signed`` (Ubuntu, auch ``linux-meta-hwe-6.8`` → ``linux-hwe-6.8``).
    """
    m = _KERNEL_SOURCE.fullmatch(source)
    return f"linux{m.group(1) or ''}" if m else source


def source_for(session: Session, release: str, binaries: list[str]) -> dict[str, str]:
    """Quellpaket je Binärpaket; ohne Eintrag gilt der Binärname."""
    out = {b: b for b in binaries}
    if not release or not binaries:
        return out
    rows = session.execute(
        select(DebianBinary.binary, DebianBinary.source)
        .where(DebianBinary.release == release, DebianBinary.binary.in_(binaries))
    )
    out.update({b: kernel_source(s) for b, s in rows})
    return out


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
        # Proxmox-eigene Pakete stehen nicht im Debian-Tracker; neue Pakete (ohne
        # installierte Version, z. B. ein neuer Kernel) beheben nichts Bestehendes.
        if pkg.tracked and pkg.installed:
            by_source[pkg.source].append(pkg)
    if not by_source:
        return []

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
    from app import ubuntu

    open_now = sum(1 for c in host.cves if c.resolved_at is None)
    if host.kind == "homeassistant":  # eigene Quelle (Advisories), nicht Debian
        return open_now
    existing = {(c.cve, c.source): c for c in host.cves}
    if ubuntu.is_ubuntu(host):  # Ubuntu: Daten von Canonical über OSV.dev
        try:
            fixes = ubuntu.fixed_cves(host, existing)
        except ubuntu.OsvError as exc:  # Stand behalten, beim nächsten Push/Lauf erneut
            log.warning("Ubuntu-CVEs für %s nicht berechnet: %s", host.name, exc)
            return open_now
    elif not tracker_ready(session):
        return open_now
    else:
        fixes = fixed_cves(session, host.os_codename, host.packages)
    now = now or utcnow()
    current = {(f.cve, f.source): f for f in fixes}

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
