"""Debian-Hosts: Tokens, Auswertung der Push-Daten, Status.

Das Agent-Script auf dem Host schickt nur Rohdaten (Inhalt von /etc/os-release,
Ausgabe von ``apt list --upgradable`` und ``dpkg-query``). Ausgewertet wird hier,
damit das Script ohne Zusatzsoftware auskommt und die Logik testbar bleibt.
"""

import hashlib
import re
import secrets
import shlex
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.debian import update_host_cves
from app.models import DebianFix, Host, HostPackage, utcnow

TOKEN_PREFIX = "mn_"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


# ---------------------------------------------------------------------------
# Tokens
# ---------------------------------------------------------------------------


def new_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def token_hint(token: str) -> str:
    return token[:7]


def set_token(host: Host) -> str:
    token = new_token()
    host.token_hash = hash_token(token)
    host.token_hint = token_hint(token)
    return token


def host_for_token(session: Session, token: str) -> Host | None:
    if not token.startswith(TOKEN_PREFIX):
        return None
    return session.scalar(select(Host).where(Host.token_hash == hash_token(token)))


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def parse_os_release(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        try:
            parts = shlex.split(value)
            out[key] = parts[0] if parts else ""
        except ValueError:
            out[key] = value.strip("\"'")
    return out


_APT_LINE = re.compile(
    r"^(?P<name>[^/\s]+)/(?P<origin>\S+)\s+(?P<candidate>\S+)\s+(?P<arch>\S+)"
    r"\s+\[upgradable from:\s*(?P<installed>[^\]\s]+)\]"
)


@dataclass
class Upgradable:
    name: str
    origin: str
    candidate: str
    arch: str
    installed: str
    source: str = ""


def parse_apt_upgradable(text: str) -> list[Upgradable]:
    """Ausgabe von ``apt list --upgradable`` (Zeilen wie
    ``openssl/stable-security 3.5.4-1~deb13u1 amd64 [upgradable from: 3.5.1-1]``)."""
    out = []
    for line in text.splitlines():
        m = _APT_LINE.match(line.strip())
        if m:
            out.append(Upgradable(**m.groupdict()))
    return out


def parse_dpkg_sources(text: str) -> dict[str, str]:
    """``dpkg-query -W -f='${binary:Package}\\t${source:Package}\\t${Version}\\n'`` → Binär → Quelle."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 2 or not parts[0]:
            continue
        binary = parts[0].split(":", 1)[0]
        out[binary] = parts[1].strip() or binary
    return out


@dataclass
class Report:
    hostname: str = ""
    kernel: str = ""
    agent_version: str = ""
    os_release: dict[str, str] = field(default_factory=dict)
    debian_version: str = ""
    reboot_required: bool = False
    reboot_pkgs: list[str] = field(default_factory=list)
    packages: list[Upgradable] = field(default_factory=list)

    @property
    def codename(self) -> str:
        code = self.os_release.get("VERSION_CODENAME", "")
        if not code and "/" in self.debian_version:  # testing: "trixie/sid"
            code = self.debian_version.split("/", 1)[0]
        return code


def build_report(*, hostname: str, kernel: str, agent_version: str, os_release: str, debian_version: str,
                 reboot_required: str, reboot_pkgs: str, upgradable: str, dpkg: str) -> Report:
    sources = parse_dpkg_sources(dpkg)
    packages = parse_apt_upgradable(upgradable)
    for pkg in packages:
        pkg.source = sources.get(pkg.name, pkg.name)
    return Report(
        hostname=hostname.strip()[:255],
        kernel=kernel.strip()[:128],
        agent_version=agent_version.strip()[:16],
        os_release=parse_os_release(os_release),
        debian_version=debian_version.strip()[:32],
        reboot_required=reboot_required.strip().lower() in ("1", "true", "yes", "ja"),
        reboot_pkgs=sorted({p.strip() for p in reboot_pkgs.splitlines() if p.strip()})[:200],
        packages=packages,
    )


def replace_packages(host: Host, items: list[Upgradable], now: datetime) -> None:
    """Paketliste des Hosts durch den neuen Stand ersetzen (``first_seen`` bleibt erhalten)."""
    previous = {(p.name, p.arch): p for p in host.packages}
    keep: list[HostPackage] = []
    for item in items:
        pkg = previous.get((item.name, item.arch))
        if pkg is None:
            pkg = HostPackage(name=item.name, arch=item.arch, first_seen=now)
        pkg.source = item.source or item.name
        pkg.installed = item.installed
        pkg.candidate = item.candidate
        pkg.origin = item.origin
        keep.append(pkg)
    host.packages = keep


def apply_report(session: Session, host: Host, report: Report, now: datetime | None = None) -> int:
    """Push-Daten übernehmen, Pakete ersetzen, CVEs neu berechnen. Gibt offene CVEs zurück."""
    now = now or utcnow()
    host.last_seen_at = now
    host.stale_notified_at = None
    host.hostname = report.hostname
    host.kernel = report.kernel
    host.agent_version = report.agent_version
    host.os_pretty = report.os_release.get("PRETTY_NAME", "")[:128]
    host.os_codename = report.codename
    host.debian_version = report.debian_version
    host.reboot_required = report.reboot_required
    host.reboot_pkgs = report.reboot_pkgs
    replace_packages(host, report.packages, now)
    session.flush()
    open_cves = update_host_cves(session, host, now)
    session.commit()
    return open_cves


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------


def effective_interval(host: Host, default_hours: int) -> int:
    return host.interval_hours or default_hours


def default_interval(host: Host, settings) -> int:
    """Erwartetes Meldeintervall: Push-Intervall der Hosts bzw. Abfrage-Intervall für Proxmox."""
    if host.kind != "agent":  # per API abgefragt (Proxmox, Home Assistant)
        return settings.schedule.poll_interval_hours
    return settings.schedule.host_interval_hours


def is_stale(host: Host, default_hours: int, factor: float, now: datetime | None = None) -> bool:
    if host.last_seen_at is None:
        return False
    now = now or utcnow()
    return now - host.last_seen_at > timedelta(hours=effective_interval(host, default_hours) * factor)


def release_known(session: Session, release: str) -> bool:
    return bool(release) and session.scalar(
        select(DebianFix.cve).where(DebianFix.release == release).limit(1)
    ) is not None


def valid_name(name: str) -> bool:
    return bool(NAME_RE.match(name))
