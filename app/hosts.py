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
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.debian import kernel_source, update_host_cves
from app.models import DebianFix, Host, HostPackage, utcnow
from app.i18n import _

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
        key, _sep, value = line.partition("=")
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


_PROXMOX_INST = re.compile(r"^Inst (\S+) (?:\[[^\]]*\] )?\(\S+ (?:[^)]*, )?Proxmox[^:,)]*:", re.M)


def parse_proxmox_packages(simulation: str) -> set[str]:
    """Pakete, deren neue Version von Proxmox kommt (``apt-get -s dist-upgrade``, Zeilen wie
    ``Inst proxmox-backup-server [4.0.1] (4.1.0 Proxmox Debian Repository:stable [amd64])``)."""
    return {name.split(":", 1)[0] for name in _PROXMOX_INST.findall(simulation)}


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
    unattended: dict[str, str] | None = None

    @property
    def codename(self) -> str:
        code = self.os_release.get("VERSION_CODENAME", "")
        if not code and "/" in self.debian_version:  # testing: "trixie/sid"
            code = self.debian_version.split("/", 1)[0]
        return code


def parse_unattended(raw: str) -> dict[str, str] | None:
    """'installed=1 enabled=1 timer=enabled last=1700000000' → dict (leer = alter Agent)."""
    out = {}
    for part in raw.split():
        key, _sep, value = part.partition("=")
        if key in ("installed", "enabled", "timer", "last"):
            out[key] = value[:32]
    return out or None


def build_report(*, hostname: str, kernel: str, agent_version: str, os_release: str, debian_version: str,
                 reboot_required: str, reboot_pkgs: str, upgradable: str, dpkg: str, unattended: str = "",
                 simulation: str = "", kernels: str = "") -> Report:
    from app.proxmox import newest_installed_kernel

    sources = parse_dpkg_sources(dpkg)
    packages = parse_apt_upgradable(upgradable)
    from_proxmox = parse_proxmox_packages(simulation)
    for pkg in packages:
        if pkg.name in from_proxmox:
            pkg.origin = "Proxmox"  # wie über die Proxmox-API: kein Security-Feed
        pkg.source = kernel_source(sources.get(pkg.name, pkg.name))
    reboot = reboot_required.strip().lower() in ("1", "true", "yes", "ja")
    pending = {p.strip() for p in reboot_pkgs.splitlines() if p.strip()}
    newest = newest_installed_kernel([{"Package": k, "CurrentState": "Installed"} for k in kernels.split()])
    if newest and kernel.strip() and newest[0] != kernel.strip():
        reboot = True
        pending.add(newest[1])
    return Report(
        hostname=hostname.strip()[:255],
        kernel=kernel.strip()[:128],
        agent_version=agent_version.strip()[:16],
        os_release=parse_os_release(os_release),
        debian_version=debian_version.strip()[:32],
        reboot_required=reboot,
        reboot_pkgs=sorted(pending)[:200],
        packages=packages,
        unattended=parse_unattended(unattended),
    )


def replace_packages(host: Host, items: list[Upgradable], now: datetime) -> None:
    """Paketliste des Hosts durch den neuen Stand ersetzen (``first_seen`` bleibt erhalten)."""
    previous: dict[tuple[str, str], list[HostPackage]] = {}  # gleicher Name mehrfach möglich (Home Assistant)
    for p in host.packages:
        previous.setdefault((p.name, p.arch), []).append(p)
    keep: list[HostPackage] = []
    for item in items:
        rows = previous.get((item.name, item.arch))
        if rows:
            pkg = rows.pop(0)
        else:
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
    host.unattended = report.unattended
    replace_packages(host, report.packages, now)
    session.flush()
    open_cves = update_host_cves(session, host, now)
    session.commit()
    return open_cves


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------

AGENT_VERSION = "6"
UNATTENDED_MAX_AGE = timedelta(days=3)


@dataclass
class AutoUpdates:
    state: str  # ok | off | missing | stale | unknown
    text: str
    last: datetime | None = None


def auto_updates(host: Host, now: datetime | None = None) -> AutoUpdates | None:
    """Zustand von unattended-upgrades auf einem Push-Host (None für andere Systeme)."""
    if host.kind != "agent" or host.last_seen_at is None:
        return None
    u = host.unattended
    if not u:
        return AutoUpdates("unknown", _("unbekannt – Agent zu alt, bitte aktualisieren"))
    if u.get("installed") != "1":
        return AutoUpdates("missing", _("nicht installiert"))
    if u.get("enabled") != "1" or u.get("timer") in ("disabled", "masked"):
        return AutoUpdates("off", _("installiert, aber ausgeschaltet"))
    try:
        last = datetime.fromtimestamp(int(u.get("last") or ""), UTC)
    except (ValueError, OverflowError, OSError):  # leer oder unbrauchbar: wie „noch nie gelaufen“
        last = None
    now = now or utcnow()
    if last is None or now - last > UNATTENDED_MAX_AGE:
        return AutoUpdates("stale", _("eingeschaltet, läuft aber nicht") if last else
                           _("eingeschaltet, läuft aber nicht (noch nie gelaufen)"), last)
    return AutoUpdates("ok", _("aktiv"), last)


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
