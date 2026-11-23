"""Täglicher Sammelbericht.

Fasst alles zusammen, was nicht sofort gemeldet wird: Security-Updates mit
„offen seit“, sonstige Updates, nötige Reboots und stille Hosts. Weitere
Quellen (Proxmox, Container, DSM) hängen später eigene Abschnitte an.
"""

from dataclasses import dataclass, field
from datetime import datetime
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.config import Config
from app.debian import URGENCY_RANK, cves_by_source
from app.hosts import auto_updates, default_interval, is_stale
from app.models import Host, utcnow
from app.rules import classify, summary
from app.settings import load_settings

URGENCY_DE = {"critical": "kritisch", "high": "hoch", "medium": "mittel", "low": "niedrig"}


@dataclass
class ReportSection:
    title: str
    lines: list[str] = field(default_factory=list)


@dataclass
class Report:
    title: str
    sections: list[ReportSection]

    @property
    def empty(self) -> bool:
        return not any(s.lines for s in self.sections)

    def to_markdown(self) -> str:
        if self.empty:
            return "Keine neuen Einträge. Alle Systeme ohne offene Security-Updates oder neue Images."
        parts: list[str] = []
        for section in self.sections:
            if section.lines:
                parts.append(f"**{section.title}**")
                parts.extend(f"- {line}" for line in section.lines)
                parts.append("")
        return "\n".join(parts).strip()


def _days(since: datetime, now: datetime) -> str:
    days = (now - since).days
    return "heute" if days < 1 else ("1 Tag" if days == 1 else f"{days} Tagen")


def build_daily_report(session: Session, cfg: Config) -> Report:
    settings = load_settings(session)
    now = utcnow()
    today = datetime.now(ZoneInfo(cfg.timezone)).strftime("%d.%m.%Y")
    hosts = session.scalars(select(Host).order_by(Host.stage, Host.name)
                            .options(selectinload(Host.packages), selectinload(Host.cves))).all()

    critical = ReportSection("Offen und kritisch (KEV, CVSS/EPSS über Schwelle)")
    security = ReportSection("Security-Updates")
    other = ReportSection("Sonstige Updates")
    reboot = ReportSection("Reboot nötig")
    stale = ReportSection("Melden sich nicht")
    no_auto = ReportSection("Ohne automatische Sicherheitsupdates")

    data = summary(session, settings)
    crit = [f for f in data["findings"] if classify(f, settings) != "report"]
    for f in crit[:15]:
        scores = " · ".join(x for x in [
            "KEV" if f.kev else "",
            f"CVSS {f.cvss:.1f}" if f.cvss is not None else "",
            f"EPSS {f.epss * 100:.1f} %" if f.epss is not None else "",
        ] if x)
        critical.lines.append(f"**{f.subject_name}** {f.cve} ({scores}) – {f.fix}, offen seit {_days(f.first_seen, now)}")
    if len(crit) > 15:
        critical.lines.append(f"… und {len(crit) - 15} weitere")

    for host in hosts:
        if host.last_seen_at is None:
            continue
        auto = auto_updates(host, now)
        if auto and auto.state in ("missing", "off", "stale"):
            no_auto.lines.append(f"{host.name}: {auto.text}")
        if is_stale(host, default_interval(host, settings), settings.rules.host_stale.factor, now):
            stale.lines.append(f"{host.name}: letzte Meldung vor {_days(host.last_seen_at, now)}")
        by_source = cves_by_source(host)
        if by_source:
            cves = [c for lst in by_source.values() for c in lst]
            oldest = min(c.first_seen for c in cves)
            parts = []
            for source, lst in sorted(by_source.items(), key=lambda kv: (URGENCY_RANK.get(kv[1][0].urgency, 9), kv[0])):
                urg = URGENCY_DE.get(lst[0].urgency)
                parts.append(f"{source} ({len(lst)}{', ' + urg if urg else ''})")
            security.lines.append(
                f"**{host.name}** (Stufe {host.stage}): {len(cves)} CVEs, offen seit {_days(oldest, now)} – "
                + ", ".join(parts)
            )
        else:
            tracked = [p for p in host.packages if p.tracked]
            if tracked:
                other.lines.append(f"{host.name}: {len(tracked)} Updates ohne bekannte CVE")
        untracked = [p.name for p in host.packages if not p.tracked]
        if untracked:
            kernel = any("kernel" in n for n in untracked)
            names = ", ".join(sorted(untracked)[:4]) + (" …" if len(untracked) > 4 else "")
            label = {"proxmox": "Proxmox-Pakete", "homeassistant": "Updates (Add-ons/HACS)",
                     "synology": "Updates"}.get(host.kind, "Pakete")
            other.lines.append(f"{host.name}: {len(untracked)} {label} ohne Security-Feed"
                               f"{' (inkl. Kernel)' if kernel else ''}: {names}")
        if host.reboot_required:
            reboot.lines.append(host.name)

    if reboot.lines:
        reboot.lines = [", ".join(reboot.lines)]
    sections = [critical, security, stale, reboot, no_auto, other]
    sections.extend(extra for provider in REPORT_PROVIDERS for extra in provider(session, settings))
    return Report(title=f"Sammelbericht {today}", sections=sections)


# Weitere Quellen (Container, Home Assistant, DSM) liefern eigene Abschnitte.
REPORT_PROVIDERS: list = []
