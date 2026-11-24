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
from app.i18n import N_, _, ngettext
from app.hosts import auto_updates, default_interval, is_stale
from app.models import Host, utcnow
from app.rules import classify, summary
from app.settings import load_settings

URGENCY_DE = {"critical": N_("kritisch"), "high": N_("hoch"), "medium": N_("mittel"), "low": N_("niedrig")}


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
            return _("Keine neuen Einträge. Alle Systeme ohne offene Security-Updates oder neue Images.")
        parts: list[str] = []
        for section in self.sections:
            if section.lines:
                parts.append(f"**{section.title}**")
                parts.extend(f"- {line}" for line in section.lines)
                parts.append("")
        return "\n".join(parts).strip()


def _days(since: datetime, now: datetime) -> str:
    days = (now - since).days
    return _("heute") if days < 1 else ngettext("{n} Tag", "{n} Tagen", days).format(n=days)


def build_daily_report(session: Session, cfg: Config) -> Report:
    settings = load_settings(session)
    now = utcnow()
    today = datetime.now(ZoneInfo(cfg.timezone)).strftime("%d.%m.%Y")
    hosts = session.scalars(select(Host).order_by(Host.stage, Host.name)
                            .options(selectinload(Host.packages), selectinload(Host.cves))).all()

    critical = ReportSection(_("Offen und kritisch (KEV, CVSS/EPSS über Schwelle)"))
    security = ReportSection(_("Security-Updates"))
    other = ReportSection(_("Sonstige Updates"))
    reboot = ReportSection(_("Reboot nötig"))
    stale = ReportSection(_("Melden sich nicht"))
    no_auto = ReportSection(_("Ohne automatische Sicherheitsupdates"))

    data = summary(session, settings)
    crit = [f for f in data["findings"] if classify(f, settings) != "report"]
    for f in crit[:15]:
        scores = " · ".join(x for x in [
            "KEV" if f.kev else "",
            f"CVSS {f.cvss:.1f}" if f.cvss is not None else "",
            f"EPSS {f.epss * 100:.1f} %" if f.epss is not None else "",
        ] if x)
        critical.lines.append(f"**{f.subject_name}** {f.cve} ({scores}) – {f.fix}, "
                              + _("offen seit {since}").format(since=_days(f.first_seen, now)))
    if len(crit) > 15:
        critical.lines.append(_("… und {n} weitere").format(n=len(crit) - 15))

    for host in hosts:
        if host.last_seen_at is None:
            continue
        auto = auto_updates(host, now)
        if auto and auto.state in ("missing", "off", "stale"):
            no_auto.lines.append(f"{host.name}: {auto.text}")
        if is_stale(host, default_interval(host, settings), settings.rules.host_stale.factor, now):
            stale.lines.append(f"{host.name}: " + _("letzte Meldung vor {since}").format(since=_days(host.last_seen_at, now)))
        by_source = cves_by_source(host)
        if by_source:
            cves = [c for lst in by_source.values() for c in lst]
            oldest = min(c.first_seen for c in cves)
            parts = []
            for source, lst in sorted(by_source.items(), key=lambda kv: (URGENCY_RANK.get(kv[1][0].urgency, 9), kv[0])):
                urg = URGENCY_DE.get(lst[0].urgency)
                parts.append(f"{source} ({len(lst)}{', ' + urg if urg else ''})")
            security.lines.append(
                _("**{name}** (Stufe {stage}): {n} CVEs, offen seit {since}").format(
                    name=host.name, stage=host.stage, n=len(cves), since=_days(oldest, now))
                + " – " + ", ".join(parts)
            )
        else:
            tracked = [p for p in host.packages if p.tracked]
            if tracked:
                other.lines.append(f"{host.name}: " + _("{n} Updates ohne bekannte CVE").format(n=len(tracked)))
        untracked = [p.name for p in host.packages if not p.tracked]
        if untracked:
            kernel = any("kernel" in n for n in untracked)
            names = ", ".join(sorted(untracked)[:4]) + (" …" if len(untracked) > 4 else "")
            label = {"proxmox": _("Proxmox-Pakete"), "homeassistant": _("Updates (Add-ons/HACS)"),
                     "synology": _("Updates")}.get(host.kind, _("Pakete"))
            other.lines.append(f"{host.name}: " + _("{n} {label} ohne Security-Feed").format(n=len(untracked), label=label)
                               + (" " + _("(inkl. Kernel)") if kernel else "") + f": {names}")
        if host.reboot_required:
            reboot.lines.append(host.name)

    if reboot.lines:
        reboot.lines = [", ".join(reboot.lines)]
    sections = [critical, security, stale, reboot, no_auto, other]
    sections.extend(extra for provider in REPORT_PROVIDERS for extra in provider(session, settings))
    return Report(title=_("Sammelbericht {date}").format(date=today), sections=sections)


# Weitere Quellen (Container, Home Assistant, DSM) liefern eigene Abschnitte.
REPORT_PROVIDERS: list = []
