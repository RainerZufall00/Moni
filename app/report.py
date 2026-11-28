"""Täglicher Sammelbericht – kompakt (Standard) oder ausführlich.

Kompakt: nur Wichtiges, eine Zeile je System (KEV, alles mit Sofort-Push, Lücken ab der
CVSS-Schwelle, betroffene DSM-Versionen, stille Systeme), höchstens ``MAX_LINES`` Zeilen und
eine Zeile „Außerdem …“ mit Zahlen. Gesendet wird nur, wenn seit dem letzten Bericht etwas
Wichtiges dazugekommen ist – sonst nach ``remind_days`` als Erinnerung.

Ausführlich: alles, was nicht sofort gemeldet wird (Security-Updates mit „offen seit“,
sonstige Updates, Reboots, stille Hosts, Abschnitte der weiteren Quellen).
"""

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.config import Config
from app.debian import URGENCY_RANK, cves_by_source
from app.i18n import N_, _, ngettext
from app.hosts import auto_updates, default_interval, is_stale
from app.models import Host, SettingRow, utcnow
from app.rules import Finding, classify, sort_key, summary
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
    keys: set[str] = field(default_factory=set)  # wichtige Punkte, um „Neues“ zu erkennen

    @property
    def empty(self) -> bool:
        return not any(s.lines for s in self.sections)

    def to_markdown(self) -> str:
        if self.empty:
            return _("Keine neuen Einträge. Alle Systeme ohne offene Security-Updates oder neue Images.")
        parts: list[str] = []
        for section in self.sections:
            if section.lines and not section.title:  # kompakt: Zeilen ohne Überschrift
                parts.extend(section.lines)
                parts.append("")
            elif section.lines:
                parts.append(f"**{section.title}**")
                parts.extend(f"- {line}" for line in section.lines)
                parts.append("")
        return "\n".join(parts).strip()


def _days(since: datetime, now: datetime) -> str:
    days = (now - since).days
    return _("heute") if days < 1 else ngettext("{n} Tag", "{n} Tagen", days).format(n=days)


MAX_LINES = 8
STATE_KEY = "report_state"


def important(f: Finding, settings) -> bool:
    """KEV, alles mit Sofort-Push, Lücken ab der CVSS-Schwelle, betroffene DSM-Versionen."""
    if classify(f, settings) != "report" or f.kind == "dsm":
        return True
    if f.cvss is not None:
        return f.cvss >= settings.report.min_cvss
    return f.severity.upper() == "CRITICAL"  # ohne CVSS: Einstufung von Trivy/Tracker


def _component(f: Finding) -> str:
    """Paketname aus dem Fix-Text: „openssl 3.5.1-1“, „neues Image (multer 1.2.4)“, „neu bauen: undici → 1.2“."""
    text = f.fix.split(":", 1)[1] if f.kind == "own" and ":" in f.fix else f.fix
    m = re.search(r"\(([^ )]+)", text) if f.kind == "image" else None
    name = m.group(1) if m else text.strip().split(" ", 1)[0]
    return name.rsplit("/", 1)[-1]


def _system_line(name: str, items: list[Finding]) -> str:
    kind = items[0].kind
    cves = {f.cve for f in items}
    parts = sorted({_component(f) for f in items if f.kind != "dsm"})
    what = ", ".join(parts[:3]) + (" …" if len(parts) > 3 else "")
    n = len(cves)
    if kind == "dsm":
        text = "; ".join(sorted({f.fix for f in items}))[:160]
    elif kind == "image":
        text = ngettext("neues Image behebt {n} Lücke", "neues Image behebt {n} Lücken", n).format(n=n)
    elif kind == "own":
        text = _("eigenes Image neu bauen") + f" – {what}"
    elif kind == "repo":
        text = _("Abhängigkeiten aktualisieren") + f" – {what}"
    else:
        text = ngettext("{n} Lücke", "{n} Lücken", n).format(n=n) + f" – {what}"
    tags = []
    if any(f.kev for f in items):
        tags.append("KEV")
    top = max((f.cvss for f in items if f.cvss is not None), default=None)
    if top is not None:
        tags.append(f"CVSS {top:.1f}")
    return f"- **{name}**: {text}" + (" · " + " · ".join(tags) if tags else "")


def build_compact_report(session: Session, cfg: Config) -> Report:
    settings = load_settings(session)
    now = utcnow()
    data = summary(session, settings)
    groups: dict[str, list[Finding]] = {}
    for f in data["findings"]:  # schon nach Wichtigkeit sortiert
        if important(f, settings):
            groups.setdefault(f.subject, []).append(f)
    keys = {f"{subj}|{f.cve}" for subj, items in groups.items() for f in items}

    lines = [_system_line(items[0].subject_name, items)
             for items in sorted(groups.values(), key=lambda lst: sort_key(lst[0]))]
    hosts = session.scalars(select(Host).options(selectinload(Host.packages))).all()
    for host in hosts:
        if host.last_seen_at and is_stale(host, default_interval(host, settings),
                                          settings.rules.host_stale.factor, now):
            lines.append(f"- **{host.name}**: " + _("meldet sich seit {since} nicht").format(
                since=_days(host.last_seen_at, now)))
            keys.add(f"stale|{host.id}")
    more = len(lines) - MAX_LINES
    if more > 0:
        lines = lines[:MAX_LINES] + [ngettext("- … und {n} weiteres System", "- … und {n} weitere Systeme", more)
                                     .format(n=more)]

    important_hosts = {s.split(":", 1)[1] for s in groups if s.startswith("host:")}
    minor = sum(1 for h in hosts if h.packages and str(h.id) not in important_hosts)
    reboot = sum(1 for h in hosts if h.reboot_required)
    extra = [x for x in (
        ngettext("{n} System mit kleineren Updates", "{n} Systeme mit kleineren Updates", minor).format(n=minor)
        if minor else "",
        ngettext("{n} Neustart nötig", "{n} Neustarts nötig", reboot).format(n=reboot) if reboot else "",
    ) if x]
    footer = [_("Außerdem: {what}").format(what=" · ".join(extra))] if extra and lines else []

    n = len(groups) + sum(1 for k in keys if k.startswith("stale|"))
    title = (ngettext("Moni: {n} System mit wichtigen Updates", "Moni: {n} Systeme mit wichtigen Updates", n).format(n=n)
             if n else _("Moni: nichts Wichtiges offen"))
    return Report(title=title, sections=[ReportSection("", lines + ([""] if footer else []) + footer)], keys=keys)


def should_send(session: Session, report: Report, settings) -> bool:
    """Kompakt: nur bei Neuem seit dem letzten Bericht – oder als Erinnerung nach ``remind_days``."""
    if not report.keys:
        return False
    if not settings.report.only_new:
        return True
    row = session.get(SettingRow, STATE_KEY)
    state = row.value if row and isinstance(row.value, dict) else {}
    if set(report.keys) - set(state.get("keys") or []):
        return True
    sent = state.get("sent_at")
    return not sent or utcnow() - datetime.fromisoformat(sent) >= timedelta(days=settings.report.remind_days)


def remember(session: Session, report: Report) -> None:
    value = {"keys": sorted(report.keys), "sent_at": utcnow().isoformat()}
    row = session.get(SettingRow, STATE_KEY)
    if row is None:
        session.add(SettingRow(key=STATE_KEY, value=value))
    else:
        row.value = value
    session.commit()


def build_report(session: Session, cfg: Config) -> Report:
    if load_settings(session).report.detail == "full":
        return build_daily_report(session, cfg)
    return build_compact_report(session, cfg)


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
