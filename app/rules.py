"""Benachrichtigungsregeln.

Jede Quelle liefert offene Funde (CVE mit verfügbarem Fix auf einem System). Daraus wird:

- **Sofort-Push** (gebündelt je System und Stufe), wenn
  - die CVE in CISA KEV steht (Regel „kev“), oder
  - CVSS ≥ Schwelle oder EPSS ≥ Schwelle und das System in einer gewählten Pangolin-Stufe ist (Regel „high_risk“)
- sonst **Sammelbericht**.

Jede Kombination aus System und CVE wird nur einmal sofort gemeldet. Erneut nur bei
Eskalation (abschaltbar): CVE landet neu in KEV, EPSS überschreitet die Schwelle, System
wird höher eingestuft. Zusätzlich: Alarm (einmal pro Ausfall), wenn sich ein System nicht meldet.
"""

import asyncio
import logging
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from zoneinfo import ZoneInfo

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app import guests, notify
from app.config import Config
from app.hosts import default_interval, is_stale
from app.i18n import _, ngettext
from app.models import CveInfo, Host, HostCVE, KevEntry, NotificationState, utcnow
from app.settings import AppSettings, load_settings

log = logging.getLogger(__name__)


@dataclass
class Finding:
    subject: str  # eindeutiger Schlüssel, z. B. "host:3"
    subject_name: str
    url: str  # relativer Link in Moni
    stage: int
    cve: str
    fix: str  # womit behoben, z. B. "openssl 3.5.4-1~deb13u1"
    first_seen: datetime
    kind: str = "host"  # host | proxmox | image | own | dsm
    cvss: float | None = None
    epss: float | None = None
    epss_percentile: float | None = None
    kev: bool = False
    ransomware: bool = False
    severity: str = ""
    description: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def epss_percent(self) -> float | None:
        return None if self.epss is None else self.epss * 100


# Weitere Quellen (Container, Home Assistant) hängen hier ihre Funde an.
FINDING_PROVIDERS: list[Callable[[Session], list[Finding]]] = []


def host_findings(session: Session) -> list[Finding]:
    rows = session.execute(
        select(HostCVE, Host).join(Host).where(HostCVE.resolved_at.is_(None))
    ).all()
    ha_cvss = {}
    if any(h.kind == "homeassistant" for _c, h in rows):
        from app.homeassistant import advisory_cvss

        ha_cvss = advisory_cvss(session)
    return [
        Finding(subject=f"host:{h.id}", subject_name=h.name, url=f"/systeme/{h.id}", stage=h.stage,
                cve=c.cve, fix=f"{c.source} {c.fixed_version}", first_seen=c.first_seen,
                kind="proxmox" if h.kind == "proxmox" else "host", extra={"urgency": c.urgency},
                cvss=ha_cvss.get(c.cve) if h.kind == "homeassistant" else None)
        for c, h in rows
    ]


def all_findings(session: Session) -> list[Finding]:
    findings = host_findings(session)
    for provider in FINDING_PROVIDERS:
        findings.extend(provider(session))
    cves = {f.cve for f in findings}
    infos = {i.cve: i for i in session.scalars(select(CveInfo).where(CveInfo.cve.in_(cves)))}
    kev = {k.cve: k for k in session.scalars(select(KevEntry).where(KevEntry.cve.in_(cves)))}
    for f in findings:
        info = infos.get(f.cve)
        if info is not None:
            f.cvss = f.cvss if f.cvss is not None else info.cvss
            f.epss, f.epss_percentile = info.epss, info.epss_percentile
            f.severity = f.severity or info.severity
            f.description = f.description or info.description
        if f.cve in kev:
            f.kev = True
            f.ransomware = kev[f.cve].ransomware
    return findings


# ---------------------------------------------------------------------------
# Einstufung
# ---------------------------------------------------------------------------


def high_risk(f: Finding, s: AppSettings) -> bool:
    rule = s.rules.high_risk
    if f.stage not in rule.stages:
        return False
    return (f.cvss is not None and f.cvss >= rule.cvss_min) or (
        f.epss is not None and f.epss * 100 >= rule.epss_min_percent
    )


def report_reason(f: Finding, s: AppSettings) -> str:
    """Warum ein Fund mit hoher Bewertung nur im Bericht landet (für die Anzeige)."""
    rule = s.rules.high_risk
    scored = (f.cvss is not None and f.cvss >= rule.cvss_min) or (
        f.epss is not None and f.epss * 100 >= rule.epss_min_percent)
    if scored and rule.enabled and f.stage not in rule.stages:
        return _("Stufe {stage} – Sofort-Push nur bei Stufe {stages}").format(
            stage=f.stage, stages="/".join(map(str, rule.stages)) or "–")
    if scored and not rule.enabled:
        return _("Regel „Hohes Risiko“ ist aus")
    return ""


def instant_level(f: Finding, s: AppSettings) -> str | None:
    if f.kev and s.rules.kev.enabled:
        return "kev"
    if s.rules.high_risk.enabled and high_risk(f, s):
        return "high"
    if f.kind == "image" and s.rules.image_fixes_critical.enabled and f.severity.upper() == "CRITICAL":
        return "image"
    if f.kind == "own" and s.rules.own_image.enabled and (
            not s.rules.own_image.critical_only or f.severity.upper() == "CRITICAL"):
        return "own"
    if f.kind == "repo" and s.rules.repo_vuln.enabled and (
            not s.rules.repo_vuln.critical_only or f.severity.upper() == "CRITICAL"):
        return "repo"
    if f.kind == "dsm" and s.rules.dsm_advisory.enabled:
        return "dsm"
    return None


def classify(f: Finding, s: AppSettings) -> str:
    """Für Dashboard und Bericht: kev | high | instant (andere Sofort-Regel) | report."""
    if f.kev:
        return "kev"
    if high_risk(f, s):
        return "high"
    if instant_level(f, s):
        return "instant"  # z. B. Lücke in eigenem Image, neues Image behebt Kritisches, DSM-Hinweis
    return "report"


def sort_key(f: Finding):
    """KEV zuerst, dann kritische (CVSS ≥ 9 oder EPSS ≥ 10 %), jeweils nach Erreichbarkeit
    (Stufe 1 = öffentlich zuerst), dann nach EPSS und CVSS."""
    critical = (f.cvss or 0) >= 9 or (f.epss or 0) >= 0.1
    return (0 if f.kev else 1, 0 if critical else 1, f.stage, -(f.epss or 0), -(f.cvss or 0), f.first_seen)


def should_notify(f: Finding, level: str, state: NotificationState | None, s: AppSettings) -> str | None:
    """Gibt den Grund zurück, falls (erneut) gemeldet werden soll."""
    if state is None:
        return "neu"  # interner Wert, wird nicht angezeigt
    esc = s.escalation
    threshold = s.rules.high_risk.epss_min_percent / 100
    if esc.new_kev and f.kev and not state.kev:
        return _("jetzt in KEV")
    if esc.epss_threshold and f.epss is not None and f.epss >= threshold > (state.epss or 0):
        return _("EPSS jetzt {value} %").format(value=_pct(f.epss))
    if esc.stage_raised and f.stage < state.stage:
        return _("jetzt Stufe {stage} (vorher {before})").format(stage=f.stage, before=state.stage)
    return None


# ---------------------------------------------------------------------------
# Auswertung und Versand
# ---------------------------------------------------------------------------


def _pct(epss: float) -> str:
    """0.1234 → „12.3“ (EPSS in Prozent, eine Nachkommastelle)."""
    return f"{epss * 100:.1f}"


def _fmt(f: Finding) -> str:
    parts = [f.cve]
    if f.kev:
        parts.append("KEV" + (" · Ransomware" if f.ransomware else ""))
    if f.cvss is not None:
        parts.append(f"CVSS {f.cvss:.1f}")
    if f.epss is not None:
        parts.append(f"EPSS {_pct(f.epss)} %")
    return " · ".join(parts) + f" – {f.fix}"


@dataclass
class PendingPush:
    level: str
    subject: str
    subject_name: str
    url: str
    stage: int
    items: list[tuple[Finding, str]] = field(default_factory=list)


def plan_pushes(session: Session, s: AppSettings) -> list[PendingPush]:
    findings = all_findings(session)
    states = {(n.subject, n.item): n for n in session.scalars(select(NotificationState))}
    pushes: dict[tuple[str, str], PendingPush] = {}
    for f in sorted(findings, key=sort_key):
        level = instant_level(f, s)
        if level is None:
            continue
        reason = should_notify(f, level, states.get((f.subject, f.cve)), s)
        if reason is None:
            continue
        key = (f.subject, level)
        if key not in pushes:
            pushes[key] = PendingPush(level, f.subject, f.subject_name, f.url, f.stage)
        if any(other.cve == f.cve for other, _r in pushes[key].items):
            continue  # dieselbe CVE in einem weiteren Paket
        pushes[key].items.append((f, reason))
    order = {"kev": 0, "high": 1, "image": 2, "own": 3, "repo": 4, "dsm": 5}
    return sorted(pushes.values(), key=lambda p: (order.get(p.level, 9), p.stage, p.subject_name))


def forget_subject(session: Session, subject: str) -> None:
    """Melde-Status eines gelöschten Systems entfernen – sonst erbt ein neues System mit derselben
    Datenbank-ID den Vermerk „gesendet“ und wird nie gemeldet."""
    session.execute(delete(NotificationState).where(NotificationState.subject == subject))


def forget_orphans(session: Session) -> int:
    """Melde-Status von Systemen entfernen, die es nicht mehr gibt."""
    from app.models import Container, Host, Repo

    alive = {f"host:{i}" for i in session.scalars(select(Host.id))}
    alive |= {f"ctr:{i}" for i in session.scalars(select(Container.id))}
    alive |= {f"repo:{i}" for i in session.scalars(select(Repo.id))}
    orphans = [n.id for n in session.scalars(select(NotificationState))
               if n.subject.split(":", 1)[0] in ("host", "ctr", "repo") and n.subject not in alive]
    if orphans:
        session.execute(delete(NotificationState).where(NotificationState.id.in_(orphans)))
        session.commit()
        log.info("Melde-Status von %d gelöschten Systemen entfernt", len(orphans))
    return len(orphans)


def _record(session: Session, f: Finding, level: str, log_id: int | None = None) -> None:
    state = session.scalar(select(NotificationState).where(
        NotificationState.subject == f.subject, NotificationState.item == f.cve))
    if state is None:
        state = NotificationState(subject=f.subject, item=f.cve)
        session.add(state)
    state.level = level
    state.kev = f.kev
    state.epss = f.epss or 0.0
    state.stage = f.stage
    state.notified_at = utcnow()
    state.log_id = log_id


_evaluating = asyncio.Lock()


async def evaluate(session: Session, cfg: Config) -> list[notify.SendResult]:
    """Sofort-Pushes und Alarme für stille Systeme senden. Idempotent.

    Immer nur ein Lauf zugleich: „schon gemeldet“ wird erst nach dem Senden vermerkt."""
    async with _evaluating:
        return await _evaluate(session, cfg)


async def _evaluate(session: Session, cfg: Config) -> list[notify.SendResult]:
    s = load_settings(session)
    forget_orphans(session)
    target = notify.resolve_target(cfg, s)
    base = (cfg.base_url or "").rstrip("/")
    results = []

    for push in plan_pushes(session, s):
        rule = {"kev": s.rules.kev, "high": s.rules.high_risk, "image": s.rules.image_fixes_critical,
                "own": s.rules.own_image, "repo": s.rules.repo_vuln, "dsm": s.rules.dsm_advisory}[push.level]
        n = len(push.items)
        if push.level == "kev":
            title = ngettext("KEV: {name} – {n} ausgenutzte Lücke mit Fix", "KEV: {name} – {n} ausgenutzte Lücken mit Fix",
                             n).format(name=push.subject_name, n=n)
            tags = ["rotating_light"]
        elif push.level == "dsm":
            title = _("{name}: neuer Synology-Sicherheitshinweis").format(name=push.subject_name) + (f" ({n})" if n > 1 else "")
            tags = ["floppy_disk"]
        elif push.level == "image":
            title = ngettext("{name}: neues Image behebt {n} kritische Lücke", "{name}: neues Image behebt {n} kritische Lücken",
                             n).format(name=push.subject_name, n=n)
            tags = ["whale"]
        elif push.level == "repo":
            title = ngettext("{name}: {n} Lücke in Abhängigkeiten", "{name}: {n} Lücken in Abhängigkeiten",
                             n).format(name=push.subject_name, n=n)
            tags = ["package"]
        elif push.level == "own":
            title = ngettext("{name}: {n} Lücke im eigenen Image", "{name}: {n} Lücken im eigenen Image",
                             n).format(name=push.subject_name, n=n)
            tags = ["hammer_and_wrench"]
        else:
            title = ngettext("{name}: {n} kritische Lücke mit Fix (Stufe {stage})",
                             "{name}: {n} kritische Lücken mit Fix (Stufe {stage})", n).format(
                name=push.subject_name, n=n, stage=push.stage)
            tags = ["warning"]
        if push.level == "dsm":
            lines = [f"- {f.cve}: {f.fix}" + (f" – {', '.join(f.extra.get('cves', [])[:5])}" if f.extra.get("cves") else "")
                     + (f"\n  {f.extra['link']}" if f.extra.get("link") else "") for f, _r in push.items[:10]]
        else:
            lines = [f"- {_fmt(f)}" + ("" if reason == "neu" else f" (**{reason}**)") for f, reason in push.items[:10]]
        if n > 10:
            lines.append("- " + _("… und {n} weitere").format(n=n - 10))
        lines.append("")
        if push.level == "dsm":
            lines.append(_("DSM bzw. Paket im Paket-Zentrum aktualisieren – Details in Moni."))
        elif any(f.kind == "repo" for f, _r in push.items):
            lines.append(_("Abhängigkeiten aktualisieren und die App neu bauen – Details in Moni."))
        elif any(f.kind == "own" for f, _r in push.items):
            lines.append(_("Abhängigkeiten aktualisieren und das Image neu bauen – Details in Moni."))
        elif push.subject.startswith("ctr:"):
            lines.append(_("Update in Dockhand einspielen – Details in Moni."))
        else:
            lines.append(_("Update einspielen – Details in Moni."))
        result = await notify.send(
            session, target, kind=push.level, title=title, message="\n".join(lines),
            priority=rule.priority, tags=tags, click=f"{base}{push.url}" if base else None, subject=push.subject,
        )
        results.append(result)
        if result.ok:
            for f, _r in push.items:
                _record(session, f, push.level, result.log_id)
            session.commit()

    results.extend(await check_stale(session, cfg, s, target, base))
    return results


def stale_help(session: Session, host: Host, tz: ZoneInfo) -> list[str]:
    """Erste Schritte für den Push – ausführlich stehen sie auf der Host-Seite (_stale_help.html)."""
    found = guests.find(session, host)
    lines = []
    if found:
        pve, guest = found
        when = pve.last_seen_at.astimezone(tz).strftime("%d.%m. %H:%M")
        if guest.status == "stopped":
            lines.append(_("{guest} ist laut Proxmox gestoppt (Stand {when}). Auf {node} starten:").format(
                guest=guest.label, when=when, node=pve.node) + f" `{guest.start_cmd}`")
        else:
            lines.append(_("{guest} auf {node} läuft laut Proxmox (Stand {when}).").format(
                guest=guest.label, when=when, node=pve.node))
    else:
        lines.append(_("Läuft das System noch (Ping, SSH, Konsole)? Falls nicht, einschalten."))
    if host.kind == "agent":
        lines.append(_("Läuft es, dort ausführen – meldet sofort oder zeigt den Fehler:") + " `sudo moni-agent`")
    else:
        lines.append(_("Läuft es, in Moni unter Einrichtung die Verbindung prüfen."))
    return [f"- {line}" for line in lines] + ["", _("Alle Schritte auf der Host-Seite in Moni.")]


async def check_stale(session: Session, cfg: Config, s: AppSettings, target, base: str) -> list:
    rule = s.rules.host_stale
    if not rule.enabled:
        return []
    results = []
    for host in session.scalars(select(Host).where(Host.last_seen_at.is_not(None), Host.stale_notified_at.is_(None))):
        if not is_stale(host, default_interval(host, s), rule.factor):
            continue
        title = (_("{name} meldet sich nicht mehr") if host.kind == "agent" else _("{name} wird nicht mehr abgefragt")
                 ).format(name=host.name)
        tz = ZoneInfo(cfg.timezone)
        since = host.last_seen_at.astimezone(tz).strftime("%d.%m. %H:%M")
        msg = _("Letzte Meldung: {when}.").format(when=since)
        if host.poll_error:
            msg += "\n" + _("Fehler: {error}").format(error=host.poll_error)
        msg += "\n\n" + "\n".join(stale_help(session, host, tz))
        result = await notify.send(
            session, target, kind="stale", title=title, message=msg,
            priority=rule.priority, tags=["zzz"], click=f"{base}/systeme/{host.id}" if base else None,
        )
        results.append(result)
        if result.ok:
            host.stale_notified_at = utcnow()
            session.commit()
    return results


def summary(session: Session, s: AppSettings) -> dict:
    """Zahlen und sortierte Liste für Dashboard und Bericht."""
    findings, seen = [], set()
    for f in sorted(all_findings(session), key=sort_key):
        if (f.subject, f.cve) not in seen:  # dieselbe CVE in mehreren Paketen eines Systems
            seen.add((f.subject, f.cve))
            findings.append(f)
    counts = defaultdict(int)
    for f in findings:
        counts[classify(f, s)] += 1
        level = instant_level(f, s)
        if level and level != "kev":
            counts[f"level_{level}"] += 1
    states = {(n.subject, n.item): n for n in session.scalars(select(NotificationState))}
    return {"findings": findings, "counts": counts, "states": states}
