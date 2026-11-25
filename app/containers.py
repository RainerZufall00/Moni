"""Container als Quelle für Regeln, CVE-Bewertung, Dashboard und Sammelbericht."""

from collections import defaultdict

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app import enrich, report, rules, web
from app.models import Container, ContainerCVE
from app.report import ReportSection
from app.rules import Finding
from app.settings import AppSettings
from app.i18n import _


def container_findings(session: Session) -> list[Finding]:
    """CVEs, die ein verfügbares neues Image behebt (= „CVE mit Fix“ für Container) – bei eigenen
    Images zusätzlich alle Lücken im laufenden Image, für die es einen Fix in der Abhängigkeit gibt."""
    rows = session.execute(
        select(ContainerCVE, Container).join(Container)
        .where(Container.has_update.is_(True), ContainerCVE.status == "fixed", Container.missing_since.is_(None))
    ).all()
    out = [
        Finding(subject=f"ctr:{c.id}", subject_name=f"{c.name} ({c.env_name})", url=f"/container/{c.id}",
                stage=c.stage, cve=v.cve, fix=_("neues Image ({pkg} {version})").format(pkg=v.pkg, version=v.fixed_version).strip(),
                first_seen=c.update_seen_at or v.first_seen, kind="image", cvss=v.cvss, severity=v.severity,
                description=v.title)
        for v, c in rows
    ]
    own = session.execute(
        select(ContainerCVE, Container).join(Container)
        .where(Container.watch_all.is_(True), ContainerCVE.status == "open", Container.missing_since.is_(None))
    ).all()
    out += [
        Finding(subject=f"ctr:{c.id}", subject_name=f"{c.name} ({c.env_name})", url=f"/container/{c.id}",
                stage=c.stage, cve=v.cve, fix=(_("neu bauen:") + f" {v.pkg} → {v.fixed_version}").strip(" →"),
                first_seen=v.first_seen, kind="own", cvss=v.cvss, severity=v.severity, description=v.title)
        for v, c in own
    ]
    return out


def container_cves(session: Session) -> list[str]:
    return list(session.scalars(
        select(ContainerCVE.cve).join(Container).where(ContainerCVE.status.in_(("fixed", "open")))
    ))


def unfixed_count(session: Session) -> int:
    """Offene CVEs ohne neues Image (je Container und CVE gezählt) – ohne eigene Images, deren
    Lücken als Fund zählen."""
    return len(set(session.execute(
        select(ContainerCVE.container_id, ContainerCVE.cve).join(Container)
        .where(ContainerCVE.status == "open", Container.watch_all.is_(False))
    ).all()))


def report_sections(session: Session, s: AppSettings) -> list[ReportSection]:
    containers = session.scalars(select(Container).where(Container.has_update.is_(True))
                                 .options(selectinload(Container.cves)).order_by(Container.stage, Container.name)).all()
    security = ReportSection(_("Neue Container-Images mit Sicherheits-Fixes"))
    plain = ReportSection(_("Neue Container-Images ohne Sicherheitsbezug"))
    for c in containers:
        counts = defaultdict(set)
        for v in c.cves:
            counts[(v.status, v.severity)].add(v.cve)
        crit, high = len(counts[("fixed", "CRITICAL")]), len(counts[("fixed", "HIGH")])
        added = len(counts[("new", "CRITICAL")] | counts[("new", "HIGH")])
        if crit or high:
            line = _("**{name}** ({env}, Stufe {stage}): behebt {crit} kritische, {high} hohe").format(
                name=c.name, env=c.env_name, stage=c.stage, crit=crit, high=high)
            if added:
                line += "; " + _("{n} neu").format(n=added)
            security.lines.append(line)
        else:
            plain.lines.append(f"{c.name} ({c.env_name})" + (f" – Scan: {c.scan_error[:80]}" if c.scan_error else ""))
    if len(plain.lines) > 1:
        plain.lines = [", ".join(plain.lines)]
    own = ReportSection(_("Eigene Images mit Lücken (neu bauen)"))
    for c in session.scalars(select(Container).where(Container.watch_all.is_(True))
                             .options(selectinload(Container.cves)).order_by(Container.stage, Container.name)):
        open_ = defaultdict(set)
        for v in c.cves:
            if v.status == "open":
                open_[v.severity].add(v.cve)
        crit, high = len(open_["CRITICAL"]), len(open_["HIGH"])
        if crit or high:
            own.lines.append(_("**{name}** ({env}, Stufe {stage}): {crit} kritische, {high} hohe mit Fix").format(
                name=c.name, env=c.env_name, stage=c.stage, crit=crit, high=high))
        elif c.scan_error:
            own.lines.append(f"{c.name} ({c.env_name}) – Scan: {c.scan_error[:80]}")
    return [security, own, plain]


def register() -> None:
    if container_findings not in rules.FINDING_PROVIDERS:
        rules.FINDING_PROVIDERS.append(container_findings)
        enrich.CVE_PROVIDERS.append(container_cves)
        report.REPORT_PROVIDERS.append(report_sections)
        web.UNFIXED_PROVIDERS.append(unfixed_count)
