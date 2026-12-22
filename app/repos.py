"""GitHub-Repositories: Abhängigkeiten aus Lockfiles auf bekannte Lücken prüfen.

Für eigene Apps (z. B. iOS-Apps, die nicht im Homelab laufen): Moni liest mit einem Token,
das nur lesen darf, die Lockfiles des Standard-Branches (``Package.resolved``, ``Podfile.lock``,
``package-lock.json``, ``requirements.txt``, ``go.mod`` …) und lässt sie im Scanner-Container
von Trivy prüfen. Gemeldet wird, was mit einer neueren Version der Abhängigkeit behoben ist –
dann muss die App mit der neuen Version neu gebaut werden.

Grenzen: Lücken in Apples eigenen Frameworks behebt ein iOS-Update auf dem Gerät, nicht ein
Neubau; für CocoaPods gibt es keine Lücken-Datenbank (Pakete werden nur erkannt); Swift-Pakete
sind in der GitHub Advisory Database bisher dünn vertreten.

Abgefragt wird nur per GET: ``/user/repos``, ``/repos/{r}``, ``/repos/{r}/commits/{branch}``,
``/repos/{r}/git/trees/{sha}``, ``/repos/{r}/git/blobs/{sha}``.
"""

import base64
import logging
import posixpath
from collections import defaultdict
from datetime import timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app import trivy
from app.config import Config
from app.models import FeedStatus, Repo, RepoCVE, utcnow
from app.rules import Finding
from app.i18n import _

log = logging.getLogger(__name__)

API = "https://api.github.com"
FEED_NAME = "github-repos"
LOCKFILES = {
    "Package.resolved", "Podfile.lock",  # Swift Package Manager, CocoaPods
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml",  # JavaScript
    "requirements.txt", "poetry.lock", "Pipfile.lock", "uv.lock",  # Python
    "go.mod", "Cargo.lock", "Gemfile.lock", "composer.lock", "pubspec.lock",
    "packages.lock.json", "gradle.lockfile", "mix.lock",
}
SKIP_DIRS = {"node_modules", "Pods", ".build", "vendor", "Carthage", "DerivedData", ".git", "third_party"}
ECOSYSTEM_LABEL = {"swift": "Swift Package Manager", "cocoapods": "CocoaPods", "npm": "npm", "yarn": "Yarn",
                   "pnpm": "pnpm", "pip": "pip", "poetry": "Poetry", "pipenv": "Pipenv", "uv": "uv",
                   "gomod": "Go", "cargo": "Cargo", "bundler": "Bundler", "composer": "Composer",
                   "pub": "Dart/Flutter", "nuget": "NuGet", "gradle": "Gradle", "hex": "Hex"}
NO_ADVISORIES = {"cocoapods"}  # Trivy erkennt die Pakete, hat aber keine Lücken-Daten dafür
RESCAN_AFTER = timedelta(hours=20)  # auch ohne neuen Commit: neue CVEs in alten Abhängigkeiten

# In Tests ersetzbar
transport: httpx.BaseTransport | None = None


class GitHubError(Exception):
    pass


def client(token: str, timeout: float = 30) -> httpx.Client:
    return httpx.Client(base_url=API, timeout=timeout, transport=transport, headers={
        "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "moni-homelab-dashboard"})


def _get(c: httpx.Client, path: str, **params):
    try:
        resp = c.get(path, params=params or None)
    except httpx.HTTPError as exc:
        raise GitHubError(_("GitHub nicht erreichbar: {error}").format(error=exc)) from exc
    if resp.status_code == 401:
        raise GitHubError(_("HTTP 401: Token ungültig oder abgelaufen"))
    if resp.status_code == 403 and resp.headers.get("x-ratelimit-remaining") == "0":
        raise GitHubError(_("Abfragelimit von GitHub erreicht – später erneut"))
    if resp.status_code in (403, 404):
        raise GitHubError(_("HTTP {code}: kein Zugriff – ist das Repository für den Token freigegeben?").format(code=resp.status_code))
    if not resp.is_success:
        raise GitHubError(_("HTTP {code} von GitHub").format(code=resp.status_code))
    return resp.json()


def list_accessible(token: str, timeout: float = 30) -> list[dict]:
    """Repositories, die der Token lesen darf (höchstens 300, zuletzt aktive zuerst)."""
    out = []
    with client(token, timeout) as c:
        for page in (1, 2, 3):
            items = _get(c, "/user/repos", per_page=100, page=page, sort="pushed",
                         affiliation="owner,collaborator,organization_member")
            out += [{"full_name": r["full_name"], "private": bool(r.get("private")),
                     "default_branch": r.get("default_branch") or "main", "language": r.get("language") or "",
                     "pushed_at": r.get("pushed_at") or ""} for r in items if isinstance(r, dict)]
            if len(items) < 100:
                break
    return out


def find_lockfiles(tree: list[dict]) -> list[dict]:
    files = []
    for entry in tree:
        path = entry.get("path", "")
        if entry.get("type") != "blob" or posixpath.basename(path) not in LOCKFILES:
            continue
        if set(path.split("/")[:-1]) & SKIP_DIRS or (entry.get("size") or 0) > trivy.MAX_FILE_BYTES:
            continue
        files.append(entry)
    return sorted(files, key=lambda e: e["path"])[:trivy.MAX_FILES]


def fetch_repo(c: httpx.Client, full_name: str) -> tuple[dict, str, dict[str, str]]:
    """(Repo-Infos, Commit-SHA, {Pfad: Inhalt}) des Standard-Branches."""
    info = _get(c, f"/repos/{full_name}")
    branch = info.get("default_branch") or "main"
    sha = _get(c, f"/repos/{full_name}/commits/{branch}")["sha"]
    tree = _get(c, f"/repos/{full_name}/git/trees/{sha}", recursive="1")
    files = {}
    for entry in find_lockfiles(tree.get("tree") or []):
        blob = _get(c, f"/repos/{full_name}/git/blobs/{entry['sha']}")
        try:
            files[entry["path"]] = base64.b64decode(blob.get("content") or "").decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            log.info("%s: %s nicht lesbar – übersprungen", full_name, entry["path"])
    return {"branch": branch, "private": bool(info.get("private"))}, sha, files


def parse_report(report: dict) -> tuple[dict[str, int], list[dict]]:
    """(Pakete je Ökosystem, Lücken mit Fix) aus Trivys fs-Ergebnis."""
    ecosystems: dict[str, int] = defaultdict(int)
    vulns = {}
    for result in report.get("Results") or []:
        kind = result.get("Type") or ""
        if kind:
            ecosystems[kind] += len(result.get("Packages") or []) or len(result.get("Vulnerabilities") or [])
        for v in result.get("Vulnerabilities") or []:
            if not v.get("VulnerabilityID") or not v.get("FixedVersion"):
                continue
            key = (v["VulnerabilityID"], v.get("PkgName", ""), result.get("Target", ""))
            vulns[key] = {"cve": key[0], "pkg": key[1][:255], "file": key[2][:300], "ecosystem": kind[:32],
                          "severity": (v.get("Severity") or "UNKNOWN").upper(), "cvss": trivy._cvss(v),
                          "installed": (v.get("InstalledVersion") or "")[:128],
                          "fixed": (v.get("FixedVersion") or "")[:255], "title": (v.get("Title") or "")[:300]}
    return dict(ecosystems), sorted(vulns.values(), key=lambda x: (trivy.SEVERITY_RANK.get(x["severity"], 9), x["cve"]))


def _store(repo: Repo, vulns: list[dict]) -> None:
    previous = {(c.cve, c.pkg, c.file): c for c in repo.cves}
    rows = []
    for v in vulns:
        row = previous.get((v["cve"], v["pkg"], v["file"])) or RepoCVE(cve=v["cve"], pkg=v["pkg"], file=v["file"],
                                                                         first_seen=utcnow())
        row.ecosystem, row.severity, row.cvss = v["ecosystem"], v["severity"], v["cvss"]
        row.installed, row.fixed_version, row.title = v["installed"], v["fixed"], v["title"]
        rows.append(row)
    repo.cves = rows


def poll(session: Session, cfg: Config, selected: list[str], force: bool = False) -> list[str]:
    token = cfg.github_token.get_secret_value()
    if not token:
        return [_("GitHub ist nicht eingerichtet")]
    now = utcnow()
    errors = []
    existing = {r.full_name: r for r in session.scalars(select(Repo).options(selectinload(Repo.cves)))}
    for name, repo in existing.items():
        if name not in selected:
            from app.rules import forget_subject

            forget_subject(session, f"repo:{repo.id}")
            session.delete(repo)  # abgewählt
    session.commit()
    if not selected:
        return [_("GitHub ist nicht eingerichtet")]
    with client(token) as c:
        for name in selected:
            repo = existing.get(name) or Repo(full_name=name)
            session.add(repo)
            try:
                info, sha, files = fetch_repo(c, name)
            except GitHubError as exc:
                repo.scan_error = str(exc)[:500]
                errors.append(f"{name}: {exc}")
                session.commit()
                continue
            fresh = repo.scanned_at and now - repo.scanned_at < RESCAN_AFTER
            if not force and sha == repo.commit_sha and fresh and not repo.scan_error:
                continue
            repo.branch, repo.private, repo.files = info["branch"], info["private"], sorted(files)
            if not files:
                repo.ecosystems, repo.scan_error, repo.cves = {}, None, []
            else:
                try:
                    repo.ecosystems, vulns = parse_report(trivy.run_trivy_files(cfg, files))
                    _store(repo, vulns)
                    repo.scan_error = None
                except trivy.TrivyError as exc:
                    repo.scan_error = str(exc)[:500]
                    errors.append(f"{name}: {exc}")
            repo.commit_sha, repo.scanned_at = sha, now
            session.commit()
            log.info("GitHub %s: %d Lockfiles, %d Lücken mit Fix", name, len(files), len(repo.cves))
    status = session.get(FeedStatus, FEED_NAME) or FeedStatus(name=FEED_NAME)
    session.add(status)
    status.checked_at = now
    status.error = "; ".join(errors)[:500] or None
    if not errors:
        status.updated_at = now
    status.entries = len(selected)
    session.commit()
    return errors


# ---------------------------------------------------------------------------
# Regeln, Bericht
# ---------------------------------------------------------------------------


def repo_findings(session: Session) -> list[Finding]:
    rows = session.execute(select(RepoCVE, Repo).join(Repo)).all()
    return [
        Finding(subject=f"repo:{r.id}", subject_name=r.full_name, url=f"/repos/{r.id}", stage=r.stage, cve=v.cve,
                fix=f"{v.pkg} → {v.fixed_version}", first_seen=v.first_seen, kind="repo", cvss=v.cvss,
                severity=v.severity, description=v.title, extra={"file": v.file})
        for v, r in rows
    ]


def repo_cves(session: Session) -> list[str]:
    return list(session.scalars(select(RepoCVE.cve).distinct()))


def report_sections(session: Session, s) -> list:
    from app.report import ReportSection

    section = ReportSection(_("Repositories mit Lücken in Abhängigkeiten (neu bauen)"))
    for repo in session.scalars(select(Repo).options(selectinload(Repo.cves)).order_by(Repo.full_name)):
        if repo.cves:
            crit = len({c.cve for c in repo.cves if c.severity == "CRITICAL"})
            high = len({c.cve for c in repo.cves if c.severity == "HIGH"})
            section.lines.append(_("**{name}**: {crit} kritische, {high} hohe mit Fix").format(name=repo.full_name, crit=crit, high=high))
        elif repo.scan_error:
            section.lines.append(f"{repo.full_name} – " + _("Prüfung fehlgeschlagen: {error}").format(error=repo.scan_error[:80]))
    return [section]


def register() -> None:
    from app import enrich, report, rules

    if repo_findings not in rules.FINDING_PROVIDERS:
        rules.FINDING_PROVIDERS.append(repo_findings)
        enrich.CVE_PROVIDERS.append(repo_cves)
        report.REPORT_PROVIDERS.append(report_sections)
