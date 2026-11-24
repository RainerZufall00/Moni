"""Web-UI: GitHub-Repositories und die Lücken in ihren Abhängigkeiten."""

from collections import defaultdict

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app import repos, rules
from app.auth import current_user
from app.config import Config, get_config
from app.db import get_session
from app.models import FeedStatus, NotificationState, Repo
from app.settings import load_settings
from app.i18n import _
from app.templating import templates

router = APIRouter(include_in_schema=False)


def counts(repo: Repo) -> dict:
    out = defaultdict(set)
    for v in repo.cves:
        out[v.severity].add(v.cve)
        out["all"].add(v.cve)
    return {k: len(v) for k, v in out.items()}


@router.get("/repos", response_class=HTMLResponse)
def repo_list(request: Request, user: dict = Depends(current_user), db: Session = Depends(get_session),
              cfg: Config = Depends(get_config)):
    rows = db.scalars(select(Repo).options(selectinload(Repo.cves)).order_by(Repo.full_name)).all()
    return templates.TemplateResponse(request, "repos.html", {
        "user": user, "active": "containers", "page_title": _("Repositories"), "rows": [(r, counts(r)) for r in rows],
        "configured": bool(cfg.github_token.get_secret_value()), "status": db.get(FeedStatus, repos.FEED_NAME),
        "labels": repos.ECOSYSTEM_LABEL, "no_advisories": repos.NO_ADVISORIES,
    })


@router.post("/repos/pruefen", response_class=HTMLResponse)
def repo_check_now(request: Request, user: dict = Depends(current_user)):
    from app.scheduler import trigger_poll

    started = trigger_poll("github", request.app.state.cfg)
    return templates.TemplateResponse(request, "_toast.html", {
        "ok": started, "text": _("Prüfung läuft im Hintergrund – Seite gleich neu laden.") if started
        else _("Scheduler läuft nicht")})


@router.get("/repos/{rid}", response_class=HTMLResponse)
def repo_detail(rid: int, request: Request, user: dict = Depends(current_user), db: Session = Depends(get_session)):
    repo = db.scalar(select(Repo).where(Repo.id == rid).options(selectinload(Repo.cves)))
    if repo is None:
        raise HTTPException(status_code=404)
    settings = load_settings(db)
    by_cve = {f.cve: f for f in rules.all_findings(db) if f.subject == f"repo:{repo.id}"}
    states = {n.item: n for n in db.scalars(select(NotificationState).where(NotificationState.subject == f"repo:{repo.id}"))}
    vulns = sorted(repo.cves, key=lambda v: (v.severity != "CRITICAL", -(v.cvss or 0), v.pkg, v.cve))
    return templates.TemplateResponse(request, "repo_detail.html", {
        "user": user, "active": "containers", "page_title": repo.full_name, "repo": repo, "n": counts(repo),
        "vulns": vulns, "scores": by_cve, "states": states, "instant": lambda f: rules.instant_level(f, settings),
        "labels": repos.ECOSYSTEM_LABEL, "no_advisories": repos.NO_ADVISORIES,
    })
