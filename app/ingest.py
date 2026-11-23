"""Endpunkte für die Hosts: Install-Script (öffentlich, ohne Geheimnisse) und
Annahme der Push-Daten (abgesichert mit Token pro Host)."""

import logging
from pathlib import Path

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db import get_session
from app.hosts import apply_report, build_report, host_for_token
from app.models import Host

log = logging.getLogger(__name__)

router = APIRouter()
AGENT_DIR = Path(__file__).parent / "agent"
MAX_BODY = 5 * 1024 * 1024


def base_url(request: Request) -> str:
    return str(request.base_url).rstrip("/")


def render_install_script(moni_url: str, interval: int) -> str:
    agent = (AGENT_DIR / "moni-agent.sh").read_text()
    script = (AGENT_DIR / "install.sh").read_text()
    return (script.replace("__AGENT__", agent.rstrip("\n"))
                  .replace("__MONI_URL__", moni_url)
                  .replace("__INTERVAL__", str(interval)))


@router.get("/agent/install.sh", include_in_schema=False)
def install_script(request: Request, interval: int = 6):
    interval = max(1, min(interval, 48))
    return PlainTextResponse(render_install_script(base_url(request), interval),
                             media_type="text/x-shellscript")


@router.get("/agent/moni-agent.sh", include_in_schema=False)
def agent_script():
    return PlainTextResponse((AGENT_DIR / "moni-agent.sh").read_text(), media_type="text/x-shellscript")


def ingest_host(request: Request, db: Session = Depends(get_session)) -> Host:
    auth = request.headers.get("authorization", "")
    scheme, _, token = auth.partition(" ")
    host = host_for_token(db, token.strip()) if scheme.lower() == "bearer" else None
    if host is None:
        raise HTTPException(status_code=401, detail="Ungültiger oder fehlender Host-Token")
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_BODY:
        raise HTTPException(status_code=413, detail="Zu groß")
    return host


class IngestResult(BaseModel):
    host: str
    packages: int
    security_cves: int


@router.post("/api/v1/ingest", response_model=IngestResult, tags=["agent"])
def ingest(
    request: Request,
    host: Host = Depends(ingest_host),
    db: Session = Depends(get_session),
    agent_version: str = Form(""),
    hostname: str = Form(""),
    kernel: str = Form(""),
    os_release: str = Form(""),
    debian_version: str = Form(""),
    reboot_required: str = Form("0"),
    reboot_pkgs: str = Form(""),
    upgradable: str = Form(""),
    dpkg: str = Form(""),
    unattended: str = Form(""),
):
    """Push des Agent-Scripts (multipart/form-data, Rohdaten der Befehle)."""
    report = build_report(
        hostname=hostname, kernel=kernel, agent_version=agent_version, os_release=os_release,
        debian_version=debian_version, reboot_required=reboot_required, reboot_pkgs=reboot_pkgs,
        upgradable=upgradable, dpkg=dpkg, unattended=unattended,
    )
    open_cves = apply_report(db, host, report)
    from app.scheduler import trigger_after_change

    trigger_after_change(request.app.state.cfg)
    log.info("Push von %s: %d Updates, %d CVEs", host.name, len(report.packages), open_cves)
    return IngestResult(host=host.name, packages=len(report.packages), security_cves=open_cves)
