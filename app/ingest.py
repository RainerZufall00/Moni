"""Endpunkte für die Hosts: Install-Script (öffentlich, ohne Geheimnisse, per Prüfsumme
geprüft) und Annahme der Push-Daten (abgesichert mit Token pro Host)."""

import hashlib
import logging
from pathlib import Path

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.db import get_session, session_factory
from app.hosts import apply_report, build_report, host_for_token
from app.models import Host

log = logging.getLogger(__name__)

router = APIRouter()
AGENT_DIR = Path(__file__).parent / "agent"
MAX_BODY = 5 * 1024 * 1024
INGEST_PATH = "/api/v1/ingest"


def _bearer(headers: Headers) -> str:
    scheme, _sep, token = headers.get("authorization", "").partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


def _known_token(token: str) -> bool:
    with session_factory()() as session:
        return host_for_token(session, token) is not None


class IngestGuard:
    """Schützt den öffentlich erreichbaren Push-Endpunkt, *bevor* der Body gelesen wird.

    FastAPI parst Formulardaten vor den Abhängigkeiten – ohne diese Schicht würde jeder
    (auch ohne Token) beliebig große Uploads nach /tmp (tmpfs = RAM) schreiben können, und
    die Content-Length-Prüfung greift bei ``Transfer-Encoding: chunked`` nicht. Daher hier:
    erst Token prüfen, dann den Body mit hartem Limit puffern und an die App weiterreichen.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"].rstrip("/") != INGEST_PATH:
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        length = headers.get("content-length", "")
        if length.isdigit() and int(length) > MAX_BODY:
            await _reject(scope, receive, send, 413, "Zu groß")
            return
        token = _bearer(headers)
        if not token or not await run_in_threadpool(_known_token, token):
            await _reject(scope, receive, send, 401, "Ungültiger oder fehlender Host-Token")
            return
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body = message.get("body", b"")
            size += len(body)
            if size > MAX_BODY:
                await _reject(scope, receive, send, 413, "Zu groß")
                return
            chunks.append(body)
            if not message.get("more_body", False):
                break
        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": b"".join(chunks), "more_body": False}
            return await receive()

        await self.app(scope, replay, send)


async def _reject(scope: Scope, receive: Receive, send: Send, status: int, detail: str) -> None:
    await JSONResponse({"detail": detail}, status_code=status, headers={"Connection": "close"})(scope, receive, send)


def base_url(request: Request) -> str:
    return str(request.base_url).rstrip("/")


def _clamp(interval: int) -> int:
    return max(1, min(interval, 48))


def agent_source() -> str:
    return (AGENT_DIR / "moni-agent.sh").read_text()


def render_install_script(interval: int) -> str:
    """Install-Script – hängt nur vom Intervall ab (die Adresse kommt als MONI_URL aus dem
    Befehl), damit die Oberfläche seine Prüfsumme vorab anzeigen kann."""
    script = (AGENT_DIR / "install.sh").read_text()
    return (script.replace("__AGENT__", agent_source().rstrip("\n"))
                  .replace("__INTERVAL__", str(_clamp(interval))))


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def install_command(moni_url: str, token: str, interval: int) -> str:
    """Script herunterladen, gegen die hier angezeigte Prüfsumme prüfen, erst dann als root
    ausführen. Die Oberfläche läuft über HTTPS – so hilft auch ein Angreifer im LAN nichts,
    wenn der Host Moni nur per http:// erreicht."""
    base = moni_url.rstrip("/")
    interval = _clamp(interval)
    digest = sha256(render_install_script(interval))
    return (f"f=$(mktemp) && curl -fsSL '{base}/agent/install.sh?interval={interval}' -o \"$f\" && "
            f"echo \"{digest}  $f\" | sha256sum -c --quiet && "
            f"sudo MONI_URL='{base}' MONI_TOKEN={token} sh \"$f\"; rm -f \"$f\"")


def agent_update_command(moni_url: str, agent_version: str) -> str:
    """Agent aktualisieren – immer mit Prüfsumme (ab Agent v3 eingebaut)."""
    digest = sha256(agent_source())
    if agent_version.isdigit() and int(agent_version) >= 3:
        return f"sudo moni-agent update {digest}"
    base = moni_url.rstrip("/")
    return (f"f=$(mktemp) && curl -fsSL '{base}/agent/moni-agent.sh' -o \"$f\" && "
            f"echo \"{digest}  $f\" | sha256sum -c --quiet && "
            f"sudo install -m 0755 \"$f\" /usr/local/sbin/moni-agent && sudo moni-agent; rm -f \"$f\"")


@router.get("/agent/install.sh", include_in_schema=False)
def install_script(interval: int = 6):
    return PlainTextResponse(render_install_script(interval), media_type="text/x-shellscript")


@router.get("/agent/moni-agent.sh", include_in_schema=False)
def agent_script():
    return PlainTextResponse(agent_source(), media_type="text/x-shellscript")


def ingest_host(request: Request, db: Session = Depends(get_session)) -> Host:
    # Token und Größe prüft bereits IngestGuard vor dem Lesen des Bodys; hier den Host laden
    token = _bearer(request.headers)
    host = host_for_token(db, token) if token else None
    if host is None:
        raise HTTPException(status_code=401, detail="Ungültiger oder fehlender Host-Token")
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
    simulation: str = Form(""),
    kernels: str = Form(""),
):
    """Push des Agent-Scripts (multipart/form-data, Rohdaten der Befehle)."""
    report = build_report(
        hostname=hostname, kernel=kernel, agent_version=agent_version, os_release=os_release,
        debian_version=debian_version, reboot_required=reboot_required, reboot_pkgs=reboot_pkgs,
        upgradable=upgradable, dpkg=dpkg, unattended=unattended, simulation=simulation, kernels=kernels,
    )
    open_cves = apply_report(db, host, report)
    from app.scheduler import trigger_after_change

    trigger_after_change(request.app.state.cfg)
    log.info("Push von %s: %d Updates, %d CVEs", host.name, len(report.packages), open_cves)
    return IngestResult(host=host.name, packages=len(report.packages), security_cves=open_cves)
