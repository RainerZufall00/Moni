"""Scanner-Container: führt Trivy aus – getrennt von Moni und dessen Zugangsdaten.

Start: ``python -m app.scanner`` (gleiches Image wie Moni, eigener Container). Kein
Datenverzeichnis, keine Secrets, kein veröffentlichter Port; nur Moni im selben
Compose-Netz ruft ihn auf. Trivy läuft hier eigenständig (Datenbank im Cache-Volume),
ein Trivy-Server ist nicht nötig.

- ``POST /scan/image``  {"ref": "...", "registries": {"ghcr.io": "user:token"}}
- ``POST /scan/files``  {"files": {"pfad/Package.resolved": "..."}}
- Antwort: {"report": <Trivy-JSON>} oder {"error": "<letzte Zeile von Trivy>"}

Registry-Zugänge gelten nur für den einen Aufruf und werden nicht gespeichert. Scans laufen
nacheinander (eine Trivy-Datenbank, Registry-Limits).
"""

import logging
import os
import tempfile
import threading

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app import __version__
from app.trivy import REF_RE, ScanFailed, execute, write_files

log = logging.getLogger("moni.scanner")

TRIVY_BIN = os.environ.get("MONI_TRIVY_BIN", "trivy")
CACHE_DIR = os.environ.get("MONI_SCANNER_CACHE", "/cache")
_lock = threading.Lock()

app = FastAPI(title="Moni-Scanner", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)


class ImageRequest(BaseModel):
    ref: str = Field(max_length=512)
    registries: dict[str, str] = Field(default_factory=dict, max_length=20)


class FilesRequest(BaseModel):
    files: dict[str, str] = Field(max_length=60)


def _run(kind: str, target: str, creds: dict[str, str] | None = None) -> JSONResponse:
    with _lock:
        try:
            return JSONResponse({"report": execute(TRIVY_BIN, kind, target, CACHE_DIR, creds=creds)})
        except ScanFailed as exc:
            log.warning("Scan %s fehlgeschlagen: %s", target[:120], exc.line[:300])
            return JSONResponse({"error": exc.line[:2000]})


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.post("/scan/image")
def scan_image(req: ImageRequest):
    if not REF_RE.match(req.ref):
        return JSONResponse({"error": "Ungültige Image-Referenz"}, status_code=400)
    creds = {h.lower(): a for h, a in req.registries.items() if ":" in a and REF_RE.match(h)}
    return _run("image", req.ref, creds)


@app.post("/scan/files")
def scan_files(req: FilesRequest):
    with tempfile.TemporaryDirectory(prefix="scan-") as tmp:
        try:
            write_files(tmp, req.files)
        except ScanFailed as exc:
            return JSONResponse({"error": exc.line}, status_code=400)
        return _run("fs", tmp)


def main() -> None:
    import uvicorn

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    os.makedirs(CACHE_DIR, exist_ok=True)
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("MONI_SCANNER_PORT", "8000")), log_level="info")


if __name__ == "__main__":
    main()
