"""Scans mit Trivy – im eigenen Scanner-Container (``app/scanner.py``).

Der Scanner läuft getrennt von Moni: ohne Zugangsdaten, ohne Datenverzeichnis, ohne Ports
nach außen. Moni schickt ihm per HTTP „scanne dieses Image“ (Registry-Zugang nur für diesen
Aufruf) bzw. „prüfe diese Lockfiles“ und bekommt Trivys JSON zurück. So wertet Trivy fremde
Image-Schichten nie in dem Container aus, der die Tokens hält.

Fehlt der Scanner (ältere Compose), fällt Moni auf den alten Weg zurück: Trivy-Client in
Moni gegen den Trivy-Server. Gescannt wird nur, was einen Fix hat (``--ignore-unfixed``),
und nur CRITICAL/HIGH.
"""

import base64
import json
import logging
import os
import re
import subprocess
import tempfile
from collections.abc import Callable
from contextlib import contextmanager
from datetime import timedelta

import httpx
from sqlalchemy.orm import Session

from app.config import Config
from app.i18n import N_, _
from app.models import ImageScan, utcnow

log = logging.getLogger(__name__)

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
CVSS_SOURCES = ("nvd", "ghsa", "redhat")


class TrivyError(Exception):
    pass


def registry_host(ref: str) -> str:
    """Registry eines Image-Namens: nginx → docker.io, ghcr.io/a/b → ghcr.io."""
    first, _sep, rest = ref.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        return {"index.docker.io": "docker.io", "registry-1.docker.io": "docker.io"}.get(first.lower(), first.lower())
    return "docker.io"


@contextmanager
def _docker_config(creds: dict[str, str]):
    """Zugangsdaten für private Registries als eigene Docker-Konfiguration nur für diesen Aufruf
    (DOCKER_CONFIG); das Verzeichnis wird danach gelöscht."""
    if not creds:
        yield _base_env()
        return
    auths = {}
    for host, auth in creds.items():
        entry = {"auth": base64.b64encode(auth.encode()).decode()}
        keys = ["https://index.docker.io/v1/", "index.docker.io", "docker.io"] if host == "docker.io" else [host]
        for key in keys:
            auths[key] = entry
    with tempfile.TemporaryDirectory(prefix="moni-docker-") as tmp:
        path = os.path.join(tmp, "config.json")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({"auths": auths}, fh)
        yield {**_base_env(), "DOCKER_CONFIG": tmp}


def _base_env() -> dict[str, str]:
    """Umgebung für Trivy mit beschreibbarem HOME (Trivy legt dort ~/.trivy an)."""
    env = dict(os.environ)
    home = env.get("HOME", "")
    if not home or not os.access(home, os.W_OK | os.X_OK):
        env["HOME"] = tempfile.gettempdir()
    return env


REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,511}$")


SCAN_ARGS = ["--ignore-unfixed", "--severity", "CRITICAL,HIGH", "--scanners", "vuln", "--format", "json",
             "--quiet", "--timeout", "15m"]
SCAN_TIMEOUT = 1200


class ScanFailed(Exception):
    """Trivy ist mit Fehler beendet; ``line`` ist die letzte Zeile der Ausgabe."""

    def __init__(self, line: str):
        super().__init__(line)
        self.line = line


def execute(trivy_bin: str, kind: str, target: str, cache_dir: str, server: str = "",
            creds: dict[str, str] | None = None) -> dict:
    """Trivy aufrufen (``kind`` = image | fs) und das JSON-Ergebnis zurückgeben."""
    cmd = [trivy_bin, kind, *(["--server", server] if server else []),
           *(["--image-src", "remote"] if kind == "image" else ["--list-all-pkgs"]), *SCAN_ARGS,
           "--cache-dir", cache_dir, "--", target]
    try:
        with _docker_config(creds or {}) as env:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=SCAN_TIMEOUT, check=False, env=env)
    except FileNotFoundError as exc:
        raise ScanFailed(_("Trivy nicht gefunden ({path})").format(path=trivy_bin)) from exc
    except subprocess.TimeoutExpired as exc:
        raise ScanFailed(_("Scan dauerte zu lange (über 20 Minuten)")) from exc
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout).strip().splitlines()
        raise ScanFailed(msg[-1] if msg else f"Exit-Code {proc.returncode}")
    try:
        return json.loads(proc.stdout)
    except ValueError as exc:
        raise ScanFailed(_("Trivy lieferte kein JSON")) from exc


def _scanner(cfg: Config, path: str, payload: dict) -> dict | None:
    """Anfrage an den Scanner-Container; None, wenn es keinen gibt (dann lokaler Weg)."""
    if not cfg.scanner_url:
        return None
    try:
        with httpx.Client(transport=scanner_transport, timeout=SCAN_TIMEOUT + 60) as c:
            resp = c.post(f"{cfg.scanner_url.rstrip('/')}{path}", json=payload)
    except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
        if cfg.trivy_server:
            log.info("Scanner %s nicht erreichbar (%s) – Trivy-Client in Moni", cfg.scanner_url, exc)
            return None
        raise ScanFailed(_("Scanner {url} nicht erreichbar – läuft der Container moni-scanner?").format(url=cfg.scanner_url)) from exc
    except httpx.HTTPError as exc:
        raise ScanFailed(f"Scanner: {exc}") from exc
    data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
    if resp.status_code != 200 or "error" in data:
        raise ScanFailed(str(data.get("error") or f"Scanner: HTTP {resp.status_code}"))
    return data["report"]


def run_trivy(cfg: Config, ref: str) -> dict:
    """Image scannen – im Scanner-Container, sonst mit dem Trivy-Client in Moni."""
    if not REF_RE.match(ref):  # Werte aus Dockhand nie als Option interpretieren lassen
        raise TrivyError(_("Ungültige Image-Referenz: {ref}").format(ref=repr(ref[:80])))
    # Nur den Zugang der Registry mitgeben, aus der das Image kommt
    creds = {h: a for h, a in cfg.registry_credentials().items() if registry_host(f"{h}/image") == registry_host(ref)}
    try:
        report = _scanner(cfg, "/scan/image", {"ref": ref, "registries": creds})
        if report is None:
            report = execute(cfg.trivy_bin, "image", ref, cfg.trivy_cache_dir, cfg.trivy_server, creds)
        return report
    except ScanFailed as exc:
        raise TrivyError(explain_error(cfg, ref, exc.line)) from exc


MAX_FILES, MAX_FILE_BYTES = 60, 2_000_000
PATH_RE = re.compile(r"^(?!/)(?!.*(?:^|/)\.\.(?:/|$))[A-Za-z0-9._@+ /-]{1,300}$")


def write_files(root: str, files: dict[str, str]) -> None:
    """Lockfiles in ein Verzeichnis schreiben (nur relative, harmlose Pfade)."""
    if len(files) > MAX_FILES:
        raise ScanFailed(f"zu viele Dateien ({len(files)})")
    for rel, content in files.items():
        if not PATH_RE.match(rel) or len(content.encode()) > MAX_FILE_BYTES:
            raise ScanFailed(f"Datei abgelehnt: {rel[:80]}")
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)


def run_trivy_files(cfg: Config, files: dict[str, str]) -> dict:
    """Lockfiles (z. B. aus einem Repository) auf bekannte Lücken prüfen."""
    try:
        report = _scanner(cfg, "/scan/files", {"files": files})
        if report is None:
            with tempfile.TemporaryDirectory(prefix="moni-fs-") as tmp:
                write_files(tmp, files)
                report = execute(cfg.trivy_bin, "fs", tmp, cfg.trivy_cache_dir, cfg.trivy_server)
        return report
    except ScanFailed as exc:
        raise TrivyError(_("Trivy-Fehler bei der Prüfung der Abhängigkeiten: {error}").format(error=exc.line[-300:])) from exc


# Anfang der Meldung für Images, die es in keiner Registry gibt (nur lokal gebaut)
LOCAL_ONLY = N_("Nur lokal gebaut")
LOCAL_ONLY_MARKERS = ("Nur lokal gebaut", "Only built locally")  # Erkennung unabhängig von der Sprache


def _docker_library_name(ref: str) -> str:
    """'my-app@sha256:…' bzw. 'docker.io/library/my-app:1' → 'my-app'; sonst ''."""
    name = re.split(r"[@:]", ref.split("@", 1)[0].rsplit("/", 1)[-1], maxsplit=1)[0]
    path = ref.split("@", 1)[0]
    for prefix in ("docker.io/", "index.docker.io/", "registry-1.docker.io/"):
        path = path.removeprefix(prefix)
    path = path.removeprefix("library/")
    return name if "/" not in path else ""


def explain_error(cfg: Config, ref: str, last: str) -> str:
    """Trivy-Fehler verständlich machen – die Originalmeldung (gekürzt) bleibt immer dabei."""
    raw = re.sub(r"^\S+\s+FATAL\s+(Fatal error\s+)?", "", last.strip())
    raw = re.sub(r"\?[^\s\"]*REDACTED[^\s\"]*", "?…", raw)  # signierte Download-URLs kürzen
    detail = f" (Trivy: {raw[-300:]})"
    host = registry_host(ref)
    # Registry-Fehlercodes stehen groß mit Doppelpunkt („DENIED: …“) – nicht „permission denied“
    if re.search(r"\b(DENIED|UNAUTHORIZED):", last) or "authentication required" in last.lower():
        name = _docker_library_name(ref) if host == "docker.io" else ""
        if name:
            # Offizielle Docker-Hub-Images (library/…) sind immer öffentlich. „Anmeldung nötig“
            # heißt hier: Docker Hub kennt das Image nicht – es wurde nur lokal gebaut.
            return (f"{LOCAL_ONLY}: " + _("„{name}“ gibt es in keiner Registry (Docker Hub kennt es nicht), daher "
                    "kann Moni es nicht laden. Abhilfe: das Image in eine Registry pushen, z. B. per GitHub "
                    "Actions nach ghcr.io/<benutzer>/{name}, den Container mit diesem Namen starten und unter "
                    "Einrichtung → Private Registries einen Lese-Zugang eintragen.").format(name=name) + detail)
        if host in cfg.registry_credentials():
            return _("Die Registry {host} lehnt den hinterlegten Zugang ab – Token und Rechte unter "
                     "Einrichtung → Private Registries prüfen.").format(host=host) + detail
        return _("Die Registry {host} verweigert den Zugriff – privates Image? Dann unter Einrichtung → "
                 "Private Registries einen Lese-Zugang eintragen. (Bei Docker Hub kommt dieselbe Meldung "
                 "auch, wenn es das Image dort gar nicht gibt.)").format(host=host) + detail
    if re.search(r"\b(MANIFEST_UNKNOWN|NAME_UNKNOWN)\b", last):
        return _("Image nicht in der Registry gefunden – nur lokal gebaut?") + detail
    if "TOOMANYREQUESTS" in last or "rate limit" in last.lower():
        return _("Limit der Registry erreicht – wird bei einer späteren Abfrage erneut gescannt.") + detail
    if cfg.trivy_server and (cfg.trivy_server.split("//", 1)[-1] in last or "connection refused" in last.lower()
                             or "no such host" in last.lower()):
        return _("Trivy-Server {url} nicht erreichbar – läuft der Container moni-trivy? "
                 "(Log prüfen, z. B. Rechte am Cache-Ordner)").format(url=cfg.trivy_server) + detail
    if "permission denied" in last.lower():
        return _("Trivy darf eine Datei im Moni-Container nicht lesen oder schreiben.") + detail
    if "pkg-containers.githubusercontent.com" in last or "Forbidden" in last:
        return _("Download der Image-Schichten blockiert – Moni muss die Registry und bei ghcr.io auch "
                 "pkg-containers.githubusercontent.com erreichen (Firewall/Proxy?).") + detail
    return _("Trivy-Fehler") + detail


# In Tests ersetzbar
scanner_transport: httpx.BaseTransport | None = None
runner: Callable[[Config, str], dict] = run_trivy


def _cvss(v: dict) -> float | None:
    data = v.get("CVSS") or {}
    for src in CVSS_SOURCES + tuple(k for k in data if k not in CVSS_SOURCES):
        entry = data.get(src) or {}
        score = entry.get("V3Score") or entry.get("V40Score")
        if score:
            return float(score)
    return None


def normalize(report: dict) -> tuple[str, list[dict]]:
    """(Digest, Liste der Schwachstellen) aus dem Trivy-JSON."""
    meta = report.get("Metadata") or {}
    digests = meta.get("RepoDigests") or []
    digest = digests[0].split("@", 1)[-1] if digests else ""
    vulns: dict[tuple[str, str], dict] = {}
    for result in report.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            vid = v.get("VulnerabilityID")
            if not vid:
                continue
            key = (vid, v.get("PkgName", ""))
            vulns[key] = {
                "cve": vid,
                "pkg": v.get("PkgName", ""),
                "installed": v.get("InstalledVersion", ""),
                "fixed": v.get("FixedVersion", ""),
                "severity": (v.get("Severity") or "UNKNOWN").upper(),
                "cvss": _cvss(v),
                "title": (v.get("Title") or "")[:300],
            }
    return digest, sorted(vulns.values(), key=lambda x: (SEVERITY_RANK.get(x["severity"], 9), x["cve"], x["pkg"]))


def scan(session: Session, cfg: Config, ref: str, max_age: timedelta) -> ImageScan:
    """Image scannen oder ein ausreichend frisches Ergebnis aus dem Cache nehmen."""
    cached = session.get(ImageScan, ref)
    if cached is not None and cached.error is None and utcnow() - cached.scanned_at < max_age:
        return cached
    row = cached or ImageScan(ref=ref)
    session.add(row)
    row.scanned_at = utcnow()
    try:
        digest, vulns = normalize(runner(cfg, ref))
        row.digest, row.vulns, row.error = digest, vulns, None
        log.info("Trivy: %s – %d Schwachstellen mit Fix", ref, len(vulns))
    except TrivyError as exc:
        row.error = str(exc)
        log.warning("%s", exc)
    session.commit()
    return row


def compare(old: list[dict], new: list[dict]) -> tuple[list[dict], list[dict], list[dict]]:
    """(behoben, neu, bleibt) zwischen altem und neuem Image."""
    old_keys = {(v["cve"], v["pkg"]): v for v in old}
    new_keys = {(v["cve"], v["pkg"]): v for v in new}
    fixed = [v for k, v in old_keys.items() if k not in new_keys]
    added = [v for k, v in new_keys.items() if k not in old_keys]
    remaining = [v for k, v in new_keys.items() if k in old_keys]
    return fixed, added, remaining
