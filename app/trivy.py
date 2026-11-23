"""Image-Scans mit Trivy im Client/Server-Modus.

Der Trivy-Server (eigener Container) hält die Schwachstellen-Datenbank; der Client in
Moni lädt die Image-Schichten direkt aus der Registry (``--image-src remote``) – Moni
braucht also keinen Docker-Socket. Gescannt wird nur, was einen Fix hat
(``--ignore-unfixed``), und nur CRITICAL/HIGH.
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

from sqlalchemy.orm import Session

from app.config import Config
from app.models import ImageScan, utcnow

log = logging.getLogger(__name__)

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
CVSS_SOURCES = ("nvd", "ghsa", "redhat")


class TrivyError(Exception):
    pass


def registry_host(ref: str) -> str:
    """Registry eines Image-Namens: nginx → docker.io, ghcr.io/a/b → ghcr.io."""
    first, _, rest = ref.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        return {"index.docker.io": "docker.io", "registry-1.docker.io": "docker.io"}.get(first.lower(), first.lower())
    return "docker.io"


@contextmanager
def _docker_config(cfg: Config):
    """Zugangsdaten für private Registries als eigene Docker-Konfiguration nur für diesen Aufruf
    (DOCKER_CONFIG); das Verzeichnis wird danach gelöscht."""
    creds = cfg.registry_credentials()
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


def run_trivy(cfg: Config, ref: str) -> dict:
    """Trivy-Client aufrufen und das JSON-Ergebnis zurückgeben."""
    if not REF_RE.match(ref):  # Werte aus Dockhand nie als Option interpretieren lassen
        raise TrivyError(f"Ungültige Image-Referenz: {ref[:80]!r}")
    cmd = [
        cfg.trivy_bin, "image",
        "--server", cfg.trivy_server,
        "--image-src", "remote",
        "--ignore-unfixed",
        "--severity", "CRITICAL,HIGH",
        "--scanners", "vuln",
        "--format", "json",
        "--quiet",
        "--timeout", "15m",
        "--cache-dir", cfg.trivy_cache_dir,
        "--",
        ref,
    ]
    try:
        with _docker_config(cfg) as env:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=1200, check=False, env=env)
    except FileNotFoundError as exc:
        raise TrivyError(f"Trivy nicht gefunden ({cfg.trivy_bin})") from exc
    except subprocess.TimeoutExpired as exc:
        raise TrivyError(f"Trivy-Scan von {ref} dauerte zu lange") from exc
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout).strip().splitlines()
        raise TrivyError(explain_error(cfg, ref, msg[-1] if msg else f"Exit-Code {proc.returncode}"))
    try:
        return json.loads(proc.stdout)
    except ValueError as exc:
        raise TrivyError(f"Trivy lieferte kein JSON für {ref}") from exc


def explain_error(cfg: Config, ref: str, last: str) -> str:
    """Trivy-Fehler verständlich machen – die Originalmeldung (gekürzt) bleibt immer dabei."""
    raw = re.sub(r"^\S+\s+FATAL\s+(Fatal error\s+)?", "", last.strip())
    raw = re.sub(r"\?[^\s\"]*REDACTED[^\s\"]*", "?…", raw)  # signierte Download-URLs kürzen
    detail = f" (Trivy: {raw[-300:]})"
    host = registry_host(ref)
    # Registry-Fehlercodes stehen groß mit Doppelpunkt („DENIED: …“) – nicht „permission denied“
    if re.search(r"\b(DENIED|UNAUTHORIZED):", last) or "authentication required" in last.lower():
        if host in cfg.registry_credentials():
            return (f"Die Registry {host} lehnt den hinterlegten Zugang ab – Token und Rechte unter "
                    f"Einrichtung → Private Registries prüfen.{detail}")
        return (f"Die Registry {host} verweigert den Zugriff – privates Image? Dann unter Einrichtung → "
                f"Private Registries einen Lese-Zugang eintragen.{detail}")
    if re.search(r"\b(MANIFEST_UNKNOWN|NAME_UNKNOWN)\b", last):
        return f"Image nicht in der Registry gefunden – nur lokal gebaut?{detail}"
    if "TOOMANYREQUESTS" in last or "rate limit" in last.lower():
        return f"Limit der Registry erreicht – wird bei einer späteren Abfrage erneut gescannt.{detail}"
    if cfg.trivy_server and (cfg.trivy_server.split("//", 1)[-1] in last or "connection refused" in last.lower()
                             or "no such host" in last.lower()):
        return (f"Trivy-Server {cfg.trivy_server} nicht erreichbar – läuft der Container moni-trivy? "
                f"(Log prüfen, z. B. Rechte am Cache-Ordner){detail}")
    if "permission denied" in last.lower():
        return f"Trivy darf eine Datei im Moni-Container nicht lesen oder schreiben.{detail}"
    if "pkg-containers.githubusercontent.com" in last or "Forbidden" in last:
        return (f"Download der Image-Schichten blockiert – Moni muss die Registry und bei ghcr.io auch "
                f"pkg-containers.githubusercontent.com erreichen (Firewall/Proxy?).{detail}")
    return f"Trivy-Fehler{detail}"


# In Tests ersetzbar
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
