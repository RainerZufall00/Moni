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
        yield None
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
        yield {**os.environ, "DOCKER_CONFIG": tmp}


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
        last = msg[-1] if msg else str(proc.returncode)
        upper = last.upper()
        if any(s in upper for s in ("DENIED", "UNAUTHORIZED", "AUTHENTICATION REQUIRED")):
            host = registry_host(ref)
            if host in cfg.registry_credentials():
                raise TrivyError(f"Die Registry {host} lehnt den hinterlegten Zugang ab ({ref}) – Token und "
                                 "Rechte unter Einrichtung → Private Registries prüfen.")
            raise TrivyError(f"Privates Image – für {host} ist kein Zugang hinterlegt ({ref}). "
                             "Unter Einrichtung → Private Registries eintragen.")
        if any(s in upper for s in ("MANIFEST_UNKNOWN", "NAME_UNKNOWN", "NOT FOUND")):
            raise TrivyError(f"Image nicht in der Registry gefunden ({ref}) – nur lokal gebaut? Trivy braucht das "
                             "Image in einer Registry, z. B. ghcr.io.")
        if "TOOMANYREQUESTS" in last.upper() or "RATE LIMIT" in last.upper():
            raise TrivyError(f"Docker-Hub-Limit erreicht – {ref} wird bei einer späteren Abfrage gescannt.")
        raise TrivyError(f"Trivy-Fehler bei {ref}: {last}"[:500])
    try:
        return json.loads(proc.stdout)
    except ValueError as exc:
        raise TrivyError(f"Trivy lieferte kein JSON für {ref}") from exc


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
