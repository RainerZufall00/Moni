"""Proxmox VE per API abfragen (nur lesend).

Benötigt einen API-Token mit ``Sys.Audit`` (Rolle PVEAuditor). Genutzt werden:

- ``GET /nodes``                       – Knoten des Clusters
- ``GET /nodes/{node}/version``        – PVE-Version → Debian-Release
- ``GET /nodes/{node}/status``         – laufender Kernel
- ``GET /nodes/{node}/apt/update``     – ausstehende Updates (von PVE täglich per pveupdate aktualisiert)
- ``GET /nodes/{node}/apt/versions``   – installierte Kernel → Reboot nötig?

Die API liefert nur Binärpakete; das Quellpaket für den Abgleich mit dem Debian
Security Tracker kommt aus den Debian-Paketindizes (siehe ``debian.refresh_binaries``).
Pakete mit Origin „Proxmox“ (Kernel, QEMU, pve-*) haben keinen Security-Feed.
"""

import logging
import re
import secrets
import ssl
from dataclasses import dataclass

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import debian
from app.config import Config
from app.hosts import Upgradable, hash_token, replace_packages
from app.models import DebianBinary, Host, utcnow
from app.i18n import _

log = logging.getLogger(__name__)

# In Tests ersetzbar
transport: httpx.BaseTransport | None = None

KERNEL_PKG = re.compile(r"^(?:proxmox|pve)-kernel-(\d[\w.+~-]*-pve)(?:-signed)?$")


class ProxmoxError(Exception):
    pass


def _verify(cfg: Config) -> ssl.SSLContext | bool:
    ca = cfg.proxmox_ca.get_secret_value()
    if ca:
        return ssl.create_default_context(cadata=ca)
    return cfg.proxmox_verify_tls


def client(cfg: Config, timeout: float = 30) -> httpx.Client:
    return httpx.Client(
        base_url=f"{cfg.proxmox_url.rstrip('/')}/api2/json",
        headers={"Authorization": f"PVEAPIToken={cfg.proxmox_token.get_secret_value()}"},
        verify=_verify(cfg),
        timeout=timeout,
        transport=transport,
    )


def _get(c: httpx.Client, path: str):
    try:
        resp = c.get(path)
    except httpx.ConnectError as exc:
        hint = (" – " + _("Zertifikat prüfen (MONI_PROXMOX_CA oder MONI_PROXMOX_VERIFY_TLS)")
                if "CERTIFICATE" in str(exc).upper() else "")
        raise ProxmoxError(_("Proxmox nicht erreichbar: {error}").format(error=exc) + hint) from exc
    except httpx.HTTPError as exc:
        raise ProxmoxError(_("Proxmox nicht erreichbar: {error}").format(error=exc)) from exc
    if resp.status_code in (401, 403):
        raise ProxmoxError(_("HTTP {code} bei {path}: Token ungültig oder ohne Sys.Audit").format(code=resp.status_code, path=path))
    if not resp.is_success:
        raise ProxmoxError(_("HTTP {code} bei {path}: {text}").format(code=resp.status_code, path=path, text=resp.text[:200]))
    return resp.json().get("data")


@dataclass
class NodeData:
    node: str
    version: str
    codename: str
    kernel: str
    reboot_required: bool
    reboot_pkgs: list[str]
    updates: list[dict]


def _kernel_key(release: str):
    """'6.14.8-2-pve' → vergleichbar über den Debian-Versionsvergleich."""
    return release.removesuffix("-pve")


def newest_installed_kernel(versions: list[dict]) -> tuple[str, str] | None:
    """(Kernel-Release, Paketname) des neuesten installierten Kernels."""
    best: tuple[str, str] | None = None
    for item in versions or []:
        m = KERNEL_PKG.match(item.get("Package", ""))
        if not m or item.get("CurrentState") != "Installed":
            continue
        rel = m.group(1)
        if best is None or debian.vercmp(_kernel_key(rel), _kernel_key(best[0])) > 0:
            best = (rel, item["Package"])
    return best


def fetch_node(c: httpx.Client, node: str) -> NodeData:
    version = _get(c, f"/nodes/{node}/version") or {}
    status = _get(c, f"/nodes/{node}/status") or {}
    updates = _get(c, f"/nodes/{node}/apt/update") or []
    versions = _get(c, f"/nodes/{node}/apt/versions") or []

    pve_version = str(version.get("version") or version.get("release") or "")
    codename = debian.PVE_RELEASES.get(pve_version.split(".", 1)[0], "")

    running = ""
    for item in versions:
        if item.get("RunningKernel"):
            running = item["RunningKernel"]
    current = status.get("current-kernel") or {}
    running = running or current.get("release", "")
    if not running and status.get("kversion"):  # "Linux 6.14.8-2-pve #1 SMP …"
        parts = status["kversion"].split()
        running = parts[1] if len(parts) > 1 else ""

    newest = newest_installed_kernel(versions)
    reboot = bool(newest and running and newest[0] != running)
    return NodeData(node=node, version=pve_version, codename=codename, kernel=running,
                    reboot_required=reboot, reboot_pkgs=[newest[1]] if reboot and newest else [],
                    updates=updates)


def fetch_guests(c: httpx.Client, node: str) -> list[dict]:
    """VMs und LXCs des Knotens (ohne Vorlagen). PVEAuditor enthält VM.Audit."""
    guests = []
    for kind in ("qemu", "lxc"):
        try:
            items = _get(c, f"/nodes/{node}/{kind}") or []
        except ProxmoxError as exc:
            log.info("Proxmox %s: %s-Liste nicht lesbar (%s)", node, kind, exc)
            continue
        for g in items:
            if g.get("template") in (1, "1") or g.get("vmid") is None:
                continue
            ostype = ""
            try:
                ostype = str((_get(c, f"/nodes/{node}/{kind}/{g['vmid']}/config") or {}).get("ostype") or "")
            except ProxmoxError:
                pass
            guests.append({"vmid": int(g["vmid"]), "type": "vm" if kind == "qemu" else "lxc",
                           "name": str(g.get("name") or f"{kind}-{g['vmid']}")[:64],
                           "status": str(g.get("status") or "")[:16], "ostype": ostype[:16]})
    return sorted(guests, key=lambda g: g["vmid"])


def _host_for_node(session: Session, node: str) -> Host:
    host = session.scalar(select(Host).where(Host.kind == "proxmox", Host.node == node))
    if host is not None:
        return host
    name = node
    if session.scalar(select(Host).where(Host.name == name)) is not None:
        name = f"{node}-pve"
    host = Host(name=name, kind="proxmox", node=node, stage=4, moni_url="",
                token_hash=hash_token(secrets.token_hex(32)), token_hint="")  # kein Push-Token
    session.add(host)
    session.flush()
    log.info("Proxmox-Knoten %s als Host angelegt", node)
    return host


def apply_node(session: Session, host: Host, data: NodeData) -> int:
    now = utcnow()
    if data.codename and not session.scalar(
        select(DebianBinary.binary).where(DebianBinary.release == data.codename).limit(1)
    ):
        debian.refresh_binaries(session, {data.codename})

    debian_pkgs = [u["Package"] for u in data.updates if str(u.get("Origin", "")).lower() == "debian"]
    sources = debian.source_for(session, data.codename, debian_pkgs)
    items = [
        Upgradable(
            name=u["Package"],
            origin=str(u.get("Origin") or "unknown"),
            candidate=str(u.get("Version") or ""),
            arch=str(u.get("Arch") or ""),
            installed=str(u.get("OldVersion") or ""),  # leer = neues Paket (z. B. neuer Kernel)
            source=sources.get(u["Package"], u["Package"]),
        )
        for u in data.updates if u.get("Package")
    ]

    host.last_seen_at = now
    host.stale_notified_at = None
    host.poll_error = None
    host.hostname = data.node
    host.os_pretty = f"Proxmox VE {data.version}".strip()
    host.os_codename = data.codename
    host.debian_version = ""
    host.kernel = data.kernel
    host.reboot_required = data.reboot_required
    host.reboot_pkgs = data.reboot_pkgs
    replace_packages(host, items, now)
    session.flush()
    open_cves = debian.update_host_cves(session, host, now)
    session.commit()
    return open_cves


def poll(session: Session, cfg: Config) -> list[str]:
    """Alle Knoten abfragen. Gibt Fehlermeldungen zurück (leer = alles gut)."""
    if not cfg.proxmox_configured:
        return [_("Proxmox ist nicht konfiguriert")]
    errors: list[str] = []
    try:
        with client(cfg) as c:
            nodes = _get(c, "/nodes") or []
            for entry in nodes:
                node = entry.get("node")
                if not node:
                    continue
                host = _host_for_node(session, node)
                if entry.get("status") not in (None, "online"):
                    host.poll_error = _("Knoten ist {status}").format(status=entry.get("status"))
                    session.commit()
                    errors.append(f"{node}: {host.poll_error}")
                    continue
                try:
                    data = fetch_node(c, node)
                    count = apply_node(session, host, data)
                    host.guests = fetch_guests(c, node)
                    session.commit()
                    log.info("Proxmox %s: %d Updates, %d CVEs", node, len(data.updates), count)
                except ProxmoxError as exc:
                    session.rollback()
                    host = _host_for_node(session, node)
                    host.poll_error = str(exc)[:500]
                    session.commit()
                    errors.append(f"{node}: {exc}")
    except ProxmoxError as exc:
        session.rollback()
        for host in session.scalars(select(Host).where(Host.kind == "proxmox")):
            host.poll_error = str(exc)[:500]
        session.commit()
        errors.append(str(exc))
    for err in errors:
        log.warning("Proxmox: %s", err)
    return errors
