"""Demo-Datenbank für Screenshots und zum Ausprobieren – ohne echte Quellen.

    uv run python scripts/demo_data.py data/demo           # legt data/demo/moni.db an
    uv run python scripts/demo_data.py data/demo --serve   # und startet Moni darauf (ohne Login,
                                                           # ohne Scheduler) auf http://127.0.0.1:8765

Alle Systeme, Adressen, Tokens und CVE-Nummern sind erfunden (CVE-2026-9xxxx), damit
keine falschen Angaben zu echten Lücken entstehen.
"""

import hashlib
import sys
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import connections  # noqa: E402
from app.config import Config  # noqa: E402
from app.db import init_engine, session_factory  # noqa: E402
from app.models import (  # noqa: E402
    Container, ContainerCVE, CveInfo, DebianFix, FeedStatus, Host, HostCVE, HostPackage, KevEntry,
    NotificationLog, NotificationState, utcnow,
)
from app.settings import load_settings, save_settings  # noqa: E402

NOW = utcnow()


def _digest(*parts: str) -> str:
    """Stabiler, echt aussehender Demo-Digest."""
    return "sha256:" + hashlib.sha256("/".join(parts).encode()).hexdigest()


def ago(**kw):
    return NOW - timedelta(**kw)


CVES = {
    # cve: (cvss, epss, severity, description)
    "CVE-2026-91001": (9.8, 0.874, "CRITICAL", "Heap overflow in the TLS handshake allows remote code execution."),
    "CVE-2026-91002": (7.5, 0.412, "HIGH", "Crafted certificate causes a denial of service."),
    "CVE-2026-91003": (8.1, 0.093, "HIGH", "Use-after-free in the SSH client when reconnecting."),
    "CVE-2026-91004": (6.5, 0.012, "MEDIUM", "Information leak through timing differences."),
    "CVE-2026-91005": (9.1, 0.268, "CRITICAL", "Path traversal in the archive extractor."),
    "CVE-2026-91006": (7.8, 0.004, "HIGH", "Local privilege escalation via a race condition."),
    "CVE-2026-91007": (5.3, 0.002, "MEDIUM", "Out-of-bounds read in the image decoder."),
    "CVE-2026-91008": (8.8, 0.651, "HIGH", "Authentication bypass in the web API."),
    "CVE-2026-91009": (7.4, 0.031, "HIGH", "Request smuggling behind reverse proxies."),
    "CVE-2026-91010": (9.0, 0.147, "CRITICAL", "Deserialization of untrusted data in the job queue."),
}
KEV = {"CVE-2026-91001": ("Demo TLS Library Heap Overflow", True), "CVE-2026-91008": ("Demo Web API Auth Bypass", False)}


def host(session, name, kind, stage, os_pretty, codename, packages, cves, seen, **extra):
    h = Host(name=name, kind=kind, stage=stage, os_pretty=os_pretty, os_codename=codename, token_hash=f"demo-{name}",
             token_hint="mn_demo", last_seen_at=seen, moni_url="https://moni.example.org", agent_version="4",
             kernel=extra.pop("kernel", "6.12.57+deb13-amd64"), hostname=f"{name}.lan", **extra)
    for pkg_name, source, installed, candidate, origin in packages:
        h.packages.append(HostPackage(name=pkg_name, source=source, installed=installed, candidate=candidate,
                                      origin=origin, first_seen=ago(days=3), arch="amd64"))
    for cve, source, fixed, first in cves:
        h.cves.append(HostCVE(cve=cve, source=source, fixed_version=fixed, urgency="high", first_seen=first,
                              last_seen=NOW))
    session.add(h)
    session.flush()
    return h


def build(directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    db = directory / "moni.db"
    if db.exists():
        db.unlink()
    cfg = Config(_env_file=None, database_url=f"sqlite:///{db}", session_secret="demo")
    init_engine(cfg.database_url)
    with session_factory()() as s:
        for name, entries in (("debian-tracker", 412_884), ("debian-binaries", 61_203), ("cisa-kev", 1_486),
                              ("dockhand", 9), ("ha-advisories", 37), ("synology-rss", 128)):
            s.add(FeedStatus(name=name, entries=entries, checked_at=ago(minutes=20), updated_at=ago(hours=3)))
        for release in ("trixie", "bookworm"):
            s.add(DebianFix(source="demo", release=release, cve="CVE-2026-90000", fixed_version="1", urgency=""))
        for cve, (cvss, epss, sev, desc) in CVES.items():
            s.add(CveInfo(cve=cve, cvss=cvss, cvss_version="3.1", severity=sev, description=desc, epss=epss,
                          epss_percentile=min(0.999, 0.5 + epss / 2), nvd_status="Analyzed", nvd_checked_at=NOW,
                          epss_checked_at=NOW))
        for cve, (name, ransomware) in KEV.items():
            s.add(KevEntry(cve=cve, date_added="2026-11-18", name=name, ransomware=ransomware))

        vps = host(s, "vps-1", "agent", 1, "Debian GNU/Linux 13 (trixie)", "trixie", [
            ("libssl3t64", "openssl", "3.5.1-1+deb13u1", "3.5.1-1+deb13u2", "stable-security"),
            ("openssl", "openssl", "3.5.1-1+deb13u1", "3.5.1-1+deb13u2", "stable-security"),
            ("libssh-4", "libssh", "0.11.1-1", "0.11.1-1+deb13u1", "stable-security"),
            ("tzdata", "tzdata", "2026e-0+deb13u1", "2026f-0+deb13u1", "stable-updates"),
        ], [("CVE-2026-91001", "openssl", "3.5.1-1+deb13u2", ago(hours=5)),
            ("CVE-2026-91002", "openssl", "3.5.1-1+deb13u2", ago(hours=5)),
            ("CVE-2026-91003", "libssh", "0.11.1-1+deb13u1", ago(days=2))], ago(minutes=40),
            unattended={"installed": "1", "enabled": "1", "timer": "enabled", "last": str(int(ago(hours=20).timestamp()))})
        host(s, "adguard", "agent", 4, "Debian GNU/Linux 12 (bookworm)", "bookworm", [
            ("libarchive13", "libarchive", "3.6.2-1+deb12u2", "3.6.2-1+deb12u3", "stable-security"),
        ], [("CVE-2026-91005", "libarchive", "3.6.2-1+deb12u3", ago(days=1))], ago(hours=2),
            kernel="6.1.0-41-amd64", reboot_required=True, unattended={"installed": "0"})
        host(s, "jellyfin", "agent", 3, "Ubuntu 22.04.5 LTS", "jammy", [
            ("libssh-4", "libssh", "0.9.6-2ubuntu0.22.04.8", "0.9.6-2ubuntu0.22.04.9", "jammy-security"),
        ], [("CVE-2026-91006", "libssh", "0.9.6-2ubuntu0.22.04.9", ago(days=4))], ago(hours=1), kernel="6.8.12-4-pve")
        host(s, "pve", "proxmox", 4, "Proxmox VE 9.1", "trixie", [
            ("proxmox-kernel-6.14", "proxmox-kernel-6.14", "6.14.8-2", "6.14.11-1", "Proxmox"),
            ("libxml2", "libxml2", "2.12.7+dfsg-1", "2.12.7+dfsg-1+deb13u1", "Debian"),
        ], [("CVE-2026-91007", "libxml2", "2.12.7+dfsg-1+deb13u1", ago(days=6))], ago(hours=3), node="pve",
            kernel="6.14.8-2-pve", guests=[
                {"vmid": 100, "type": "vm", "name": "docker", "status": "running", "ostype": "l26"},
                {"vmid": 101, "type": "lxc", "name": "adguard", "status": "running", "ostype": "debian"},
                {"vmid": 102, "type": "lxc", "name": "jellyfin", "status": "running", "ostype": "ubuntu"},
                {"vmid": 103, "type": "vm", "name": "haos", "status": "running", "ostype": "l26"}])
        host(s, "homeassistant", "homeassistant", 2, "Home Assistant 2026.11.3", "", [
            ("Home Assistant Core", "core", "2026.11.2", "2026.11.3", "Home Assistant Core"),
        ], [], ago(hours=3), kernel="")
        host(s, "nas", "synology", 3, "DSM 7.3.1-86003", "", [], [], ago(hours=3), kernel="",
             installed_names=["dsm"], installed_versions={"dsm": "DSM 7.3.1-86003"})

        def container(name, image, stage, has_update, vulns, watch_all=False, scanned=ago(hours=2)):
            c = Container(env_id="1", env_name="docker", name=name, image=image, state="running", stage=stage,
                          stage_source="user", has_update=has_update, watch_all=watch_all, last_seen_at=NOW,
                          current_digest=_digest(name, "current"), digest_source="api", scanned_at=scanned,
                          new_digest=_digest(name, "new") if has_update else "",
                          update_seen_at=ago(hours=6) if has_update else None)
            for cve, pkg, status, sev in vulns:
                c.cves.append(ContainerCVE(cve=cve, pkg=pkg, status=status, severity=sev, cvss=CVES[cve][0],
                                           installed="1.2.3", fixed_version="1.2.4", title=CVES[cve][3],
                                           first_seen=ago(hours=6)))
            s.add(c)

        container("immich-server", "ghcr.io/immich-app/immich-server:release", 2, True,
                  [("CVE-2026-91008", "multer", "fixed", "HIGH"), ("CVE-2026-91010", "bull", "fixed", "CRITICAL"),
                   ("CVE-2026-91009", "undici", "open", "HIGH")])
        container("vaultwarden", "vaultwarden/server:latest", 1, True, [("CVE-2026-91004", "openssl", "fixed", "HIGH")])
        container("paperless", "ghcr.io/paperless-ngx/paperless-ngx:latest", 2, False,
                  [("CVE-2026-91002", "openssl", "open", "HIGH")])
        container("voya", "ghcr.io/rainerzufall00/voya:latest", 2, False,
                  [("CVE-2026-91009", "undici", "open", "HIGH")], watch_all=True)
        container("mealie", "ghcr.io/mealie-recipes/mealie:latest", 2, False, [])
        container("pangolin-newt", "fosrl/newt:latest", 4, False, [])
        container("postgres", "postgres:17", 4, True, [])

        for kind, prio, title, when in (
            ("kev", 5, "KEV: vps-1 – 1 exploited vulnerability with a fix", ago(hours=5)),
            ("image", 4, "immich-server: new image fixes 1 critical vulnerability", ago(hours=6)),
            ("high_risk", 4, "adguard: 1 critical vulnerability with a fix (tier 4)", ago(days=1)),
            ("report", 3, "Daily report 23.11.2026", ago(hours=14)),
            ("test", 3, "Moni: test push", ago(days=3)),
        ):
            s.add(NotificationLog(created_at=when, kind=kind, priority=prio, title=title, ok=True))
        s.add(NotificationState(subject=f"host:{vps.id}", item="CVE-2026-91001", level="kev", kev=True, epss=0.874,
                                stage=1, notified_at=ago(hours=5)))

        settings = load_settings(s)
        settings.ntfy.url, settings.ntfy.topic = "https://ntfy.example.org", "moni-demo"
        save_settings(s, settings)
        conn = connections.Connections()
        conn.proxmox.url, conn.proxmox.token = "https://192.168.33.10:8006", "moni@pve!moni=demo"
        conn.homeassistant.url, conn.homeassistant.token = "http://192.168.33.40:8123", "demo"
        conn.synology.url, conn.synology.user, conn.synology.password = "https://192.168.33.20:5001", "moni", "demo"
        conn.dockhand.url, conn.dockhand.token = "http://192.168.33.222:3000", "demo"
        conn.nvd_api_key = "demo"
        connections.save(s, cfg, conn)
        s.commit()
    return db


def serve(db: Path, port: int = 8765) -> None:
    import uvicorn

    from app import web
    from app.main import create_app
    from app.templating import local_dt

    # Ohne Scheduler gäbe es keinen nächsten Bericht – für die Demo einen festen Termin zeigen
    tomorrow = (NOW + timedelta(days=1)).replace(hour=6, minute=0, second=0, microsecond=0)
    web.next_report_text = lambda request: local_dt(tomorrow)

    cfg = Config(_env_file=None, database_url=f"sqlite:///{db}", session_secret="demo", auth_disabled=True,
                 base_url=f"http://127.0.0.1:{port}", scanner_url="")
    uvicorn.run(create_app(cfg, start_scheduler=False), host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    target = Path(sys.argv[1] if len(sys.argv) > 1 else "data/demo")
    path = build(target)
    print(f"Demo-Datenbank: {path}")
    if "--serve" in sys.argv:
        serve(path)
