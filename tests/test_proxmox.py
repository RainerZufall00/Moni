import io
import lzma
import sqlite3

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app import debian, proxmox
from app.db import init_engine, session_factory
from app.main import create_app
from app.models import Host
from tests.test_debian import tracker_bytes

# Antworten wie von PVE 9 (Felder laut PVE/API2/APT.pm bzw. Nodes.pm)
NODES = [{"node": "pve", "status": "online", "type": "node"}]
QEMU = [{"vmid": 100, "name": "haos", "status": "running", "_os": "l26"},
        {"vmid": 101, "name": "docker-vm", "status": "running", "_os": "l26"},
        {"vmid": 900, "name": "debian-template", "status": "stopped", "template": 1, "_os": "l26"}]
LXC = [{"vmid": 200, "name": "pihole", "status": "running", "_os": "debian"},
       {"vmid": 201, "name": "jellyfin", "status": "running", "_os": "ubuntu"}]
VERSION = {"version": "9.1.1", "release": "9.1", "repoid": "abcdef12"}
STATUS = {"kversion": "Linux 6.14.8-2-pve #1 SMP PREEMPT_DYNAMIC PMX 6.14.8-2 (2025-07-22T10:04Z)",
          "current-kernel": {"release": "6.14.8-2-pve", "sysname": "Linux"},
          "pveversion": "pve-manager/9.1.1/abcdef12"}
UPDATES = [
    {"Package": "libssl3t64", "Title": "Secure Sockets Layer toolkit", "Origin": "Debian", "Arch": "amd64",
     "OldVersion": "3.5.1-1", "Version": "3.5.1-1+deb13u1", "Priority": "optional", "Section": "libs"},
    {"Package": "openssl", "Title": "Secure Sockets Layer toolkit", "Origin": "Debian", "Arch": "amd64",
     "OldVersion": "3.5.1-1", "Version": "3.5.1-1+deb13u1", "Priority": "optional", "Section": "utils"},
    {"Package": "pve-qemu-kvm", "Title": "Full virtualization on x86 hardware", "Origin": "Proxmox", "Arch": "amd64",
     "OldVersion": "10.0.2-4", "Version": "10.1.2-1", "Priority": "optional", "Section": "admin"},
    {"Package": "proxmox-kernel-6.14.11-1-pve-signed", "Title": "Proxmox Kernel Image (signed)",
     "Origin": "Proxmox", "Arch": "amd64", "Version": "6.14.11-1", "Priority": "optional", "Section": "kernel"},
]
VERSIONS = [
    {"Package": "proxmox-ve", "CurrentState": "Installed", "Version": "9.1.0", "RunningKernel": "6.14.8-2-pve"},
    {"Package": "pve-manager", "CurrentState": "Installed", "Version": "9.1.1", "ManagerVersion": "9.1.1"},
    {"Package": "proxmox-kernel-6.14.8-2-pve-signed", "CurrentState": "Installed", "Version": "6.14.8-2"},
    {"Package": "proxmox-kernel-6.14.10-1-pve-signed", "CurrentState": "Installed", "Version": "6.14.10-1"},
    {"Package": "proxmox-kernel-6.8.12-9-pve-signed", "CurrentState": "Installed", "Version": "6.8.12-9"},
]

PACKAGES_INDEX = """Package: libssl3t64
Source: openssl
Version: 3.5.1-1

Package: openssl
Version: 3.5.1-1

Package: libc6
Source: glibc (2.41-12)
Version: 2.41-12
"""


class FakePve:
    def __init__(self, fail_status: int | None = None):
        self.calls: list[httpx.Request] = []
        self.fail_status = fail_status

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        if self.fail_status:
            return httpx.Response(self.fail_status, json={"data": None})
        path = request.url.path.removeprefix("/api2/json")
        data = {
            "/nodes": NODES,
            "/nodes/pve/version": VERSION,
            "/nodes/pve/status": STATUS,
            "/nodes/pve/apt/update": UPDATES,
            "/nodes/pve/apt/versions": VERSIONS,
            "/nodes/pve/qemu": QEMU,
            "/nodes/pve/lxc": LXC,
            **{f"/nodes/pve/{k}/{g['vmid']}/config": {"ostype": g["_os"]} for k, lst in (("qemu", QEMU), ("lxc", LXC))
               for g in lst},
        }.get(path)
        return httpx.Response(200, json={"data": data}) if data is not None else httpx.Response(404)


def mirror(request: httpx.Request) -> httpx.Response:
    if request.url.path.endswith("/trixie/main/binary-amd64/Packages.xz"):
        return httpx.Response(200, content=lzma.compress(PACKAGES_INDEX.encode()))
    return httpx.Response(404)


@pytest.fixture
def pve_cfg(cfg):
    cfg.proxmox_url = "https://192.168.33.10:8006"
    cfg.proxmox_token = SecretStr("moni@pve!moni=00000000-1111-2222-3333-444444444444")
    return cfg


@pytest.fixture
def pve_client(pve_cfg):
    fake = FakePve()
    proxmox.transport = httpx.MockTransport(fake)
    debian.transport = httpx.MockTransport(mirror)
    app = create_app(pve_cfg, start_scheduler=False)
    with TestClient(app) as c:
        with session_factory()() as s:
            debian.import_tracker(s, io.BytesIO(tracker_bytes()))
            debian.feed_status(s).entries = 5
            s.commit()
        c.fake = fake
        yield c
    proxmox.transport = None
    debian.transport = None


def test_parse_packages_index():
    assert debian.parse_packages_index(PACKAGES_INDEX.splitlines()) == {"libssl3t64": "openssl", "libc6": "glibc"}


def test_newest_installed_kernel():
    assert proxmox.newest_installed_kernel(VERSIONS) == ("6.14.10-1-pve", "proxmox-kernel-6.14.10-1-pve-signed")


def test_poll_creates_node_and_computes_cves(pve_client, pve_cfg):
    with session_factory()() as s:
        assert proxmox.poll(s, pve_cfg) == []
        host = s.query(Host).filter_by(kind="proxmox").one()
        assert host.name == "pve" and host.stage == 4
        assert host.os_pretty == "Proxmox VE 9.1.1" and host.os_codename == "trixie"
        assert host.kernel == "6.14.8-2-pve"
        assert host.reboot_required and host.reboot_pkgs == ["proxmox-kernel-6.14.10-1-pve-signed"]
        sources = {p.name: (p.source, p.tracked) for p in host.packages}
        assert sources["libssl3t64"] == ("openssl", True)  # über den Paketindex
        assert sources["pve-qemu-kvm"] == ("pve-qemu-kvm", False)
        kernel = next(p for p in host.packages if p.name.startswith("proxmox-kernel"))
        assert kernel.installed == ""  # neues Paket
        assert [(c.cve, c.source) for c in host.cves] == [("CVE-2026-0001", "openssl")]

    auth = pve_client.fake.calls[0].headers["authorization"]
    assert auth == "PVEAPIToken=moni@pve!moni=00000000-1111-2222-3333-444444444444"
    assert all(r.method == "GET" for r in pve_client.fake.calls)  # nur lesend

    # zweite Abfrage legt keinen zweiten Host an
    with session_factory()() as s:
        proxmox.poll(s, pve_cfg)
        assert s.query(Host).filter_by(kind="proxmox").count() == 1


def test_poll_error_is_shown(pve_client, pve_cfg):
    with session_factory()() as s:
        proxmox.poll(s, pve_cfg)
    proxmox.transport = httpx.MockTransport(FakePve(fail_status=401))
    with session_factory()() as s:
        errors = proxmox.poll(s, pve_cfg)
        assert "Sys.Audit" in errors[0]
        host_id = s.query(Host).filter_by(kind="proxmox").one().id
    page = pve_client.get(f"/systeme/{host_id}").text
    assert "Letzte Abfrage fehlgeschlagen" in page and "Sys.Audit" in page
    assert "Fehler" in pve_client.get("/systeme").text


def test_ui_poll_and_detail(pve_client):
    r = pve_client.post("/systeme/proxmox")
    assert "Abfrage erfolgreich" in r.text
    systems = pve_client.get("/systeme").text
    assert "Proxmox VE 9.1.1" in systems and ">API<" in systems
    with session_factory()() as s:
        host_id = s.query(Host).filter_by(kind="proxmox").one().id
    page = pve_client.get(f"/systeme/{host_id}").text
    assert "Proxmox-API" in page and "MONI_TOKEN" not in page and "Neuen Token" not in page
    assert "kein Feed" in page and "Reboot nötig" in page and "CVE-2026-0001" in page
    assert 'name="moni_url"' not in page  # keine Push-Einstellungen
    assert pve_client.post(f"/systeme/{host_id}/token").status_code == 400

    r = pve_client.post(f"/systeme/{host_id}", data={"name": "proxmox", "stage": "3"})
    assert "Gespeichert" in r.text
    api = pve_client.get(f"/api/v1/hosts/{host_id}").json()
    assert api["name"] == "proxmox" and api["stage"] == 3


def test_not_configured_card(client):
    page = client.get("/systeme").text
    assert "Nicht eingerichtet" in page and 'href="/einrichtung/proxmox"' in page


def test_report_mentions_proxmox_packages(pve_client, pve_cfg, ntfy_calls, full_report):
    import json

    with session_factory()() as s:
        proxmox.poll(s, pve_cfg)
    pve_client.post("/einstellungen/bericht-senden")
    msg = json.loads(ntfy_calls[-1].content)["message"]
    assert "pve: 2 Proxmox-Pakete ohne Security-Feed (inkl. Kernel)" in msg
    assert "**pve** (Stufe 4): 1 CVEs" in msg


def test_additive_migration(tmp_path):
    db = tmp_path / "old.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE hosts (id INTEGER PRIMARY KEY, name VARCHAR(64), stage INTEGER)")
    con.execute("INSERT INTO hosts (name, stage) VALUES ('alt', 2)")
    con.commit()
    con.close()
    init_engine(f"sqlite:///{db}")
    con = sqlite3.connect(db)
    cols = {r[1] for r in con.execute("PRAGMA table_info(hosts)")}
    assert {"kind", "node", "poll_error", "reboot_pkgs"} <= cols
    assert con.execute("SELECT kind, node FROM hosts").fetchone() == ("agent", "")


def test_guests_listed_and_matched(pve_cfg, client):
    from app import debian, guests
    from app.models import Host

    proxmox.transport = httpx.MockTransport(FakePve())
    debian.transport = httpx.MockTransport(mirror)
    try:
        with session_factory()() as s:
            proxmox.poll(s, pve_cfg)
            pve = s.query(Host).filter_by(kind="proxmox").one()
            assert [g["vmid"] for g in pve.guests] == [100, 101, 200, 201]  # Vorlage ausgelassen
            pve_id = pve.id
            # Docker-VM ist als Debian-Host per Push-Script eingetragen, HA als HAOS-VM
            s.add(Host(name="docker-vm", kind="agent", stage=4, moni_url="", token_hash="x", token_hint=""))
            s.add(Host(name="homeassistant", kind="homeassistant", stage=3, moni_url="", token_hash="y", token_hint=""))
            s.commit()
            rows = {r.name: r for r in guests.coverage(s, pve)}
            assert rows["docker-vm"].state == "auto" and rows["haos"].state == "auto"
            assert rows["pihole"].state == "missing" and rows["pihole"].agent_possible
            assert rows["jellyfin"].os == "Ubuntu" and not rows["jellyfin"].agent_possible
    finally:
        proxmox.transport = None
        debian.transport = None

    page = client.get("/systeme").text
    assert "2 Proxmox-Gäste werden nicht überwacht" in page
    detail = client.get(f"/systeme/{pve_id}").text
    assert 'href="/systeme/neu?name=pihole"' in detail and "Push-Script nur für Debian" in detail
    r = client.post(f"/systeme/{pve_id}/gast", data={"key": "pve/201", "system": "ignore"})
    assert "bewusst nicht überwacht" in r.text
    assert "1 Proxmox-Gast wird nicht überwacht" in client.get("/systeme").text
    assert 'value="pihole"' in client.get("/systeme/neu?name=pihole").text
    assert client.post(f"/systeme/{pve_id}/gast", data={"key": "pve/999", "system": "ignore"}).status_code == 400
