import hashlib
import io
import re
import shutil
import subprocess
from datetime import timedelta

import pytest

from app import debian
from app.db import session_factory
from app.hosts import build_report, is_stale, parse_apt_upgradable, parse_dpkg_sources, parse_os_release
from app.models import Host, utcnow
from tests.test_debian import tracker_bytes

OS_RELEASE = '''PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
NAME="Debian GNU/Linux"
VERSION_ID="13"
VERSION="13 (trixie)"
VERSION_CODENAME=trixie
DEBIAN_VERSION_FULL=13.2
ID=debian
'''

APT = """Listing...
libssl3t64/stable-security 3.5.1-1+deb13u1 amd64 [upgradable from: 3.5.1-1]
openssl/stable-security 3.5.1-1+deb13u1 amd64 [upgradable from: 3.5.1-1]
libc6/stable,now 2.41-12 amd64 [upgradable from: 2.41-11]
tzdata/stable-updates 2025b-4+deb13u1 all [upgradable from: 2025b-4]
"""

DPKG = "libssl3t64:amd64\topenssl\t3.5.1-1\nopenssl\topenssl\t3.5.1-1\nlibc6:amd64\tglibc\t2.41-11\ntzdata\t\t2025b-4\n"


def test_parsers():
    osr = parse_os_release(OS_RELEASE)
    assert osr["VERSION_CODENAME"] == "trixie" and osr["PRETTY_NAME"] == "Debian GNU/Linux 13 (trixie)"
    pkgs = parse_apt_upgradable(APT)
    assert [(p.name, p.origin, p.installed, p.candidate, p.arch) for p in pkgs][2] == (
        "libc6", "stable,now", "2.41-11", "2.41-12", "amd64")
    assert len(pkgs) == 4
    assert parse_dpkg_sources(DPKG) == {"libssl3t64": "openssl", "openssl": "openssl",
                                        "libc6": "glibc", "tzdata": "tzdata"}
    report = build_report(hostname="vps-1.example\n", kernel="6.12.57+deb13-amd64\n", agent_version="1",
                          os_release=OS_RELEASE, debian_version="13.2\n", reboot_required="1",
                          reboot_pkgs="linux-image-amd64\nlinux-image-amd64\n", upgradable=APT, dpkg=DPKG)
    assert report.codename == "trixie" and report.reboot_required
    assert report.reboot_pkgs == ["linux-image-amd64"]
    assert {p.name: p.source for p in report.packages}["libc6"] == "glibc"


def test_testing_codename_from_debian_version():
    report = build_report(hostname="", kernel="", agent_version="", os_release="ID=debian\n",
                          debian_version="forky/sid\n", reboot_required="0", reboot_pkgs="", upgradable="", dpkg="")
    assert report.codename == "forky"


def pbs_report(**overrides):
    data = dict(hostname="pbs", kernel="6.17.2-1-pve\n", agent_version="6", os_release=OS_RELEASE,
                debian_version="13.2", reboot_required="0", reboot_pkgs="", dpkg="",
                upgradable="Listing...\n"
                           "proxmox-backup-server/stable 4.1.0-1 amd64 [upgradable from: 4.0.1-1]\n"
                           "libfoo/stable 2.0+pmx1 amd64 [upgradable from: 1.0]\n"
                           "openssl/stable-security 3.5.1-1+deb13u1 amd64 [upgradable from: 3.5.1-1]\n",
                simulation="Inst proxmox-backup-server [4.0.1-1] (4.1.0-1 Proxmox Debian Repository:stable [amd64])\n"
                           "Inst libfoo:amd64 [1.0] (2.0+pmx1 Proxmox:stable [amd64]) []\n"
                           "Inst openssl [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])\n")
    return build_report(**{**data, **overrides})


def test_proxmox_packages_are_recognised():
    assert {p.name: p.origin for p in pbs_report().packages} == {
        "proxmox-backup-server": "Proxmox", "libfoo": "Proxmox", "openssl": "stable-security"}
    old_agent = pbs_report(simulation="")
    assert {p.origin for p in old_agent.packages} == {"stable", "stable-security"}


def test_reboot_from_newest_proxmox_kernel():
    kernels = "proxmox-kernel-6.17\nproxmox-kernel-6.17.2-1-pve-signed\n"
    assert not pbs_report().reboot_required  # kein Proxmox-Kernel installiert oder Container
    assert not pbs_report(kernels=kernels).reboot_required
    report = pbs_report(kernels=kernels + "proxmox-kernel-6.17.10-1-pve-signed\n")
    assert report.reboot_required and report.reboot_pkgs == ["proxmox-kernel-6.17.10-1-pve-signed"]


def create_host(client, name="vps-1", stage="1", url="http://192.168.1.50:8000"):
    r = client.post("/systeme/neu", data={"name": name, "stage": stage, "interval": "6", "moni_url": url})
    assert r.status_code == 200, r.text
    m = re.search(r"MONI_TOKEN=(mn_[A-Za-z0-9_-]+)", r.text)
    assert m, "Install-Befehl mit Token fehlt"
    host_id = int(re.search(r'hx-get="/systeme/(\d+)/erstmeldung"', r.text).group(1))
    return host_id, m.group(1), r


def ingest(client, token, **overrides):
    data = {"agent_version": "1", "hostname": "vps-1", "kernel": "6.12.57+deb13-amd64", "os_release": OS_RELEASE,
            "debian_version": "13.2", "reboot_required": "0", "reboot_pkgs": "", "upgradable": APT, "dpkg": DPKG}
    data.update(overrides)
    files = {k: (None, v) for k, v in data.items()}  # multipart wie curl -F
    return client.post("/api/v1/ingest", files=files, headers={"Authorization": f"Bearer {token}"})


@pytest.fixture
def tracker_loaded(client):
    with session_factory()() as s:
        debian.import_tracker(s, io.BytesIO(tracker_bytes()))
        debian.feed_status(s).entries = 5
        s.commit()


def test_create_host_shows_install_command_once(client):
    host_id, token, r = create_host(client)
    assert r.headers["hx-push-url"] == f"/systeme/{host_id}"
    import html
    text = html.unescape(r.text)
    assert "curl -fsSL 'http://192.168.1.50:8000/agent/install.sh?interval=6' -o \"$f\"" in text
    assert "sudo MONI_URL='http://192.168.1.50:8000' MONI_TOKEN=" in text
    # Prüfsumme im Befehl = Prüfsumme des ausgelieferten Scripts
    digest = re.search(r'echo "([0-9a-f]{64})  \$f" \| sha256sum -c --quiet', text).group(1)
    served = client.get("/agent/install.sh?interval=6").content
    assert hashlib.sha256(served).hexdigest() == digest
    assert "unverschlüsselt" in text  # Hinweis bei http://
    detail = client.get(f"/systeme/{host_id}").text
    assert token not in detail and token[:7] in detail
    with session_factory()() as s:
        assert s.get(Host, host_id).token_hash != token  # nur Hash gespeichert


def test_create_host_validation(client):
    r = client.post("/systeme/neu", data={"name": "bad name!", "stage": "1", "interval": "0", "moni_url": "ftp://x"})
    assert "Buchstaben, Ziffern" in r.text and "1 bis 48" in r.text and "z. B. https://" in r.text
    create_host(client)
    r = client.post("/systeme/neu", data={"name": "vps-1", "stage": "1", "interval": "6",
                                           "moni_url": "http://moni.lan:8000"})
    assert "gibt es schon" in r.text


def test_ingest_end_to_end(client, tracker_loaded):
    host_id, token, _ = create_host(client)
    r = ingest(client, token)
    assert r.status_code == 200, r.text
    assert r.json() == {"host": "vps-1", "packages": 4, "security_cves": 2}

    api = client.get(f"/api/v1/hosts/{host_id}").json()
    assert api["os_codename"] == "trixie" and api["updates"] == 4
    assert {c["cve"] for c in api["cves"]} == {"CVE-2026-0001", "CVE-2026-0100"}

    page = client.get(f"/systeme/{host_id}").text
    assert "CVE-2026-0001" in page and "Debian GNU/Linux 13 (trixie)" in page
    dash = client.get("/").text
    assert "CVE-2026-0001" in dash and "vps-1" in dash
    assert "vps-1" in client.get("/systeme").text

    # Updates eingespielt: leere Liste → CVEs erledigt
    r = ingest(client, token, upgradable="Listing...\n", dpkg="")
    assert r.json()["security_cves"] == 0
    assert "Alles aktuell" in client.get(f"/systeme/{host_id}").text


def test_ingest_rejects_bad_tokens(client):
    _, token, _ = create_host(client)
    assert ingest(client, "mn_falsch").status_code == 401
    assert ingest(client, token[3:]).status_code == 401
    assert client.post("/api/v1/ingest", files={"hostname": (None, "x")}).status_code == 401


def _chunked_upload(megabytes: int):
    """Multipart-Body ohne Content-Length (Transfer-Encoding: chunked)."""
    yield b'--b\r\nContent-Disposition: form-data; name="dpkg"; filename="x"\r\n\r\n'
    for _ in range(megabytes):
        yield b"A" * 1024 * 1024
    yield b"\r\n--b--\r\n"


def test_ingest_guard_rejects_before_reading_body(client, monkeypatch):
    import starlette.formparsers as fp

    parsed = []
    original = fp.MultiPartParser.parse

    async def spy(self):
        parsed.append(1)
        return await original(self)

    monkeypatch.setattr(fp.MultiPartParser, "parse", spy)
    ctype = {"content-type": "multipart/form-data; boundary=b"}
    # Ohne bzw. mit falschem Token: abgewiesen, ohne dass der Body geparst wird
    assert client.post("/api/v1/ingest", content=_chunked_upload(20), headers=ctype).status_code == 401
    assert client.post("/api/v1/ingest", content=_chunked_upload(20),
                       headers={**ctype, "Authorization": "Bearer mn_falsch"}).status_code == 401
    assert not parsed
    # Gültiger Token, aber zu groß – auch ohne Content-Length (chunked)
    _, token, _ = create_host(client)
    r = client.post("/api/v1/ingest", content=_chunked_upload(6), headers={**ctype, "Authorization": f"Bearer {token}"})
    assert r.status_code == 413 and not parsed
    r = client.post("/api/v1/ingest", content=b"x" * 10, headers={**ctype, "Authorization": f"Bearer {token}",
                                                                   "content-length": str(6 * 1024 * 1024)})
    assert r.status_code == 413
    # Normale Meldung geht weiter durch
    assert ingest(client, token).status_code == 200 and parsed


def test_ingest_without_session_even_when_login_enabled(cfg, tracker_loaded):
    """Der Agent hat keine OIDC-Sitzung – der Host-Token muss reichen."""
    from fastapi.testclient import TestClient

    from app.hosts import set_token
    from app.main import create_app

    with session_factory()() as s:
        host = Host(name="lxc-1", moni_url="http://x", token_hash="", token_hint="")
        token = set_token(host)
        s.add(host)
        s.commit()
    cfg.auth_disabled = False
    cfg.oidc_issuer, cfg.oidc_client_id = "https://id.example.org", "moni"
    with TestClient(create_app(cfg, start_scheduler=False)) as c:
        assert ingest(c, token).status_code == 200
        assert c.get("/systeme", follow_redirects=False).status_code == 303


def test_rotate_token_invalidates_old(client):
    host_id, old, _ = create_host(client)
    r = client.post(f"/systeme/{host_id}/token")
    new = re.search(r"MONI_TOKEN=(mn_[A-Za-z0-9_-]+)", r.text).group(1)
    assert new != old
    assert ingest(client, old).status_code == 401
    assert ingest(client, new).status_code == 200


def test_update_and_delete_host(client):
    host_id, _, _ = create_host(client)
    r = client.post(f"/systeme/{host_id}", data={"name": "vps-eins", "stage": "2", "interval": "12",
                                                 "moni_url": "http://10.0.0.5:8000"})
    assert "Gespeichert" in r.text
    api = client.get(f"/api/v1/hosts/{host_id}").json()
    assert api["name"] == "vps-eins" and api["stage"] == 2
    r = client.post(f"/systeme/{host_id}/loeschen")
    assert r.headers["hx-redirect"] == "/systeme"
    assert client.get(f"/systeme/{host_id}").status_code == 404


def test_stale_detection():
    host = Host(name="x", interval_hours=None, last_seen_at=utcnow() - timedelta(hours=13))
    assert is_stale(host, default_hours=6, factor=2.0)
    assert not is_stale(host, default_hours=12, factor=2.0)
    host.last_seen_at = None
    assert not is_stale(host, default_hours=6, factor=2.0)


def test_report_lists_security_updates(client, tracker_loaded, ntfy_calls, full_report):
    import json

    _, token, _ = create_host(client)
    ingest(client, token, reboot_required="1")
    client.post("/einstellungen/bericht-senden")
    msg = json.loads(ntfy_calls[-1].content)["message"]
    assert "**vps-1** (Stufe 1): 2 CVEs" in msg and "openssl (1, hoch)" in msg
    assert "Reboot nötig" in msg


def test_install_script_rendering_and_syntax(client, tmp_path):
    r = client.get("/agent/install.sh?interval=12")
    assert r.status_code == 200
    script = r.text
    assert "__" not in script.replace("__name__", "")  # alle Platzhalter ersetzt
    assert 'MONI_URL="${MONI_URL:-}"' in script  # Adresse kommt aus dem Befehl, nicht aus der Anfrage
    assert 'MONI_INTERVAL="${MONI_INTERVAL:-12}"' in script
    assert "AGENT_VERSION=6" in script
    assert "99moni-agent" in script and "DPkg::Post-Invoke" in script  # apt-Hook: Meldung nach Updates
    assert client.get("/agent/install.sh?interval=12", headers={"host": "evil.example"}).text == script
    path = tmp_path / "install.sh"
    path.write_text(script)
    for shell in ("sh", "bash", "dash"):
        if shutil.which(shell):
            subprocess.run([shell, "-n", str(path)], check=True)
    if shutil.which("shellcheck"):
        subprocess.run(["shellcheck", "-s", "sh", str(path)], check=True)


def test_setup_wizard_waits_for_first_report(client):
    host_id, token, r = create_host(client)
    assert "Push-Script installieren" in r.text and r.headers["hx-push-url"] == f"/systeme/{host_id}"
    assert "/healthz" in r.text  # Erreichbarkeitstest für den Host
    waiting = client.get(f"/systeme/{host_id}/erstmeldung").text
    assert "Warte auf die erste Meldung" in waiting and 'hx-trigger="every 3s"' in waiting
    ingest(client, token)
    done = client.get(f"/systeme/{host_id}/erstmeldung").text
    assert "vps-1 hat sich gemeldet" in done and "hx-trigger" not in done


def test_unattended_upgrades_reported_and_shown(client):
    from datetime import timedelta

    from app.hosts import auto_updates
    from app.models import utcnow

    host_id, token, _ = create_host(client)
    assert ingest(client, token, agent_version="1").status_code == 200  # alter Agent ohne Feld
    page = client.get(f"/systeme/{host_id}").text
    assert "Agent auf diesem Host ist zu alt" in page and "/agent/moni-agent.sh&#39; -o" in page
    assert "sha256sum -c --quiet" in page and "| sudo tee" not in page

    ingest(client, token, agent_version="2", unattended="installed=0")
    page = client.get(f"/systeme/{host_id}").text
    assert "nicht installiert" in page and "dpkg-reconfigure -f noninteractive unattended-upgrades" in page
    assert ">aus</a>" in client.get("/systeme").text

    now = utcnow()
    ingest(client, token, agent_version="2", unattended=f"installed=1 enabled=1 timer=enabled last={int(now.timestamp())}")
    assert "● aktiv" in client.get("/systeme").text
    with session_factory()() as s:
        host = s.get(Host, host_id)
        assert auto_updates(host).state == "ok"
        assert auto_updates(host, now + timedelta(days=4)).state == "stale"
        host.unattended = {"installed": "1", "enabled": "0", "timer": "enabled", "last": ""}
        assert auto_updates(host).state == "off"


def test_agent_update_requires_matching_checksum(tmp_path):
    """moni-agent update installiert nur, wenn die Prüfsumme aus der Oberfläche passt."""
    import http.server
    import threading

    from app.ingest import agent_source, agent_update_command, sha256

    assert agent_update_command("http://moni.lan:8000", "3") == f"sudo moni-agent update {sha256(agent_source())}"
    old = agent_update_command("http://moni.lan:8000", "2")
    assert sha256(agent_source()) in old and "sha256sum -c" in old and "| sudo tee" not in old

    served = tmp_path / "www" / "agent"
    served.mkdir(parents=True)
    (served / "moni-agent.sh").write_text("#!/bin/sh\n# moni-agent – manipuliert\necho boese\n")
    conf = tmp_path / "moni-agent.conf"
    target = tmp_path / "installed"
    handler = lambda *a, **k: http.server.SimpleHTTPRequestHandler(*a, directory=str(tmp_path / "www"), **k)  # noqa: E731
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        conf.write_text(f"MONI_URL='http://127.0.0.1:{server.server_port}'\nMONI_TOKEN='mn_x'\n")
        agent = tmp_path / "agent.sh"
        agent.write_text(agent_source().replace("CONF=/etc/moni-agent.conf", f"CONF={conf}")
                         .replace("/usr/local/sbin/moni-agent", str(target)))
        for args, expect in ((["update"], "Aufruf: moni-agent update <sha256>"),
                             (["update", "0" * 64], "Prüfsumme stimmt nicht")):
            proc = subprocess.run(["sh", str(agent), *args], capture_output=True, text=True, timeout=30)
            assert proc.returncode == 1 and expect in proc.stderr, proc.stderr
        assert not target.exists()  # nichts installiert
    finally:
        server.shutdown()


@pytest.mark.parametrize("last", ["99999999999999999", "²"])
def test_unusable_unattended_timestamp_does_not_break_pages(client, last):
    """Ein Host darf mit einem unsinnigen Zeitstempel nicht Dashboard und Systemliste lahmlegen."""
    host_id, token, _ = create_host(client)
    assert ingest(client, token, agent_version="4",
                  unattended=f"installed=1 enabled=1 timer=enabled last={last}").status_code == 200
    for path in ("/", "/systeme", f"/systeme/{host_id}"):
        assert client.get(path).status_code == 200
    assert "noch nie gelaufen" in client.get(f"/systeme/{host_id}").text


def test_agent_does_not_report_when_apt_list_fails(tmp_path):
    """Scheitert „apt list“, darf der Agent keine leere Liste melden – sonst gelten alle Lücken als behoben."""
    import os

    from app.ingest import agent_source

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    sent = tmp_path / "sent"
    (tmp_path / "conf").write_text("MONI_URL=http://moni\nMONI_TOKEN=mn_x\nMONI_APT_HOOK=2\n")
    script = tmp_path / "agent.sh"
    script.write_text(agent_source().replace("CONF=/etc/moni-agent.conf", f"CONF={tmp_path}/conf"))

    def run(apt: str):
        sent.unlink(missing_ok=True)
        for name, body in {"apt": apt, "apt-get": "exit 0", "dpkg-query": "exit 1",
                           "curl": f"touch {sent}; echo ok"}.items():
            (bin_dir / name).write_text(f"#!/bin/sh\n{body}\n")
            (bin_dir / name).chmod(0o755)
        return subprocess.run(["sh", str(script)], capture_output=True, text=True,
                              env={**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"})

    broken = run('echo "E: Malformed entry 1 in list file" >&2; exit 100')
    assert broken.returncode != 0 and not sent.exists()
    assert "Malformed entry" in broken.stderr  # Ursache steht im Journal des Hosts
    healthy = run('echo "Listing..."; echo "WARNING: apt does not have a stable CLI interface" >&2')
    assert healthy.returncode == 0 and sent.exists(), healthy.stderr


def test_updates_with_the_same_name_all_stay(client):
    """Zwei gleichnamige Updates (z. B. mehrere ESPHome-Geräte) bleiben auch bei der nächsten Abfrage zwei."""
    from app.hosts import Upgradable, replace_packages

    start = utcnow()
    items = [Upgradable("ESPHome", "Add-on", "2", "", "1a"), Upgradable("ESPHome", "Add-on", "2", "", "1b")]
    with session_factory()() as s:
        host = Host(name="ha", kind="homeassistant", stage=2, token_hash="x", token_hint="")
        s.add(host)
        for hour in range(3):
            replace_packages(host, items, start + timedelta(hours=hour))
            s.commit()
            s.expire_all()
            assert sorted(p.installed for p in host.packages) == ["1a", "1b"]
        assert {p.first_seen for p in host.packages} == {start}
        replace_packages(host, items[1:], start)
        s.commit()
        s.expire_all()
        assert [p.installed for p in host.packages] == ["1b"]
