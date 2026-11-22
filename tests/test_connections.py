import sqlite3

import httpx
from pydantic import SecretStr

from app import connections, proxmox, secretbox
from app.db import session_factory
from app.models import Host, SettingRow
from tests.test_proxmox import FakePve, mirror  # noqa: F401


def test_secretbox_roundtrip(cfg):
    token = secretbox.encrypt(cfg, "geheim")
    assert token.startswith("enc:") and "geheim" not in token
    assert secretbox.decrypt(cfg, token) == "geheim"
    assert secretbox.decrypt(cfg, "enc:kaputt") == ""  # falscher Schlüssel → leer statt Absturz


def test_save_encrypts_and_effective_overlays(client, cfg):
    cfg.ha_url = "http://env-ha:8123"
    cfg.ha_token = SecretStr("env-token")
    with session_factory()() as s:
        conn = connections.Connections()
        conn.proxmox.url = "https://192.168.33.10:8006"
        conn.proxmox.token = "moni@pve!moni=abc"
        conn.ntfy_token = "tk_123"
        connections.save(s, cfg, conn)
        raw = s.get(SettingRow, connections.KEY).value
        assert raw["proxmox"]["token"].startswith("enc:") and raw["ntfy_token"].startswith("enc:")
        eff = connections.effective_config(s, cfg)
    assert eff.proxmox_configured and eff.proxmox_token.get_secret_value() == "moni@pve!moni=abc"
    assert eff.ntfy_token.get_secret_value() == "tk_123"
    assert eff.ha_url == "http://env-ha:8123" and eff.ha_token.get_secret_value() == "env-token"  # Umgebung bleibt
    db_file = cfg.database_url.removeprefix("sqlite:///")
    dump = "\n".join(sqlite3.connect(db_file).iterdump())
    assert "moni@pve!moni=abc" not in dump and "tk_123" not in dump  # nichts im Klartext


def test_form_keeps_or_clears_secrets(cfg):
    conn = connections.Connections()
    conn.homeassistant.token = "alt"
    form = {"homeassistant.url": "http://192.168.33.40:8123", "homeassistant.token": ""}
    conn = connections.apply_form(conn, "homeassistant", form)
    assert conn.homeassistant.token == "alt" and conn.homeassistant.verify_tls is False
    conn = connections.apply_form(conn, "homeassistant", {**form, "homeassistant.token.clear": "on"})
    assert conn.homeassistant.token == ""


def test_settings_page_and_save_with_check(client, cfg):
    page = client.get("/einstellungen").text
    assert 'id="connections"' in page and "Welche Quellen soll Moni abfragen?" in page
    for title in ("Proxmox VE", "Home Assistant", "Synology DSM", "Dockhand", "Debian-Host"):
        assert title in page
    assert 'name="proxmox.token"' not in page  # Formulare erst nach Auswahl

    form = client.get("/einstellungen/verbindungen/proxmox/formular").text
    assert 'name="proxmox.token"' in form and "Abbrechen" in form

    proxmox.transport = httpx.MockTransport(FakePve())
    try:
        r = client.post("/einstellungen/verbindungen/proxmox", data={
            "proxmox.url": "https://192.168.33.10:8006", "proxmox.token": "moni@pve!moni=xyz",
            "proxmox.verify_tls": "on"})
    finally:
        proxmox.transport = None
    assert r.headers["hx-retarget"] == "#connections"
    assert "Verbunden – 1 Knoten" in r.text and "Bearbeiten" in r.text and "Entfernen" in r.text
    assert "moni@pve!moni=xyz" not in r.text  # Token wird nie wieder angezeigt
    assert "Quelle hinzufügen" in r.text and r.text.count('class="source-tile"') == 4  # 3 Quellen + Debian-Host

    r = client.post("/einstellungen/verbindungen/synology", data={"synology.url": "ftp://nas"})
    assert "http://" in r.text and "field-error" in r.text
    assert client.post("/einstellungen/verbindungen/unbekannt", data={}).status_code == 404


def test_failed_check_keeps_form_open(client, cfg):
    proxmox.transport = httpx.MockTransport(FakePve(fail_status=401))
    try:
        r = client.post("/einstellungen/verbindungen/proxmox", data={
            "proxmox.url": "https://192.168.33.10:8006", "proxmox.token": "moni@pve!moni=falsch"})
    finally:
        proxmox.transport = None
    assert "hx-retarget" not in r.headers
    assert "Prüfung ist fehlgeschlagen" in r.text and "Sys.Audit" in r.text and 'name="proxmox.url"' in r.text


def test_remove_source_deletes_its_systems(client, cfg):
    from app import debian

    proxmox.transport = httpx.MockTransport(FakePve())
    debian.transport = httpx.MockTransport(mirror)
    try:
        client.post("/einstellungen/verbindungen/proxmox", data={
            "proxmox.url": "https://192.168.33.10:8006", "proxmox.token": "moni@pve!moni=xyz"})
        with session_factory()() as s:
            proxmox.poll(s, connections.effective_config(s, cfg))
            assert s.query(Host).filter_by(kind="proxmox").count() == 1
    finally:
        proxmox.transport = None
        debian.transport = None
    r = client.post("/einstellungen/verbindungen/proxmox/entfernen")
    assert "Proxmox VE entfernt" in r.text
    with session_factory()() as s:
        assert s.query(Host).filter_by(kind="proxmox").count() == 0
        assert not connections.effective_config(s, cfg).proxmox_configured


def test_env_configured_source_cannot_be_removed_in_ui(client, cfg):
    cfg.ha_url, cfg.ha_token = "http://ha:8123", SecretStr("t")
    page = client.get("/einstellungen/verbindungen").text
    assert "aus Umgebungsvariablen" in page
    r = client.post("/einstellungen/verbindungen/homeassistant/entfernen")
    assert "Umgebungsvariablen eingerichtet" in r.text


def test_check_reports_errors(cfg):
    ok, msg = connections.check("dockhand", cfg)
    assert not ok and "fehlen" in msg
    proxmox.transport = httpx.MockTransport(FakePve(fail_status=401))
    try:
        cfg.proxmox_url, cfg.proxmox_token = "https://pve:8006", SecretStr("x")
        ok, msg = connections.check("proxmox", cfg)
    finally:
        proxmox.transport = None
    assert not ok and "Sys.Audit" in msg


def test_scheduler_poll_uses_ui_connection(client, cfg):
    """Abfrage-Job liest die Verbindung aus der Oberfläche (ohne Neustart)."""
    from app import debian
    from app.scheduler import poll_proxmox

    with session_factory()() as s:
        conn = connections.Connections()
        conn.proxmox.url, conn.proxmox.token = "https://192.168.33.10:8006", "moni@pve!moni=abc"
        connections.save(s, cfg, conn)
    proxmox.transport = httpx.MockTransport(FakePve())
    debian.transport = httpx.MockTransport(mirror)
    try:
        poll_proxmox(cfg)  # cfg selbst hat keine Proxmox-Daten
    finally:
        proxmox.transport = None
        debian.transport = None
    with session_factory()() as s:
        assert s.query(Host).filter_by(kind="proxmox").count() == 1
