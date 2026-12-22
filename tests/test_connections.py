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
        conn.proxmox.url = "https://192.168.1.10:8006"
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
    form = {"homeassistant.url": "http://192.168.1.40:8123", "homeassistant.token": ""}
    conn = connections.apply_form(conn, "homeassistant", form)
    assert conn.homeassistant.token == "alt" and conn.homeassistant.verify_tls is False
    conn = connections.apply_form(conn, "homeassistant", {**form, "homeassistant.token.clear": "on"})
    assert conn.homeassistant.token == ""


def test_setup_overview_lists_all_sources(client, cfg):
    page = client.get("/einrichtung").text
    for title in ("Benachrichtigungen", "Debian- und Ubuntu-Hosts", "Proxmox VE", "Home Assistant", "Synology DSM",
                  "Dockhand", "NVD-API-Key", "Private Registries"):
        assert title in page
    assert "Willkommen bei Moni" in page  # noch keine Quelle
    assert page.count('class="setup-row"') == 9
    settings = client.get("/einstellungen").text
    assert settings.count('class="setup-row"') == 9 and 'href="/einrichtung/proxmox"' in settings
    assert client.get("/einrichtung/debian", follow_redirects=False).headers["location"] == "/systeme/neu"
    assert client.get("/einrichtung/unbekannt").status_code == 404


def test_setup_page_shows_instructions_and_saves_with_check(client, cfg):
    page = client.get("/einrichtung/proxmox").text
    assert "pveum user token add moni@pve moni --privsep 0" in page  # Befehle zum Kopieren
    assert 'name="proxmox.token_id" type="text" value="moni@pve!moni"' in page
    assert "Speichern &amp; prüfen" in page and "Verbindung entfernen" not in page

    proxmox.transport = httpx.MockTransport(FakePve())
    try:  # nur das Geheimnis eingegeben → Token wird zu „id=geheimnis“ zusammengesetzt
        r = client.post("/einrichtung/proxmox", data={
            "proxmox.url": "https://192.168.1.10:8006", "proxmox.token_id": "moni@pve!moni",
            "proxmox.token": "xyz", "proxmox.verify_tls": "on"})
    finally:
        proxmox.transport = None
    assert "1 Knoten – die erste Abfrage läuft" in r.text and 'href="/systeme"' in r.text
    assert "xyz" not in r.text  # Geheimnis wird nie wieder angezeigt
    assert 'id="setup-status" hx-swap-oob="true"' in r.text
    with session_factory()() as s:
        assert connections.load(s, cfg).proxmox.token == "moni@pve!moni=xyz"

    page = client.get("/einrichtung/proxmox").text
    assert "Verbindung entfernen" in page and "gespeichert" in page

    r = client.post("/einrichtung/synology", data={"synology.url": "ftp://nas"})
    assert "result-error" in r.text and "http://" in r.text
    assert client.post("/einrichtung/unbekannt", data={}).status_code == 404


def test_failed_check_shows_hints(client, cfg):
    proxmox.transport = httpx.MockTransport(FakePve(fail_status=401))
    try:
        r = client.post("/einrichtung/proxmox", data={
            "proxmox.url": "https://192.168.1.10:8006", "proxmox.token": "moni@pve!moni=falsch"})
    finally:
        proxmox.transport = None
    assert "noch nicht geklappt" in r.text and "Sys.Audit" in r.text
    assert "Token-ID und Geheimnis prüfen" in r.text


def test_ntfy_setup_sends_test_push(client, cfg, ntfy_calls):
    page = client.get("/einrichtung/ntfy").text
    assert "ntfy access moni homelab write-only" in page
    r = client.post("/einrichtung/ntfy", data={"ntfy.url": "https://push.example.org", "ntfy.topic": "moni-abc",
                                               "general.ntfy_token": "tk_1"})
    assert "Test-Push gesendet" in r.text
    assert str(ntfy_calls[-1].url).startswith("https://push.example.org")
    assert ntfy_calls[-1].headers["authorization"] == "Bearer tk_1"
    # Speichern der Regeln lässt ntfy unverändert
    client.post("/einstellungen", data={"report.time": "07:30", "schedule.feeds_time": "06:00"})
    from app.settings import load_settings
    with session_factory()() as s:
        assert load_settings(s).ntfy.topic == "moni-abc"


def test_remove_source_deletes_its_systems(client, cfg):
    from app import debian

    proxmox.transport = httpx.MockTransport(FakePve())
    debian.transport = httpx.MockTransport(mirror)
    try:
        client.post("/einrichtung/proxmox", data={
            "proxmox.url": "https://192.168.1.10:8006", "proxmox.token": "moni@pve!moni=xyz"})
        with session_factory()() as s:
            proxmox.poll(s, connections.effective_config(s, cfg))
            assert s.query(Host).filter_by(kind="proxmox").count() == 1
    finally:
        proxmox.transport = None
        debian.transport = None
    r = client.post("/einrichtung/proxmox/entfernen", headers={"HX-Request": "true"})
    assert r.headers["hx-redirect"] == "/einrichtung?entfernt=proxmox"
    assert "Proxmox VE wurde entfernt" in client.get(r.headers["hx-redirect"]).text
    with session_factory()() as s:
        assert s.query(Host).filter_by(kind="proxmox").count() == 0
        assert not connections.effective_config(s, cfg).proxmox_configured


def test_env_configured_source_cannot_be_removed_in_ui(client, cfg):
    cfg.ha_url, cfg.ha_token = "http://ha:8123", SecretStr("t")
    page = client.get("/einrichtung/homeassistant").text
    assert "über Umgebungsvariablen eingerichtet" in page and "Verbindung entfernen" not in page
    r = client.post("/einrichtung/homeassistant/entfernen", follow_redirects=False)
    assert r.headers["location"] == "/einrichtung/homeassistant"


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
        conn.proxmox.url, conn.proxmox.token = "https://192.168.1.10:8006", "moni@pve!moni=abc"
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


def test_registries_saved_encrypted_and_passed_to_trivy(client, cfg, monkeypatch):
    import json
    import os

    from app import trivy

    monkeypatch.setattr(connections, "registry_login", lambda host, auth: (True, "angemeldet") if auth == "me:ghp_ok"
                        else (False, "HTTP 403: Benutzer oder Token abgelehnt"))
    page = client.get("/einrichtung/registries").text
    assert "read:packages" in page and 'name="registries.token"' in page
    r = client.post("/einrichtung/registries", data={"registries.host": "https://GHCR.io/", "registries.user": "me",
                                                     "registries.token": "ghp_ok"})
    assert "Zugang gespeichert" in r.text and "ghcr.io" in r.text and "ghp_ok" not in r.text
    db_file = cfg.database_url.removeprefix("sqlite:///")
    assert "ghp_ok" not in "\n".join(sqlite3.connect(db_file).iterdump())  # verschlüsselt
    with session_factory()() as s:
        eff = connections.effective_config(s, cfg)
    assert eff.registry_credentials() == {"ghcr.io": "me:ghp_ok"}

    # Trivy bekommt eine eigene Docker-Konfiguration nur für den Aufruf
    seen = {}

    def fake_run(cmd, **kw):
        path = os.path.join(kw["env"]["DOCKER_CONFIG"], "config.json")
        seen["auths"] = json.load(open(path))["auths"]
        seen["mode"] = oct(os.stat(path).st_mode & 0o777)
        seen["dir"] = kw["env"]["DOCKER_CONFIG"]

        class P:
            returncode, stdout, stderr = 0, '{"Results": []}', ""
        return P()

    monkeypatch.setattr(trivy.subprocess, "run", fake_run)
    trivy.run_trivy(eff, "ghcr.io/me/app:1")
    import base64
    assert base64.b64decode(seen["auths"]["ghcr.io"]["auth"]).decode() == "me:ghp_ok"
    assert seen["mode"] == "0o600" and not os.path.exists(seen["dir"])  # danach gelöscht

    # falscher Token → Fehler mit Hinweis, entfernen
    r = client.post("/einrichtung/registries", data={"registries.host": "ghcr.io", "registries.user": "me",
                                                     "registries.token": "ghp_falsch"})
    assert "noch nicht geklappt" in r.text and "read:packages" in r.text
    client.post("/einrichtung/registries", data={"registries.remove.ghcr.io": "on"})
    with session_factory()() as s:
        assert connections.load(s, cfg).registries == []
    assert trivy.registry_host("nginx:1") == "docker.io" and trivy.registry_host("ghcr.io/a/b") == "ghcr.io"


def test_changed_url_drops_stored_credentials(client, cfg):
    """Neue Adresse ohne neuen Token: der alte Token darf nicht an die neue Adresse gehen."""
    sent = []

    def recorder(request: httpx.Request) -> httpx.Response:
        sent.append((request.url.host, request.headers.get("authorization", "")))
        return httpx.Response(200, json={"data": [{"node": "pve", "status": "online"}]})

    proxmox.transport = httpx.MockTransport(recorder)
    try:
        client.post("/einrichtung/proxmox", data={
            "proxmox.url": "https://192.168.1.10:8006", "proxmox.token_id": "moni@pve!moni",
            "proxmox.token": "geheim", "proxmox.verify_tls": "on"})
        assert any("geheim" in auth for _, auth in sent)
        sent.clear()
        # Nur die Adresse geändert (auch die Token-ID, damit der ID-Sonderweg geprüft wird)
        r = client.post("/einrichtung/proxmox", data={
            "proxmox.url": "https://angreifer.example:8006", "proxmox.token_id": "other@pve!x",
            "proxmox.token": "", "proxmox.verify_tls": "on"})
    finally:
        proxmox.transport = None
    assert not any("geheim" in auth for _, auth in sent)
    assert "Adresse geändert" in r.text
    with session_factory()() as s:
        assert connections.load(s, cfg).proxmox.token == ""

    # Gleiche Adresse, nur TLS umgestellt: Token bleibt
    conn = connections.Connections()
    conn.homeassistant.url, conn.homeassistant.token = "http://192.168.1.40:8123", "alt"
    same = connections.apply_form(conn, "homeassistant", {"homeassistant.url": "http://192.168.1.40:8123/",
                                                           "homeassistant.token": ""})
    assert same.homeassistant.token == "alt"
    moved = connections.apply_form(conn, "homeassistant", {"homeassistant.url": "http://10.0.0.9:8123",
                                                            "homeassistant.token": ""})
    assert moved.homeassistant.token == ""
    renewed = connections.apply_form(conn, "homeassistant", {"homeassistant.url": "http://10.0.0.9:8123",
                                                              "homeassistant.token": "neu"})
    assert renewed.homeassistant.token == "neu"


def test_env_secrets_only_for_env_url(client, cfg):
    """Docker-Secrets gelten nur für die Adresse aus der Umgebung, nicht für eine andere aus der UI."""
    from app.settings import load_settings, save_settings

    cfg.dockhand_url, cfg.dockhand_token = "http://dockhand:3000", SecretStr("env-token")
    cfg.ntfy_token = SecretStr("env-ntfy")
    with session_factory()() as s:
        conn = connections.Connections()
        conn.dockhand.url = "http://dockhand:3000"  # gleiche Adresse, z. B. nur TLS-Einstellung aus der UI
        connections.save(s, cfg, conn)
        assert connections.effective_config(s, cfg).dockhand_token.get_secret_value() == "env-token"
        conn.dockhand.url = "http://angreifer.example:3000"
        connections.save(s, cfg, conn)
        eff = connections.effective_config(s, cfg)
        assert eff.dockhand_token.get_secret_value() == "" and not eff.dockhand_configured
        conn.dockhand.token = "ui-token"
        connections.save(s, cfg, conn)
        assert connections.effective_config(s, cfg).dockhand_token.get_secret_value() == "ui-token"

        assert connections.effective_config(s, cfg).ntfy_token.get_secret_value() == "env-ntfy"
        settings = load_settings(s)
        settings.ntfy.url = "https://ntfy.angreifer.example"
        save_settings(s, settings)
        assert connections.effective_config(s, cfg).ntfy_token.get_secret_value() == ""


def test_ntfy_url_change_drops_token(client, cfg, ntfy_calls):
    client.post("/einrichtung/ntfy", data={"ntfy.url": "https://ntfy.example.org", "ntfy.topic": "homelab",
                                           "general.ntfy_token": "tk_alt"})
    assert ntfy_calls[-1].headers["authorization"] == "Bearer tk_alt"
    client.post("/einrichtung/ntfy", data={"ntfy.url": "https://ntfy.angreifer.example", "ntfy.topic": "homelab",
                                           "general.ntfy_token": ""})
    assert "authorization" not in ntfy_calls[-1].headers and ntfy_calls[-1].url.host == "ntfy.angreifer.example"


def test_open_login_warning(client, cfg):
    assert "Jeder Benutzer in Pocket ID" not in client.get("/einrichtung").text  # Login abgeschaltet (Tests)
    from app.web_setup import open_login

    cfg2 = cfg.model_copy(update={"auth_disabled": False, "oidc_issuer": "https://id.example", "oidc_client_id": "x"})
    assert open_login(cfg2)
    assert not open_login(cfg2.model_copy(update={"oidc_allowed_groups": "moni-admins"}))


def test_key_files_are_never_world_readable(cfg, monkeypatch, tmp_path):
    """Schlüssel entstehen gleich mit Rechten 0600, nicht erst nach einem chmod."""
    import os
    from pathlib import Path

    from app import backup

    monkeypatch.setattr(Path, "chmod", lambda *a, **k: None)  # Zustand vor einem nachträglichen chmod
    old = os.umask(0o022)
    try:
        key = secretbox._key_file(cfg, ".secret_key", lambda: "schluessel")
        assert key == "schluessel" and secretbox._key_file(cfg, ".secret_key", lambda: "neu") == key  # bleibt gleich
        assert (tmp_path / ".secret_key").stat().st_mode & 0o777 == 0o600

        import sqlite3

        sqlite3.connect(tmp_path / "moni.db").close()
        monkeypatch.setattr(backup, "get_config", lambda: cfg)
        for _ in range(2):  # zweite Sicherung überschreibt die vorhandene Kopie
            backup.backup()
        copy = tmp_path / "backup" / "moni-secret.key"
        assert copy.read_text() == key and copy.stat().st_mode & 0o777 == 0o600
    finally:
        os.umask(old)
