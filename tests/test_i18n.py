"""Deutsch/Englisch: Sprachwahl, vollständiger Katalog, Pushes und Bericht in der richtigen Sprache."""

import gettext
import html
import re
from pathlib import Path

import pytest

from app import i18n
from app.db import session_factory
from app.i18n import N_
from app.settings import load_settings, push_language, remember_browser_language, save_settings

ROOT = Path(__file__).resolve().parent.parent
EN = {"Accept-Language": "en-US,en;q=0.9"}
DE = {"Accept-Language": "de-DE,de;q=0.9,en;q=0.5"}
GERMAN = re.compile(r"\b(und|oder|nicht|noch|keine?n?|der|die|das|mit|für|über|nur|wird|Stufe|Abfrage|Meldung|"
                    r"Einrichtung|Einstellungen|Fehler|Lücke|Quelle|jetzt|speichern|Sammelbericht|ausstehend)\b|[äöüÄÖÜß]")


def test_pick_language_from_header():
    assert i18n.pick("de-DE,de;q=0.9,en;q=0.8") == "de"
    assert i18n.pick("en-GB,en;q=0.9,de;q=0.8") == "en"
    assert i18n.pick("fr-FR,fr;q=0.9,en;q=0.5") == "en"  # erste unterstützte Sprache
    assert i18n.pick("fr-FR") == "en"  # nichts Unterstütztes: Englisch
    assert i18n.pick("") == "de" and i18n.pick(None) == "de"  # ohne Header: Deutsch (wie bisher)


def test_lazy_text_translates_on_use():
    label = N_("Einstellungen")
    with i18n.use("en"):
        assert str(label) == "Settings" and f"{label}" == "Settings" and label + "!" == "Settings!"
    with i18n.use("de"):
        assert str(label) == "Einstellungen"


def test_ui_follows_browser_and_setting(client):
    assert '<html lang="en">' in client.get("/", headers=EN).text
    page = client.get("/", headers=DE)
    assert '<html lang="de">' in page.text and "Risikoübersicht" in page.text
    assert client.get("/", headers=EN).headers["content-language"] == "en"

    form = {"language": "en", "report.time": "07:00", "report.priority": "3", "schedule.poll_interval_hours": "6",
            "schedule.host_interval_hours": "6", "schedule.feeds_time": "03:00"}
    r = client.post("/einstellungen", data=form, headers=DE)
    assert r.headers.get("hx-refresh") == "true"  # ganze Seite neu laden, damit alles umschaltet
    assert "Risk overview" in client.get("/", headers=DE).text  # Einstellung schlägt den Browser


def test_english_pages_have_no_german_left(client):
    from tests.test_hosts import create_host, ingest

    host_id, token, _r = create_host(client)
    ingest(client, token)
    pages = ["/", "/systeme", "/systeme/neu", f"/systeme/{host_id}", "/container", "/repos", "/pushes",
             "/einstellungen", "/einrichtung", "/offline"] + [
        f"/einrichtung/{k}" for k in ("ntfy", "proxmox", "homeassistant", "synology", "dockhand", "github", "nvd",
                                       "registries")]
    leftovers = {}
    for path in pages:
        body = client.get(path, headers=EN).text
        body = re.sub(r"<script.*?</script>|<pre.*?</pre>|<code>.*?</code>", "", body, flags=re.S)
        texts = [html.unescape(t).strip() for t in re.findall(r">([^<>]+)<", body)]
        texts += [html.unescape(a) for a in re.findall(r'(?:title|aria-label|placeholder|hx-confirm|data-label)="([^"]*)"', body)]
        hits = [t for t in texts if t and GERMAN.search(t)]
        if hits:
            leftovers[path] = hits[:5]
    assert not leftovers, leftovers


def test_pushes_and_report_use_push_language(client, cfg):
    from app.report import build_daily_report

    with session_factory()() as s:
        assert push_language(s) == "de"  # bestehende Installationen bleiben deutsch
        remember_browser_language(s, "en")  # Login mit englischem Browser, Sprache „automatisch“
        assert push_language(s) == "en"
        with i18n.use(push_language(s)):
            assert build_daily_report(s, cfg).title.startswith("Daily report")
        settings = load_settings(s)
        settings.language = "de"
        save_settings(s, settings)
        assert push_language(s) == "de"  # feste Einstellung gewinnt
        with i18n.use(push_language(s)):
            assert build_daily_report(s, cfg).title.startswith("Sammelbericht")


def test_templates_only_translate_literals():
    """_() markiert den Text als sicheres HTML – deshalb nie mit Werten aus Daten aufrufen."""
    bad = []
    for path in (ROOT / "app" / "templates").rglob("*.html"):
        for n, line in enumerate(path.read_text().splitlines(), 1):
            for m in re.finditer(r"(?<![\w.])_\(\s*(.)", line):
                if m.group(1) not in "\"'":
                    bad.append(f"{path.name}:{n}: {line.strip()[:100]}")
    assert not bad, bad


def test_catalog_complete_and_compiled(tmp_path):
    """Jeder markierte Text hat eine englische Übersetzung, und die .mo passt zur .po."""
    pytest.importorskip("babel")
    from babel.messages.pofile import read_po

    pot = tmp_path / "messages.pot"
    from babel.messages.frontend import CommandLineInterface

    CommandLineInterface().run(["pybabel", "-q", "extract", "-F", str(ROOT / "babel.cfg"), "-o", str(pot),
                                "--no-location", str(ROOT)])
    extracted = {m.id for m in read_po(pot.open("rb")) if m.id}
    assert len(extracted) > 500, "Extraktion fand kaum Texte – babel.cfg prüfen"
    po = read_po((ROOT / "app/locale/en/LC_MESSAGES/messages.po").open("rb"), locale="en")
    translated = {m.id: m.string for m in po if m.id}
    missing = sorted(str(i) for i in extracted - translated.keys())
    assert not missing, f"Ohne Übersetzung – Katalog aktualisieren (siehe app/i18n.py): {missing[:10]}"
    empty = [str(k) for k, v in translated.items() if not (all(v) if isinstance(v, tuple) else v)]
    assert not empty, empty

    mo = gettext.GNUTranslations((ROOT / "app/locale/en/LC_MESSAGES/messages.mo").open("rb"))
    stale = [k for k, v in translated.items() if not isinstance(k, tuple) and mo.gettext(k) != v]
    assert not stale, f".mo veraltet – pybabel compile -d app/locale: {stale[:5]}"


def test_demo_data_renders(tmp_path):
    """scripts/demo_data.py (Screenshots) baut eine Datenbank, auf der alle Hauptseiten laufen."""
    import importlib.util

    from fastapi.testclient import TestClient

    from app.config import Config
    from app.main import create_app

    spec = importlib.util.spec_from_file_location("demo_data", ROOT / "scripts" / "demo_data.py")
    demo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(demo)
    db = demo.build(tmp_path / "demo")
    cfg = Config(_env_file=None, database_url=f"sqlite:///{db}", session_secret="x", auth_disabled=True, scanner_url="")
    with TestClient(create_app(cfg, start_scheduler=False)) as c:
        for path in ("/", "/systeme", "/systeme/1", "/container", "/container/1", "/pushes", "/einstellungen"):
            r = c.get(path, headers=EN)
            assert r.status_code == 200, path
        assert "CVE-2026-91001" in c.get("/", headers=EN).text
