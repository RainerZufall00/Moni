import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from app import rules, synology
from app.db import session_factory
from app.models import Host, SynologyAdvisory

RSS = (Path(__file__).parent / "fixtures" / "synology_rss.xml").read_text(encoding="utf-8")  # echter Feed (gekürzt)
NOW = datetime(2026, 11, 22, 9, 0, tzinfo=UTC)

DSM = {
    "SYNO.API.Auth.login": {"sid": "abc"},
    "SYNO.API.Auth.logout": {},
    "SYNO.DSM.Info.getinfo": {"model": "DS920+", "version_string": "DSM 7.2.2-72806 Update 3"},
    "SYNO.Core.Upgrade.Server.check": {"update": {"available": True, "version": "DSM 7.2.2-72806 Update 4"}},
    "SYNO.Core.Package.list": {"packages": [
        {"id": "SynologyPhotos", "name": "Synology Photos", "version": "1.7.0-0794"},
        {"id": "ContainerManager", "name": "Container Manager", "version": "24.0.2-1535"},
        {"id": "PlexMediaServer", "name": "Plex Media Server", "version": "1.41.0-1"},
    ]},
    "SYNO.Core.Package.Server.list": {"packages": [
        {"id": "SynologyPhotos", "dname": "Synology Photos", "version": "1.7.1-0796"},
        {"id": "ContainerManager", "dname": "Container Manager", "version": "24.0.2-1535"},
    ]},
}


FIX = Path(__file__).parent / "fixtures"
DETAILS = {n: (FIX / f"synology_sa_26_{n}.html").read_text(encoding="utf-8") for n in ("19", "21")}  # echte Tabellen


def handler(request: httpx.Request) -> httpx.Response:
    if request.url.host == "www.synology.com":
        if "/support/security/Synology_SA_" in request.url.path:  # wie bei Synology: Weiterleitung
            return httpx.Response(301, headers={"location": str(request.url).replace(
                "/support/security/", "/security/advisory/")})
        if "/security/advisory/Synology_SA_26_" in request.url.path:
            page = DETAILS.get(request.url.path.rsplit("_", 1)[-1])
            return httpx.Response(200, text=page) if page else httpx.Response(200, text="<html>ohne Tabelle</html>")
        return httpx.Response(200, text=RSS, headers={"content-type": "text/xml"})
    form = dict(x.split("=", 1) for x in request.content.decode().split("&"))
    key = f"{form['api']}.{form['method']}"
    if key == "SYNO.API.Auth.login" and form.get("passwd") != "geheim":
        return httpx.Response(200, json={"success": False, "error": {"code": 400}})
    if key != "SYNO.API.Auth.login" and form.get("_sid") != "abc":
        return httpx.Response(200, json={"success": False, "error": {"code": 119}})
    return httpx.Response(200, json={"success": True, "data": DSM[key]})


@pytest.fixture
def syno(cfg, client, monkeypatch):
    cfg.synology_url = "https://192.168.33.20:5001"
    cfg.synology_user = "moni"
    cfg.synology_password = SecretStr("geheim")
    synology.transport = httpx.MockTransport(handler)
    monkeypatch.setattr(synology, "utcnow", lambda: NOW)
    yield cfg
    synology.transport = None


def test_parse_real_rss():
    items = synology.parse_rss(RSS)
    assert len(items) == 40
    first = items[0]
    assert first["id"].startswith("Synology-SA-") and first["products"] and first["published"]
    assert any(i["cves"] for i in items)
    assert synology.normalize_product("Synology Calendar") == "calendar"
    assert synology.normalize_product("Plex Media Server (Plex2Shell)") == "plex media server"


def test_poll_updates_and_relevant_advisories(syno):
    with session_factory()() as s:
        assert synology.poll(s, syno) == []
        host = s.query(Host).filter_by(kind="synology").one()
        assert host.os_pretty == "DSM 7.2.2-72806 Update 3 · DS920+"
        pkgs = {p.name: (p.installed, p.candidate, p.tracked) for p in host.packages}
        assert pkgs["DSM"] == ("DSM 7.2.2-72806 Update 3", "DSM 7.2.2-72806 Update 4", False)
        assert pkgs["Synology Photos"] == ("1.7.0-0794", "1.7.1-0796", False)
        assert "Container Manager" not in pkgs  # aktuell
        assert "plex media server" in host.installed_names
        rel = synology.relevant(s, host)
        ids = [a.id for a, _ in rel]
        assert ids and all(a.published >= NOW.replace(day=1, month=10) for a, _ in rel)
        for a, _ in rel:  # nur DSM oder installierte Pakete
            assert synology.matches(a, set(host.installed_names)), a.id
        # Detailseiten gelesen und gegen DSM 7.2.2-72806 Update 3 bewertet (echte Tabellen)
        res = {a.id: r for a, r in rel}
        assert res["Synology-SA-26:19"].state == "affected"
        assert "behoben ab 7.2.2-72806-10" in res["Synology-SA-26:19"].lines[0]
        assert res["Synology-SA-26:21"].state == "ongoing" and "7.3.2-86009-6" in res["Synology-SA-26:21"].fix


def test_up_to_date_dsm_is_not_reported(syno, ntfy_calls):
    """DSM auf dem Stand der Fixes → keine Funde, kein Push; die Seite zeigt „aktuell“."""
    DSM["SYNO.DSM.Info.getinfo"] = {"model": "DS920+", "version_string": "DSM 7.3.2-86009 Update 6"}
    try:
        with session_factory()() as s:
            synology.poll(s, syno)
            host = s.query(Host).filter_by(kind="synology").one()
            res = {a.id: r for a, r in synology.relevant(s, host)}
            assert res["Synology-SA-26:19"].state == "ok" and res["Synology-SA-26:21"].state == "ok"
            dsm = [f for f in rules.all_findings(s) if f.kind == "dsm"]
            assert not [f for f in dsm if f.cve in ("Synology-SA-26:19", "Synology-SA-26:21")]
            asyncio.run(rules.evaluate(s, syno))
    finally:
        DSM["SYNO.DSM.Info.getinfo"] = {"model": "DS920+", "version_string": "DSM 7.2.2-72806 Update 3"}
    titles = [json.loads(c.content)["title"] for c in ntfy_calls]
    assert not any("SA-26:19" in json.loads(c.content)["message"] for c in ntfy_calls), titles


def test_assess_rules():
    def row(product, status, fixed=()):
        return {"product": product, "severity": "Critical", "status": status, "fixed": list(fixed), "note": ""}

    def check(version, rows, products=("DSM",)):
        host = Host(name="nas", kind="synology", installed_names=["photos"],
                    installed_versions={"dsm": version, "photos": "1.7.0-0794"})
        a = SynologyAdvisory(id="x", title="", products=list(products), link="", affected=rows)
        return synology.assess(a, host)

    two = [row("DSM 7.2", "fixed", ["7.2.2-72806-10", "7.2.1-69057-13"])]
    assert check("DSM 7.2.1-69057 Update 13", two).state == "ok"  # älterer Zweig, aber gepatcht
    assert check("DSM 7.2.1-69057 Update 12", two).state == "affected"
    assert check("DSM 7.2.2-72806 Update 9", two).state == "affected"
    assert check("DSM 7.2.0-64570", two).state == "affected"  # Zweig ohne eigenen Fix
    assert check("DSM 7.3.2-86009", two).state == "ok"  # Zeile gilt nur für 7.2
    assert check("DSM 7.2.2-72806", [row("DSM 7.2", "ongoing")]).notify is False  # nichts einzuspielen
    assert check("DSM 7.2.2-72806", [row("DSM Enterprise 1.0", "fixed", ["1.0.1-1000"])]).state == "ok"
    photos = [row("Synology Photos 1.7", "fixed", ["1.7.1-0796"])]
    assert check("DSM 7.2.2-72806", photos, ("Synology Photos",)).state == "affected"
    assert check("DSM 7.2.2-72806", [], ("DSM",)).state == "pending"  # Detailseite noch nicht gelesen
    from datetime import datetime as dt
    host = Host(name="nas", kind="synology", installed_names=[], installed_versions={"dsm": "DSM 7.2.2-72806"})
    a = SynologyAdvisory(id="x", title="", products=["DSM"], link="", affected=None, details_at=dt.now(UTC))
    assert synology.assess(a, host).state == "unknown" and synology.assess(a, host).notify  # nicht lesbar → melden


def test_dsm_advisory_push_once(syno, ntfy_calls):
    with session_factory()() as s:
        synology.poll(s, syno)
        asyncio.run(rules.evaluate(s, syno))
        asyncio.run(rules.evaluate(s, syno))
    pushes = [json.loads(c.content) for c in ntfy_calls if "Synology-Sicherheitshinweis" in json.loads(c.content)["title"]]
    assert len(pushes) == 1 and pushes[0]["priority"] == 4
    assert "Synology-SA-" in pushes[0]["message"] and "https://www.synology.com" in pushes[0]["message"]


def test_old_or_unaffected_advisories_ignored(syno):
    with session_factory()() as s:
        synology.poll(s, syno)
        host = s.query(Host).filter_by(kind="synology").one()
        for a in s.query(SynologyAdvisory):
            a.not_affected = True
        s.commit()
        assert synology.relevant(s, host) == []


def test_wrong_password(syno, client):
    syno.synology_password = SecretStr("falsch")
    with session_factory()() as s:
        errors = synology.poll(s, syno)
    assert "Benutzer oder Passwort falsch" in errors[0]
    assert "Benutzer oder Passwort falsch" in client.get("/systeme").text


def test_pages_and_report(syno, client, ntfy_calls, full_report):
    r = client.post("/systeme/synology")
    assert "Abfrage erfolgreich" in r.text
    with session_factory()() as s:
        hid = s.query(Host).filter_by(kind="synology").one().id
    page = client.get(f"/systeme/{hid}").text
    assert "Synology-Sicherheitshinweise" in page and "Synology-SA-" in page and "kein Feed" in page
    client.post("/einstellungen/bericht-senden")
    msg = json.loads(ntfy_calls[-1].content)["message"]
    assert "Synology-Sicherheitshinweise" in msg and "Updates ohne Security-Feed" in msg
