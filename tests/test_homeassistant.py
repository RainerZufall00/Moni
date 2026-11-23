import asyncio
import json
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from app import homeassistant as ha
from app import rules
from app.db import session_factory
from app.models import HaAdvisory, Host

OSV = json.loads((Path(__file__).parent / "fixtures" / "osv_homeassistant.json").read_text())  # echte OSV-Antwort

# Format laut GitHub-REST-API „List repository security advisories“
GITHUB_SUPERVISOR = [{
    "ghsa_id": "GHSA-2j8f-h4mr-qr25", "cve_id": "CVE-2023-27482", "state": "published",
    "summary": "Authentication bypass for Supervisor API via Home Assistant",
    "html_url": "https://github.com/home-assistant/supervisor/security/advisories/GHSA-2j8f-h4mr-qr25",
    "cvss_severities": {"cvss_v3": {"vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "score": 10.0},
                        "cvss_v4": {"vector_string": None, "score": None}},
    "vulnerabilities": [{"package": {"ecosystem": "", "name": "supervisor"},
                         "vulnerable_version_range": "< 2023.03.1", "patched_versions": "2023.03.1"}],
}]

STATES = [
    {"entity_id": "update.home_assistant_core_update", "state": "on",
     "attributes": {"title": "Home Assistant Core", "installed_version": "2023.3.0", "latest_version": "2024.1.6"}},
    {"entity_id": "update.home_assistant_supervisor_update", "state": "on",
     "attributes": {"title": "Home Assistant Supervisor", "installed_version": "2023.03.0", "latest_version": "2023.03.1"}},
    {"entity_id": "update.home_assistant_operating_system_update", "state": "off",
     "attributes": {"title": "Home Assistant Operating System", "installed_version": "16.3", "latest_version": "16.3"}},
    {"entity_id": "update.mosquitto_broker_update", "state": "on",
     "attributes": {"title": "Mosquitto broker", "installed_version": "6.4.0", "latest_version": "6.5.1"}},
    {"entity_id": "light.kitchen", "state": "on", "attributes": {}},
]


def handler(request: httpx.Request) -> httpx.Response:
    host, path = request.url.host, request.url.path
    if host == "api.osv.dev":
        return httpx.Response(200, json=OSV)
    if host == "api.github.com":
        return httpx.Response(200, json=GITHUB_SUPERVISOR if "supervisor" in path else [])
    if request.headers.get("authorization") != "Bearer ha-token":
        return httpx.Response(401)
    if path == "/api/config":
        return httpx.Response(200, json={"version": "2023.3.0", "location_name": "Zuhause"})
    if path == "/api/states":
        return httpx.Response(200, json=STATES)
    return httpx.Response(404)


@pytest.fixture
def ha_cfg(cfg, client):
    cfg.ha_url = "http://192.168.33.40:8123"
    cfg.ha_token = SecretStr("ha-token")
    ha.transport = httpx.MockTransport(handler)
    yield cfg
    ha.transport = None


def test_versions_and_ranges():
    assert ha.vkey("2026.01") == ha.vkey("2026.1") == ha.vkey("2026.1.0")
    assert ha.vkey("2023.03.1") > ha.vkey("2023.3.0")
    assert ha.in_range("2023.3.0", "0", "2023.12.3") and not ha.in_range("2023.12.3", "0", "2023.12.3")
    assert ha.parse_github_range(">= 2023.1.0, < 2023.3.1") == [("2023.1.0", "2023.3.1")]
    assert ha.parse_github_range("< 9.5") == [("0", "9.5")]
    assert ha.component_of("update.home_assistant_operating_system_update", "") == "os"


def test_core_advisories_from_real_osv(ha_cfg):
    with ha._client() as c:
        core = ha.fetch_core_advisories(c)
    assert len(core) >= 20
    ids = {a["cve"] for a in core}
    assert "CVE-2023-50715" in ids  # „User accounts disclosed to unauthenticated actors on the LAN“


def test_poll_finds_fixes_in_available_updates(ha_cfg):
    with session_factory()() as s:
        assert ha.poll(s, ha_cfg) == []
        host = s.query(Host).filter_by(kind="homeassistant").one()
        assert host.stage == 2 and host.os_pretty.startswith("Home Assistant 2023.3.0")
        assert {p.name for p in host.packages} == {"Home Assistant Core", "Home Assistant Supervisor", "Mosquitto broker"}
        addon = next(p for p in host.packages if p.name == "Mosquitto broker")
        assert not addon.tracked
        open_ids = {c.cve for c in host.cves if c.resolved_at is None}
        # Core 2023.3.0 → 2024.1.6 behebt die Hinweise mit Fix bis 2024.1.6, nicht die späteren
        assert {"CVE-2023-50715", "CVE-2023-41893", "CVE-2025-25305"} <= open_ids
        assert "CVE-2025-65713" not in open_ids  # Fix erst 2025.8.0 – nicht im verfügbaren Update
        assert "CVE-2023-27482" in open_ids  # Supervisor über GitHub-Advisory
        sup = next(c for c in host.cves if c.cve == "CVE-2023-27482")
        assert sup.source == "Home Assistant Supervisor" and sup.fixed_version == "2023.03.1"

        f = next(f for f in rules.all_findings(s) if f.cve == "CVE-2023-27482")
        assert f.cvss == 10.0  # aus dem Advisory, wenn die NVD (noch) nichts hat


def test_supervisor_cve_triggers_push(ha_cfg, ntfy_calls):
    with session_factory()() as s:
        ha.poll(s, ha_cfg)
        asyncio.run(rules.evaluate(s, ha_cfg))
    titles = [json.loads(c.content)["title"] for c in ntfy_calls]
    assert any(t.startswith("homeassistant: ") and "kritische Lücke" in t for t in titles)


def test_updated_ha_resolves_findings(ha_cfg):
    with session_factory()() as s:
        ha.poll(s, ha_cfg)
    saved = [dict(x) for x in STATES]
    STATES[0]["attributes"] = {"title": "Home Assistant Core", "installed_version": "2024.1.6", "latest_version": "2024.1.6"}
    STATES[0]["state"] = "off"
    STATES[1]["attributes"] = {"title": "Home Assistant Supervisor", "installed_version": "2023.03.1", "latest_version": "2023.03.1"}
    STATES[1]["state"] = "off"
    try:
        with session_factory()() as s:
            ha.poll(s, ha_cfg)
            host = s.query(Host).filter_by(kind="homeassistant").one()
            assert not [c for c in host.cves if c.resolved_at is None]
    finally:
        STATES[:] = saved


def test_bad_token_shows_error(ha_cfg, client):
    ha_cfg.ha_token = SecretStr("falsch")
    with session_factory()() as s:
        errors = ha.poll(s, ha_cfg)
        assert "Token ungültig" in errors[0]
        assert s.query(HaAdvisory).count() > 20  # Hinweise trotzdem geladen
    page = client.get("/systeme").text
    assert "Home Assistant" in page and "Token ungültig" in page


def test_pages(ha_cfg, client):
    r = client.post("/systeme/homeassistant")
    assert "Abfrage erfolgreich" in r.text
    with session_factory()() as s:
        hid = s.query(Host).filter_by(kind="homeassistant").one().id
    page = client.get(f"/systeme/{hid}").text
    assert "Home Assistant-API" in page and "kein Feed" in page and "CVE-2023-27482" in page
    assert "MONI_TOKEN" not in page and 'name="moni_url"' not in page


def test_github_504_is_retried_and_reported_briefly(ha_cfg, monkeypatch):
    """GitHub antwortet zeitweise mit 504: zweimal wiederholen, sonst kurze Meldung, alte Daten bleiben."""
    from app.models import FeedStatus, HaAdvisory

    monkeypatch.setattr(ha, "RETRY_DELAYS", (0, 0))
    calls = {"os": 0}

    def flaky(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.github.com" and "operating-system" in request.url.path:
            calls["os"] += 1
            return httpx.Response(504) if calls["os"] <= 2 else httpx.Response(200, json=[])
        return handler(request)

    ha.transport = httpx.MockTransport(flaky)
    with session_factory()() as s:
        status = ha.refresh_advisories(s)
        assert status.error is None and calls["os"] == 3  # beim dritten Versuch geklappt
        before = s.query(HaAdvisory).count()

    calls["os"] = -10  # dauerhaft 504
    with session_factory()() as s:
        status = ha.refresh_advisories(s)
        assert "os (GitHub): Dienst antwortet gerade nicht (HTTP 504)" in status.error
        assert "https://" not in status.error  # keine lange URL mehr
        assert s.query(HaAdvisory).count() == before  # vorhandene Hinweise bleiben
        assert isinstance(s.get(FeedStatus, ha.FEED_NAME).checked_at, type(status.checked_at))
