import asyncio
import json
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select

from app import enrich, rules
from app.db import session_factory
from app.models import CveInfo, Host, KevEntry, NotificationState, utcnow
from app.settings import AppSettings, save_settings
from tests.test_hosts import create_host, ingest, tracker_loaded  # noqa: F401

NVD_SAMPLE = {
    "vulnerabilities": [{"cve": {
        "id": "CVE-2026-0001", "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": "Buffer overflow in OpenSSL."}],
        "metrics": {
            "cvssMetricV40": [{"type": "Primary", "cvssData": {"version": "4.0", "baseScore": 9.3, "baseSeverity": "CRITICAL"}}],
            "cvssMetricV31": [
                {"type": "Secondary", "cvssData": {"version": "3.1", "baseScore": 7.5, "baseSeverity": "HIGH"}},
                {"type": "Primary", "cvssData": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL",
                                                 "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
            ],
        },
    }}],
}


def run(coro):
    return asyncio.run(coro)


@pytest.fixture
def setup_host(client, tracker_loaded):  # noqa: F811
    host_id, token, _ = create_host(client, stage="1")
    ingest(client, token)  # öffnet CVE-2026-0001 (openssl) und CVE-2026-0100 (glibc)
    return host_id


def set_info(cve, cvss=None, epss=None):
    with session_factory()() as s:
        info = s.get(CveInfo, cve) or CveInfo(cve=cve)
        info.cvss, info.epss = cvss, epss
        s.add(info)
        s.commit()


def add_kev(cve, ransomware=False):
    with session_factory()() as s:
        s.add(KevEntry(cve=cve, date_added="2026-11-20", name="Test", ransomware=ransomware))
        s.commit()


def evaluate(cfg):
    with session_factory()() as s:
        return run(rules.evaluate(s, cfg))


# ---------------------------------------------------------------------------
# Anreicherung
# ---------------------------------------------------------------------------


def test_pick_cvss_prefers_v31_primary():
    assert rules  # Modul geladen
    score, version, vector, sev = enrich.pick_cvss(NVD_SAMPLE["vulnerabilities"][0]["cve"]["metrics"])
    assert (score, version, sev) == (9.8, "3.1", "CRITICAL") and vector.startswith("CVSS:3.1")
    assert enrich.pick_cvss({"cvssMetricV40": [{"cvssData": {"baseScore": 6.1, "version": "4.0"}}]})[0] == 6.1
    assert enrich.pick_cvss({}) is None


def test_refresh_kev_epss_nvd(setup_host, monkeypatch):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if "cisa.gov" in request.url.host:
            return httpx.Response(200, json={"catalogVersion": "2026.11.20", "vulnerabilities": [
                {"cveID": "CVE-2026-0001", "dateAdded": "2026-11-20", "vulnerabilityName": "OpenSSL",
                 "knownRansomwareCampaignUse": "Known"}]})
        if "first.org" in request.url.host:
            cves = request.url.params["cve"].split(",")
            return httpx.Response(200, json={"data": [
                {"cve": c, "epss": "0.412", "percentile": "0.97"} for c in cves if c == "CVE-2026-0001"]})
        if "nvd.nist.gov" in request.url.host:
            if request.url.params["cveId"] == "CVE-2026-0001":
                return httpx.Response(200, json=NVD_SAMPLE)
            return httpx.Response(200, json={"vulnerabilities": [{"cve": {"vulnStatus": "Awaiting Analysis",
                                                                          "metrics": {}, "descriptions": []}}]})
        return httpx.Response(404)

    enrich.transport = httpx.MockTransport(handler)
    monkeypatch.setattr(enrich, "sleep", lambda s: None)
    try:
        with session_factory()() as s:
            enrich.enrich_new(s)
            kev = s.get(KevEntry, "CVE-2026-0001")
            assert kev and kev.ransomware
            a, b = s.get(CveInfo, "CVE-2026-0001"), s.get(CveInfo, "CVE-2026-0100")
            assert a.epss == pytest.approx(0.412) and a.cvss == 9.8 and a.description.startswith("Buffer")
            assert b.epss is None and b.epss_checked_at is not None and b.cvss is None
            assert b.nvd_status == "Awaiting Analysis"
            # nicht bewertete CVEs werden erst nach ~1 Tag erneut gefragt
            assert enrich.nvd_due(s, ["CVE-2026-0001", "CVE-2026-0100"]) == []
            b.nvd_checked_at = utcnow() - timedelta(days=2)
            s.commit()
            assert enrich.nvd_due(s, ["CVE-2026-0001", "CVE-2026-0100"]) == ["CVE-2026-0100"]
    finally:
        enrich.transport = None
    nvd_calls = [c for c in calls if "nvd" in c.url.host]
    assert len(nvd_calls) == 2


def test_nvd_rate_limit_stops(client, monkeypatch):
    enrich.transport = httpx.MockTransport(lambda r: httpx.Response(403))
    monkeypatch.setattr(enrich, "sleep", lambda s: None)
    try:
        with session_factory()() as s:
            assert enrich.refresh_nvd(s, ["CVE-1", "CVE-2"]) == 0
    finally:
        enrich.transport = None


# ---------------------------------------------------------------------------
# Regeln
# ---------------------------------------------------------------------------


def test_kev_push_once_grouped(setup_host, cfg, ntfy_calls):
    add_kev("CVE-2026-0001")
    add_kev("CVE-2026-0100")
    evaluate(cfg)
    assert len(ntfy_calls) == 1  # beide CVEs in einem Push
    payload = json.loads(ntfy_calls[0].content)
    assert payload["priority"] == 5 and payload["title"].startswith("KEV: vps-1 – 2 ausgenutzte Lücken")
    assert "CVE-2026-0001" in payload["message"] and "CVE-2026-0100" in payload["message"]
    evaluate(cfg)
    assert len(ntfy_calls) == 1  # nicht erneut


def test_high_risk_depends_on_stage_and_thresholds(setup_host, cfg, ntfy_calls):
    set_info("CVE-2026-0001", cvss=9.8, epss=0.01)
    set_info("CVE-2026-0100", cvss=5.0, epss=0.02)
    evaluate(cfg)
    assert len(ntfy_calls) == 1
    p = json.loads(ntfy_calls[0].content)
    assert p["priority"] == 4 and "CVE-2026-0001" in p["message"] and "CVE-2026-0100" not in p["message"]

    # Stufe 3 → kein Sofort-Push für neue Funde
    with session_factory()() as s:
        s.get(Host, setup_host).stage = 3
        s.commit()
    set_info("CVE-2026-0100", cvss=9.1, epss=0.5)
    evaluate(cfg)
    assert len(ntfy_calls) == 1


def test_escalations(setup_host, cfg, ntfy_calls):
    set_info("CVE-2026-0001", cvss=9.8, epss=0.01)
    evaluate(cfg)
    assert len(ntfy_calls) == 1

    # EPSS überschreitet die Schwelle → erneut
    set_info("CVE-2026-0001", cvss=9.8, epss=0.25)
    evaluate(cfg)
    assert len(ntfy_calls) == 2 and "EPSS jetzt 25.0 %" in json.loads(ntfy_calls[1].content)["message"]

    # landet in KEV → erneut, als KEV
    add_kev("CVE-2026-0001")
    evaluate(cfg)
    p = json.loads(ntfy_calls[2].content)
    assert p["priority"] == 5 and "jetzt in KEV" in p["message"]

    evaluate(cfg)
    assert len(ntfy_calls) == 3


def test_stage_raise_escalates(setup_host, cfg, ntfy_calls):
    with session_factory()() as s:
        s.get(Host, setup_host).stage = 2
        s.commit()
    set_info("CVE-2026-0001", cvss=9.8)
    evaluate(cfg)
    with session_factory()() as s:
        s.get(Host, setup_host).stage = 1
        s.commit()
    evaluate(cfg)
    assert len(ntfy_calls) == 2 and "jetzt Stufe 1 (vorher 2)" in json.loads(ntfy_calls[1].content)["message"]


def test_escalation_can_be_disabled(setup_host, cfg, ntfy_calls):
    with session_factory()() as s:
        st = AppSettings()
        st.escalation.epss_threshold = False
        save_settings(s, st)
    set_info("CVE-2026-0001", cvss=9.8, epss=0.01)
    evaluate(cfg)
    set_info("CVE-2026-0001", cvss=9.8, epss=0.5)
    evaluate(cfg)
    assert len(ntfy_calls) == 1


def test_disabled_rule_means_report_only(setup_host, cfg, ntfy_calls):
    with session_factory()() as s:
        st = AppSettings()
        st.rules.kev.enabled = False
        save_settings(s, st)
    add_kev("CVE-2026-0100")
    evaluate(cfg)
    assert ntfy_calls == []


def test_failed_push_is_retried(setup_host, cfg):
    from app import notify

    add_kev("CVE-2026-0001")
    notify.transport = httpx.MockTransport(lambda r: httpx.Response(500))
    try:
        evaluate(cfg)
    finally:
        notify.transport = None
    with session_factory()() as s:
        assert s.query(NotificationState).count() == 0  # nicht als gemeldet vermerkt


def test_stale_alarm_once(setup_host, cfg, ntfy_calls):
    with session_factory()() as s:
        s.get(Host, setup_host).last_seen_at = utcnow() - timedelta(hours=13)
        s.commit()
    evaluate(cfg)
    evaluate(cfg)
    stale = [json.loads(c.content) for c in ntfy_calls if "meldet sich nicht" in json.loads(c.content)["title"]]
    assert len(stale) == 1 and stale[0]["priority"] == 2
    assert "`sudo moni-agent`" in stale[0]["message"] and "pct start" not in stale[0]["message"]


def test_stale_help_names_proxmox_guest(setup_host, client, cfg, ntfy_calls):
    def stale_state(polled_hours_ago, *guests):
        with session_factory()() as s:
            host = s.get(Host, setup_host)
            host.last_seen_at, host.stale_notified_at = utcnow() - timedelta(hours=13), None
            pve = s.scalar(select(Host).where(Host.kind == "proxmox")) or Host(
                name="pve", node="pve", kind="proxmox", token_hash="x", token_hint="")
            pve.last_seen_at = utcnow() - timedelta(hours=polled_hours_ago)
            pve.guests = [{"vmid": vmid, "type": kind, "name": "vps-1", "status": status, "ostype": "debian"}
                          for vmid, kind, status in guests]
            s.add(pve)
            s.commit()
        ntfy_calls.clear()
        evaluate(cfg)
        msg = next(m["message"] for c in ntfy_calls if "vps-1 meldet" in (m := json.loads(c.content))["title"])
        return msg, client.get(f"/systeme/{setup_host}").text

    msg, page = stale_state(1, (101, "lxc", "stopped"))
    assert "LXC 101 ist laut Proxmox gestoppt" in msg and "`pct start 101`" in msg
    assert "was tun?" in page and ">pct start 101</pre>" in page and ">sudo moni-agent</pre>" in page
    # gleichnamiger alter Klon: der laufende Gast zählt, kein Startbefehl für den falschen
    msg, page = stale_state(1, (101, "lxc", "stopped"), (102, "vm", "running"))
    assert "VM 102 auf pve läuft" in msg and "start 10" not in msg + page
    # Proxmox hat seit der letzten Meldung des Hosts nicht geantwortet: Status sagt nichts aus
    msg, page = stale_state(20, (101, "lxc", "stopped"))
    assert "Proxmox" not in msg and "pct start" not in page
    english = client.get(f"/systeme/{setup_host}", headers={"accept-language": "en"}).text
    assert "Not reporting – what to do?" in english
    with session_factory()() as s:
        s.get(Host, setup_host).last_seen_at = utcnow()
        s.commit()
    assert "was tun?" not in client.get(f"/systeme/{setup_host}").text


def test_dashboard_and_cve_page(setup_host, client, cfg, ntfy_calls):
    add_kev("CVE-2026-0001", ransomware=True)
    set_info("CVE-2026-0001", cvss=9.8, epss=0.41)
    evaluate(cfg)
    page = client.get("/").text
    assert 'class="kev"' in page and "9.8" in page and "41,0 %" in page and "gesendet" in page
    assert "<meter" in page and 'style="' not in page  # CSP: keine Inline-Styles
    cve = client.get("/cve/CVE-2026-0001").text
    assert "Betroffene Systeme" in cve and "vps-1" in cve and "Ransomware" in cve
    assert client.get("/cve/CVE-1999-9999").status_code == 404
    host = client.get(f"/systeme/{setup_host}").text
    assert 'href="/cve/CVE-2026-0001"' in host


def test_dashboard_tiles_filter_findings(setup_host, client):
    add_kev("CVE-2026-0001")
    page = client.get("/").text
    assert 'href="/?filter=kev#cves"' in page and 'id="cves"' in page
    assert "CVE-2026-0001" in page and "CVE-2026-0100" in page
    kev = client.get("/?filter=kev").text
    assert "CVE-2026-0001" in kev and "CVE-2026-0100" not in kev
    assert 'aria-current="true"' in kev and 'href="/#cves"' in kev
    instant = client.get("/?filter=instant").text
    assert "CVE-2026-0001" not in instant
    assert "CVE-2026-0100" in client.get("/?filter=unsinn").text  # Unbekannter Filter: alles zeigen


def test_report_has_critical_section(setup_host, client, ntfy_calls, full_report):
    add_kev("CVE-2026-0001")
    client.post("/einstellungen/bericht-senden")
    msg = json.loads(ntfy_calls[-1].content)["message"]
    assert "Offen und kritisch" in msg and "**vps-1** CVE-2026-0001 (KEV)" in msg


def test_report_reason_explains_stage():
    from datetime import UTC, datetime

    from app.rules import Finding, report_reason
    from app.settings import AppSettings

    f = Finding(subject="host:1", subject_name="proxmox", url="/", stage=4, cve="CVE-2026-99590",
                fix="linux 6.12.118-1", first_seen=datetime.now(UTC), cvss=9.8, epss=0.002)
    assert report_reason(f, AppSettings()) == "Stufe 4 – Sofort-Push nur bei Stufe 1/2"
    f.stage = 1
    assert report_reason(f, AppSettings()) == ""


def test_compact_report_only_important_and_only_new(setup_host, client, cfg, ntfy_calls):
    """Standard: eine Zeile je System, nur Wichtiges, nur bei Neuem – sonst Erinnerung nach 7 Tagen."""
    from datetime import timedelta

    from app.models import SettingRow, utcnow
    from app.report import STATE_KEY
    from app.scheduler import run_daily_report

    set_info("CVE-2026-0001", cvss=5.0)  # unter der Schwelle → nicht wichtig
    set_info("CVE-2026-0100", cvss=5.0)
    assert run(run_daily_report(cfg)) is None and ntfy_calls == []

    set_info("CVE-2026-0100", cvss=8.1)  # jetzt wichtig
    result = run(run_daily_report(cfg))
    assert result and result.ok
    payload = json.loads(ntfy_calls[-1].content)
    assert payload["title"] == "Moni: 1 System mit wichtigen Updates"
    lines = payload["message"].splitlines()
    assert lines[0].startswith("- **vps-1**: 1 Lücke – ") and "CVSS 8.1" in lines[0]
    assert "Security-Updates" not in payload["message"] and len(lines) <= 3

    n = len(ntfy_calls)
    assert run(run_daily_report(cfg)) is None and len(ntfy_calls) == n  # nichts Neues → kein Bericht

    add_kev("CVE-2026-0001")  # neu wichtig (KEV) → wieder senden
    run(run_daily_report(cfg))
    assert len(ntfy_calls) == n + 1 and "KEV" in json.loads(ntfy_calls[-1].content)["message"]

    with session_factory()() as s:  # eine Woche später: Erinnerung, auch ohne Neues
        row = s.get(SettingRow, STATE_KEY)
        row.value = {**row.value, "sent_at": (utcnow() - timedelta(days=8)).isoformat()}
        s.commit()
    run(run_daily_report(cfg))
    assert len(ntfy_calls) == n + 2

    r = client.post("/einstellungen/bericht-senden")  # „jetzt senden“ geht immer
    assert len(ntfy_calls) == n + 3
    assert "Sammelbericht" in client.get("/").text and "Systeme mit Wichtigem" in client.get("/").text


def test_parallel_evaluations_send_each_push_once(client, cfg):
    """5-Minuten-Lauf und Host-Push gleichzeitig: Der zweite sieht, was der erste schon gemeldet hat."""
    from app import notify
    from app.models import HostCVE

    calls = []

    async def slow(request):
        calls.append(request)
        await asyncio.sleep(0.1)
        return httpx.Response(200, json={"id": "x"})

    with session_factory()() as s:
        host = Host(name="a", stage=1, token_hash="x", token_hint="", last_seen_at=utcnow())
        host.cves = [HostCVE(cve="CVE-2024-1", source="openssl", fixed_version="1")]
        s.add_all([host, KevEntry(cve="CVE-2024-1")])
        s.commit()

    async def one():
        with session_factory()() as s:
            await rules.evaluate(s, cfg)

    async def both():
        await asyncio.gather(one(), one())

    notify.transport = httpx.MockTransport(slow)
    try:
        run(both())
    finally:
        notify.transport = None
    assert len(calls) == 1
