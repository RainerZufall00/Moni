"""Ubuntu-Hosts: CVE-Berechnung über OSV.dev (nachgebildet)."""

import json

import httpx
import pytest

from app import ubuntu
from app.db import session_factory
from app.models import Host
from tests.test_hosts import create_host, ingest

OS_RELEASE = '''PRETTY_NAME="Ubuntu 22.04.5 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
VERSION="22.04.5 LTS (Jammy Jellyfish)"
VERSION_CODENAME=jammy
ID=ubuntu
ID_LIKE=debian
'''

APT = """Listing...
libssh-4/jammy-updates,jammy-security 0.9.6-2ubuntu0.22.04.3 amd64 [upgradable from: 0.9.6-2ubuntu0.22.04.1]
tzdata/jammy-updates,jammy-security 2026f-0ubuntu0.22.04.1 all [upgradable from: 2026e-0ubuntu0.22.04.1]
libfoo1/jammy-infra-security 1.2-3ubuntu0.1+esm1 amd64 [upgradable from: 1.2-3]
"""

DPKG = ("libssh-4:amd64\tlibssh\t0.9.6-2ubuntu0.22.04.1\ntzdata\t\t2026e-0ubuntu0.22.04.1\n"
        "libfoo1:amd64\tfoo\t1.2-3\n")

# Was OSV je (Ökosystem, Paket, Version) als offen meldet
OPEN = {
    ("Ubuntu:22.04:LTS", "libssh", "0.9.6-2ubuntu0.22.04.1"):
        ["UBUNTU-CVE-2023-48795", "UBUNTU-CVE-2023-6004", "USN-6585-1", "UBUNTU-CVE-2025-4877"],
    ("Ubuntu:22.04:LTS", "libssh", "0.9.6-2ubuntu0.22.04.3"): ["UBUNTU-CVE-2025-4877"],  # ohne Fix
    ("Ubuntu:Pro:22.04:LTS", "foo", "1.2-3"): ["UBUNTU-CVE-2026-1111"],
}
DETAILS = {
    "UBUNTU-CVE-2023-48795": ("high", "Ubuntu:22.04:LTS", "libssh", "0.9.6-2ubuntu0.22.04.2"),
    "UBUNTU-CVE-2023-6004": ("medium", "Ubuntu:22.04:LTS", "libssh", "0.9.6-2ubuntu0.22.04.3"),
    "UBUNTU-CVE-2026-1111": ("critical", "Ubuntu:Pro:22.04:LTS", "foo", "1.2-3ubuntu0.1+esm1"),
}


class FakeOsv:
    def __init__(self, fail: bool = False):
        self.fail = fail
        self.batches: list[list[dict]] = []
        self.details: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if self.fail:
            raise httpx.ConnectError("down", request=request)
        if request.url.path == "/v1/querybatch":
            queries = json.loads(request.content)["queries"]
            self.batches.append(queries)
            results = []
            for q in queries:
                ids = OPEN.get((q["package"]["ecosystem"], q["package"]["name"], q["version"]), [])
                results.append({"vulns": [{"id": i} for i in ids]} if ids else {})
            return httpx.Response(200, json={"results": results})
        vid = request.url.path.rsplit("/", 1)[-1]
        self.details.append(vid)
        prio, eco, name, fixed = DETAILS[vid]
        return httpx.Response(200, json={
            "id": vid, "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N"}, {"type": "Ubuntu", "score": prio}],
            "affected": [{"package": {"name": name, "ecosystem": eco},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}],
        })


@pytest.fixture
def osv():
    fake = FakeOsv()
    ubuntu.transport = httpx.MockTransport(fake)
    yield fake
    ubuntu.transport = None


def ubuntu_ingest(client, token):
    return ingest(client, token, os_release=OS_RELEASE, debian_version="bookworm/sid", upgradable=APT, dpkg=DPKG)


def test_ecosystem_from_pretty_name():
    assert ubuntu.ecosystem(Host(os_pretty="Ubuntu 22.04.5 LTS")) == "Ubuntu:22.04:LTS"
    assert ubuntu.ecosystem(Host(os_pretty="Ubuntu 24.04 LTS")) == "Ubuntu:24.04:LTS"
    assert ubuntu.ecosystem(Host(os_pretty="Ubuntu 25.10")) == "Ubuntu:25.10"
    assert ubuntu.ecosystem(Host(os_pretty="Debian GNU/Linux 13 (trixie)")) is None
    assert ubuntu.ecosystem(Host(os_pretty="")) is None


def test_ubuntu_host_gets_fixed_cves(client, osv):
    """Ohne Debian-Tracker: behoben = offen in installiert − offen in neu; ohne Fix zählt nicht."""
    host_id, token, _ = create_host(client, name="jellyfin")
    r = ubuntu_ingest(client, token)
    assert r.status_code == 200 and r.json()["security_cves"] == 3
    with session_factory()() as s:
        cves = {(c.cve, c.source): c for c in s.get(Host, host_id).cves}
    assert set(cves) == {("CVE-2023-48795", "libssh"), ("CVE-2023-6004", "libssh"), ("CVE-2026-1111", "foo")}
    assert cves[("CVE-2023-48795", "libssh")].urgency == "high"
    assert cves[("CVE-2023-48795", "libssh")].fixed_version == "0.9.6-2ubuntu0.22.04.2"
    assert cves[("CVE-2026-1111", "foo")].urgency == "critical"  # Ubuntu Pro (ESM)
    # Quellpaket statt Binärpaket abgefragt, ESM im Pro-Ökosystem
    asked = {(q["package"]["ecosystem"], q["package"]["name"]) for q in osv.batches[0]}
    assert ("Ubuntu:22.04:LTS", "libssh") in asked and ("Ubuntu:Pro:22.04:LTS", "foo") in asked
    assert "USN-6585-1" not in osv.details  # Sammel-Hinweise nicht doppelt

    page = client.get(f"/systeme/{host_id}").text
    assert "steht nicht im Debian Security Tracker" not in page and "noch nicht geladen" not in page
    assert "Ubuntu-Release" in page and "CVE-2023-48795" in page and "kritisch" in page

    # Zweite Meldung: bekannte CVEs ohne neue Detail-Abfragen
    osv.details.clear()
    assert ubuntu_ingest(client, token).json()["security_cves"] == 3
    assert osv.details == []


def test_osv_outage_keeps_state(client, osv):
    host_id, token, _ = create_host(client, name="jellyfin")
    ubuntu_ingest(client, token)
    osv.fail = True
    r = ubuntu_ingest(client, token)
    assert r.status_code == 200 and r.json()["security_cves"] == 3  # nichts fälschlich als erledigt markiert
    with session_factory()() as s:
        assert all(c.resolved_at is None for c in s.get(Host, host_id).cves)


def test_installed_update_resolves_cves(client, osv):
    host_id, token, _ = create_host(client, name="jellyfin")
    ubuntu_ingest(client, token)
    r = ingest(client, token, os_release=OS_RELEASE, upgradable="Listing...\n", dpkg="")
    assert r.json()["security_cves"] == 0
    with session_factory()() as s:
        assert all(c.resolved_at is not None for c in s.get(Host, host_id).cves)


def test_debian_hosts_do_not_ask_osv(client, osv):
    _, token, _ = create_host(client)
    ingest(client, token)  # Debian trixie aus test_hosts
    assert osv.batches == []


def test_kernel_update_is_matched_with_the_linux_source(client, osv, monkeypatch):
    """linux-meta zählt anders (5.15.0.217.182) als das Quellpaket linux (5.15.0-217.227)."""
    from app.debian import vercmp

    def still_open(query):
        fixed = {"linux": "5.15.0-217.227", "linux-hwe-6.8": "6.8.0-163.163~22.04.1"}.get(query["package"]["name"])
        return ["UBUNTU-CVE-2026-2222"] if fixed and vercmp(query["version"], fixed) < 0 else []

    def handler(request):
        if request.url.path == "/v1/querybatch":
            queries = json.loads(request.content)["queries"]
            return httpx.Response(200, json={"results": [{"vulns": [{"id": i} for i in still_open(q)]} for q in queries]})
        return httpx.Response(500)  # ohne Details: angezeigt wird die neue Version des Pakets

    monkeypatch.setattr(ubuntu, "transport", httpx.MockTransport(handler))
    host_id, token, _ = create_host(client, name="media")

    def push(installed, candidate, source="linux-meta"):
        r = ingest(client, token, os_release=OS_RELEASE, dpkg=f"linux-image-generic\t{source}\t{installed}\n",
                   upgradable=f"linux-image-generic/jammy-security {candidate} amd64 [upgradable from: {installed}]\n")
        with session_factory()() as s:
            return r.json()["security_cves"], [(c.source, c.fixed_version) for c in s.get(Host, host_id).cves]

    assert push("5.15.0.216.181", "5.15.0.217.182") == (1, [("linux", "5.15.0.217.182")])
    assert push("5.15.0.217.182", "5.15.0.218.183")[0] == 0  # schon behoben
    assert push("6.8.0-162.162~22.04.1", "6.8.0-163.163~22.04.1", "linux-meta-hwe-6.8")[0] == 1
