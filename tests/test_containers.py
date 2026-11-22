import asyncio
import json
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from app import dockhand, rules, trivy
from app.db import session_factory
from app.models import Container, KevEntry

FIX = Path(__file__).parent / "fixtures"
OLD = json.loads((FIX / "trivy_alpine_3.20.0.json").read_text())  # echte Trivy-Ausgabe (gekürzt)
NEW = json.loads((FIX / "trivy_alpine_3.20.3.json").read_text())
OLD_DIGEST = OLD["Metadata"]["RepoDigests"][0].split("@")[1]
NEW_DIGEST = NEW["Metadata"]["RepoDigests"][0].split("@")[1]

ENVS = [{"id": 1, "name": "nas"}, {"id": 2, "name": "vps-1"}]
CONTAINERS = {
    "1": [
        {"id": "abc123", "name": "web", "image": "alpine:3.20", "imageId": "sha256:img1", "state": "running"},
        {"Id": "def456", "Names": ["/db"], "Image": "postgres:16", "ImageID": "sha256:img2", "State": "running"},
    ],
    "2": [],
}
PENDING = {
    "1": [{"containerId": "abc123", "containerName": "web", "image": "alpine:3.20", "hasImageUpdate": True,
           "currentDigest": f"alpine@{OLD_DIGEST}", "newDigest": NEW_DIGEST}],
    "2": [],
}
IMAGES = {"1": [{"Id": "sha256:img2", "RepoDigests": ["postgres@sha256:" + "1" * 64]}], "2": []}


class FakeDockhand:
    def __init__(self):
        self.calls = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        env = request.url.params.get("env")
        path = request.url.path
        if request.headers.get("authorization") != "Bearer dh-token":
            return httpx.Response(401)
        if path == "/api/environments":
            return httpx.Response(200, json=ENVS)
        if path == "/api/containers":
            return httpx.Response(200, json=CONTAINERS[env])
        if path == "/api/containers/pending-updates":
            return httpx.Response(200, json={"updates": PENDING[env]})
        if path == "/api/images":
            return httpx.Response(200, json=IMAGES[env])
        return httpx.Response(404)


@pytest.fixture
def dh(cfg, client):
    cfg.dockhand_url = "http://dockhand.lan:3000"
    cfg.dockhand_token = SecretStr("dh-token")
    fake = FakeDockhand()
    dockhand.transport = httpx.MockTransport(fake)
    scans = []

    def fake_runner(_cfg, ref):
        scans.append(ref)
        if ref.endswith(OLD_DIGEST):
            return OLD
        if ref.endswith(NEW_DIGEST):
            return NEW
        return {"Metadata": {"RepoDigests": [ref]}, "Results": []}

    trivy.runner = fake_runner
    yield fake, scans
    dockhand.transport = None
    trivy.runner = trivy.run_trivy


def test_helpers():
    assert dockhand.pick({"ImageID": "x"}, "imageId") == "x"
    assert dockhand.as_list({"updates": [1]}, "updates") == [1]
    assert dockhand.as_list({"a": {"x": 1}}) == [{"id": "a", "x": 1}]
    assert dockhand.container_name({"Names": ["/db"]}) == "db"
    assert dockhand.digest_from(["other@sha256:aa", "ghcr.io/a/b@sha256:bb"], "ghcr.io/a/b") == "sha256:bb"
    assert dockhand.digest_from("sha256:cc") == "sha256:cc"
    c = Container(image="ghcr.io/immich-app/immich-server:latest")
    assert c.repo == "ghcr.io/immich-app/immich-server"
    assert Container(image="localhost:5000/app").repo == "localhost:5000/app"


def test_compare_real_scans():
    _, old = trivy.normalize(OLD)
    digest, new = trivy.normalize(NEW)
    assert digest == NEW_DIGEST
    fixed, added, remaining = trivy.compare(old, new)
    assert len(old) == len(fixed) + len(remaining) and len(new) == len(added) + len(remaining)
    assert fixed and remaining  # 3.20.0 → 3.20.3 behebt etwas, anderes bleibt
    assert all(v["cvss"] is None or 0 < v["cvss"] <= 10 for v in old)


def test_poll_and_diff(dh, cfg):
    fake, scans = dh
    with session_factory()() as s:
        assert dockhand.poll(s, cfg) == []
        web = s.query(Container).filter_by(name="web").one()
        db = s.query(Container).filter_by(name="db").one()
        assert web.env_name == "nas" and web.has_update and web.current_digest == OLD_DIGEST
        assert web.new_digest == NEW_DIGEST and web.update_seen_at is not None
        assert not db.has_update and db.current_digest == "sha256:" + "1" * 64  # über /api/images
        statuses = {v.status for v in web.cves}
        assert statuses >= {"fixed", "open"}
        assert "pending.hasImageUpdate" in web.raw_keys
    assert f"alpine@{OLD_DIGEST}" in scans and f"alpine@{NEW_DIGEST}" in scans
    assert all(r.method == "GET" for r in fake.calls)

    # zweiter Lauf: Ergebnisse aus dem Cache, keine neuen Scans
    n = len(scans)
    with session_factory()() as s:
        dockhand.poll(s, cfg)
    assert len(scans) == n


def test_findings_and_image_push(dh, cfg, ntfy_calls):
    with session_factory()() as s:
        dockhand.poll(s, cfg)
        web = s.query(Container).filter_by(name="web").one()
        web.stage = 3  # nicht öffentlich → nur die Image-Regel greift
        s.commit()
        findings = [f for f in rules.all_findings(s) if f.kind == "image"]
        crit = [f for f in findings if f.severity == "CRITICAL"]
        assert findings and all(f.subject == f"ctr:{web.id}" for f in findings)
        asyncio.run(rules.evaluate(s, cfg))
    image_pushes = [json.loads(c.content) for c in ntfy_calls if "neues Image behebt" in json.loads(c.content)["title"]]
    if crit:
        assert len(image_pushes) == 1 and image_pushes[0]["title"].startswith("web (nas): neues Image behebt")
        assert "Dockhand" in image_pushes[0]["message"]
    else:
        assert image_pushes == []


def test_kev_in_new_image_fix_pushes_as_kev(dh, cfg, ntfy_calls):
    with session_factory()() as s:
        dockhand.poll(s, cfg)
        cve = next(v.cve for v in s.query(Container).filter_by(name="web").one().cves if v.status == "fixed")
        s.add(KevEntry(cve=cve, name="test"))
        s.commit()
        asyncio.run(rules.evaluate(s, cfg))
    titles = [json.loads(c.content)["title"] for c in ntfy_calls]
    assert any(t.startswith("KEV: web (nas)") for t in titles)


def test_pages(dh, cfg, client):
    with session_factory()() as s:
        dockhand.poll(s, cfg)
        cid = s.query(Container).filter_by(name="web").one().id
    page = client.get("/container").text
    assert "web" in page and "db" in page and "verfügbar" in page
    detail = client.get(f"/container/{cid}").text
    assert "Vom Update behoben" in detail and "Bleibt offen" in detail and OLD_DIGEST in detail
    assert "Diagnose" in detail
    r = client.post(f"/container/{cid}", data={"stage": "1"})
    assert "Gespeichert" in r.text
    dash = client.get("/").text
    assert "Container folgen" not in dash  # Kachel „Ohne Fix“ zeigt jetzt Zahlen


def test_removed_container_disappears(dh, cfg):
    with session_factory()() as s:
        dockhand.poll(s, cfg)
    saved = CONTAINERS["1"]
    CONTAINERS["1"] = saved[:1]
    try:
        with session_factory()() as s:
            dockhand.poll(s, cfg)
            assert s.query(Container).filter_by(name="db").count() == 0
    finally:
        CONTAINERS["1"] = saved


def test_bad_token(dh, cfg):
    cfg.dockhand_token = SecretStr("falsch")
    with session_factory()() as s:
        errors = dockhand.poll(s, cfg)
    assert "Token ungültig" in errors[0]


def test_report_section(dh, cfg, client, ntfy_calls):
    with session_factory()() as s:
        dockhand.poll(s, cfg)
    client.post("/einstellungen/bericht-senden")
    msg = json.loads(ntfy_calls[-1].content)["message"]
    assert "Container-Images" in msg and "web" in msg


def test_critical_fix_triggers_image_push(dh, cfg, ntfy_calls):
    """Neues Image ohne die kritische CVE → Regel „Neues Image behebt kritische CVE“."""
    import copy

    _, scans = dh
    patched = copy.deepcopy(NEW)
    for result in patched["Results"]:
        result["Vulnerabilities"] = [v for v in result.get("Vulnerabilities") or [] if v["Severity"] != "CRITICAL"]

    def runner(_cfg, ref):
        scans.append(ref)
        return OLD if ref.endswith(OLD_DIGEST) else patched

    trivy.runner = runner
    with session_factory()() as s:
        dockhand.poll(s, cfg)
        web = s.query(Container).filter_by(name="web").one()
        web.stage = 4
        s.commit()
        assert any(v.status == "fixed" and v.severity == "CRITICAL" for v in web.cves)
        asyncio.run(rules.evaluate(s, cfg))
        asyncio.run(rules.evaluate(s, cfg))
    pushes = [json.loads(c.content) for c in ntfy_calls]
    image = [p for p in pushes if "neues Image behebt" in p["title"]]
    assert len(image) == 1 and image[0]["priority"] == 4 and "CVE-2026-31789" in image[0]["message"]
