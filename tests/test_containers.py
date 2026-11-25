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
CONTAINERS_DEFAULT = list(CONTAINERS["1"])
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


def test_missing_container_kept_for_a_week(dh, cfg, monkeypatch):
    """Fehlt ein Container kurz (Redeploy), bleiben Einstufung und „Eigenes Image“ erhalten."""
    from datetime import timedelta

    from app.models import NotificationState, utcnow

    with session_factory()() as s:
        dockhand.poll(s, cfg)
        db = s.query(Container).filter_by(name="db").one()
        db.watch_all, db.stage, db.stage_source = True, 1, "user"
        s.add(NotificationState(subject=f"ctr:{db.id}", item="CVE-1", level="own"))
        s.commit()
        db_id = db.id
    saved = CONTAINERS["1"]
    CONTAINERS["1"] = saved[:1]
    try:
        with session_factory()() as s:
            dockhand.poll(s, cfg)
            db = s.get(Container, db_id)
            assert db.missing_since is not None and db.watch_all
            assert not [f for f in rules.all_findings(s) if f.subject == f"ctr:{db_id}"]  # keine Funde/Pushes
        CONTAINERS["1"] = saved  # wieder da
        with session_factory()() as s:
            dockhand.poll(s, cfg)
            db = s.get(Container, db_id)
            assert db.missing_since is None and db.watch_all and db.stage == 1
        CONTAINERS["1"] = saved[:1]
        with session_factory()() as s:
            dockhand.poll(s, cfg)
            s.get(Container, db_id).missing_since = utcnow() - timedelta(days=8)
            s.commit()
            dockhand.poll(s, cfg)
            assert s.get(Container, db_id) is None
            assert s.query(NotificationState).filter_by(subject=f"ctr:{db_id}").count() == 0  # Vermerk weg
    finally:
        CONTAINERS["1"] = saved


def test_orphan_states_are_forgotten(cfg, client):
    """Eine wiederverwendete ID darf den Vermerk „gesendet“ nicht erben."""
    from app.models import NotificationState

    with session_factory()() as s:
        s.add(NotificationState(subject="ctr:999", item="CVE-2026-1", level="own"))
        s.add(NotificationState(subject="other:1", item="X", level="dsm"))
        s.commit()
        assert rules.forget_orphans(s) == 1
        assert [n.subject for n in s.query(NotificationState)] == ["other:1"]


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


def test_digest_learned_by_tag_scan_when_dockhand_has_no_image_id(dh, cfg):
    """Wie Dockhand 1.x: Container-Liste ohne Image-ID/Digest, Image-Liste ohne Treffer."""
    fake, scans = dh
    keys = {"command": "", "created": 0, "health": "", "mounts": [], "networks": {}, "ports": [],
            "restartCount": 0, "status": "Up", "systemContainer": False}
    CONTAINERS["1"] = [{**keys, "id": "abc123", "name": "web", "image": "alpine:3.20", "state": "running",
                        "labels": {"pangolin.public-resources.web.full-domain": "web.example.org",
                                   "pangolin.public-resources.web.auth.sso-enabled": "true"}}]
    saved_pending, saved_images = PENDING["1"], IMAGES["1"]
    PENDING["1"], IMAGES["1"] = [], []

    def runner(_cfg, ref):
        scans.append(ref)
        return OLD if ref in ("alpine:3.20", f"alpine@{OLD_DIGEST}") else NEW

    trivy.runner = runner
    try:
        with session_factory()() as s:
            assert dockhand.poll(s, cfg) == []
            web = s.query(Container).filter_by(name="web").one()
            assert scans == ["alpine:3.20"]  # laufendes Image über den Tag gescannt
            assert web.current_digest == OLD_DIGEST and web.digest_source == "tag" and not web.scan_error
            assert web.stage == 2 and web.stage_source == "labels"  # öffentlich mit SSO
            assert "images: leer" in web.raw_keys and "labels" in web.raw_keys

        # Dockhand meldet ein neues Image → Vergleich alt (gelernter Digest) gegen neu
        PENDING["1"] = [{"containerId": "abc123", "hasImageUpdate": True, "newDigest": NEW_DIGEST}]
        with session_factory()() as s:
            s.query(Container).update({"scanned_at": None})
            s.commit()
            dockhand.poll(s, cfg)
            web = s.query(Container).filter_by(name="web").one()
            assert web.has_update and web.current_digest == OLD_DIGEST and not web.scan_error
            assert {v.status for v in web.cves} >= {"fixed"}
        assert f"alpine@{NEW_DIGEST}" in scans

        # Update eingespielt (kein Pending mehr) → gelernter Digest verworfen, neu lernen
        PENDING["1"] = []
        with session_factory()() as s:
            dockhand.poll(s, cfg)
            web = s.query(Container).filter_by(name="web").one()
            assert not web.has_update
    finally:
        CONTAINERS["1"] = CONTAINERS_DEFAULT
        PENDING["1"], IMAGES["1"] = saved_pending, saved_images


def test_stage_from_labels():
    assert dockhand.stage_from_labels({"pangolin.public-resources.a.full-domain": "a.example.org"}) == 1
    assert dockhand.stage_from_labels(["pangolin.public-resources.a.auth.pincode=1234"]) == 2
    assert dockhand.stage_from_labels({"pangolin.public-resources.a.auth.sso-enabled": "false"}) == 1
    assert dockhand.stage_from_labels({"pangolin.private-resources.a.mode": "host"}) == 3
    assert dockhand.stage_from_labels({"com.docker.compose.service": "web"}) is None
    assert dockhand.canonical_ref("nginx") == "docker.io/library/nginx:latest"
    assert dockhand.canonical_ref("ghcr.io/a/b:1") == "ghcr.io/a/b:1"
    assert dockhand.canonical_ref("index.docker.io/library/nginx:1.27") == "docker.io/library/nginx:1.27"


def test_inline_stage_marks_container_as_rated(dh, cfg, client):
    with session_factory()() as s:
        dockhand.poll(s, cfg)
        cid = s.query(Container).filter_by(name="db").one().id
    page = client.get("/container").text
    assert "noch nicht eingestuft" in page and "einstufen …" in page
    r = client.post(f"/container/{cid}/stufe", data={"stage": "1"})
    assert 'value="1" selected' in r.text and "✓" in r.text
    with session_factory()() as s:
        c = s.get(Container, cid)
        assert c.stage == 1 and c.stage_source == "user"
        dockhand.poll(s, cfg)  # erneute Abfrage überschreibt die Handeinstufung nicht
        assert s.get(Container, cid).stage == 1


def test_own_image_reports_all_open_vulns(dh, cfg, client, ntfy_calls):
    """Eigenes Image: Lücken im laufenden Image werden gemeldet, auch ohne neues Image."""
    _, scans = dh

    def runner(_cfg, ref):
        scans.append(ref)
        return OLD if ref.startswith("postgres") else NEW

    trivy.runner = runner
    with session_factory()() as s:
        dockhand.poll(s, cfg)
        db = s.query(Container).filter_by(name="db").one()
        assert not db.has_update and db.cves and {v.status for v in db.cves} == {"open"}
        db_id = db.id
        asyncio.run(rules.evaluate(s, cfg))
    assert not [c for c in ntfy_calls if "eigenen Image" in json.loads(c.content)["title"]]  # nur Anzeige

    r = client.post(f"/container/{db_id}/eigenes-image", data={"watch_all": "on"})
    assert "Eingeschaltet" in r.text
    with session_factory()() as s:
        own = [f for f in rules.all_findings(s) if f.kind == "own"]
        assert own and all(f.subject == f"ctr:{db_id}" and f.fix.startswith("neu bauen:") for f in own)
        asyncio.run(rules.evaluate(s, cfg))
        asyncio.run(rules.evaluate(s, cfg))  # kein zweites Mal
        from app.report import build_daily_report
        text = "\n".join(line for sec in build_daily_report(s, cfg).sections for line in sec.lines)
        assert "**db** (nas" in text
    pushes = [json.loads(c.content) for c in ntfy_calls if "eigenen Image" in json.loads(c.content)["title"]]
    assert len(pushes) == 1 and pushes[0]["title"].startswith("db (nas):")
    assert "neu bauen" in pushes[0]["message"]
    dash = client.get("/").text
    assert "Sofort · weitere Regeln" in dash and " eigene Images" in dash  # in der Kachel gezählt, nicht im Bericht
    page = client.get(f"/container/{db_id}").text
    assert "Lücken im eigenen Image" in page and "eigenes Image" in client.get("/container").text


def test_trivy_errors_are_not_misread_as_private(cfg):
    """„permission denied“ aus dem Dateisystem ist kein privates Image (Fehler bei mealie)."""
    ref = "ghcr.io/mealie-recipes/mealie@sha256:" + "9" * 64
    msg = trivy.explain_error(cfg, ref, "2026-11-23T14:12:39Z\tFATAL\tFatal error\trun error: init error: WASM module "
                                        "error: module load error: module walk error: lstat /root/.trivy/modules: permission denied")
    assert "privat" not in msg.lower() and "/root/.trivy/modules" in msg
    msg = trivy.explain_error(cfg, ref, "remote error: GET https://ghcr.io/token?scope=x: DENIED: denied")
    assert "verweigert" in msg and "Private Registries" in msg
    msg = trivy.explain_error(cfg, ref, 'Get "https://pkg-containers.githubusercontent.com/ghcr1/blobs/sha256:1?hmac=REDACTED&se=REDACTED": Forbidden')
    assert "pkg-containers.githubusercontent.com" in msg and "REDACTED" not in msg
    assert "lokal gebaut" in trivy.explain_error(cfg, ref, "MANIFEST_UNKNOWN: manifest unknown")
    msg = trivy.explain_error(cfg, ref, 'Post "http://trivy:4954/twirp/trivy.cache.v1.Cache/MissingBlobs": dial tcp: '
                                        "lookup trivy on 127.0.0.11:53: no such host")
    assert "moni-trivy" in msg


def test_trivy_gets_writable_home(monkeypatch, tmp_path):
    import os
    locked = tmp_path / "root"
    locked.mkdir(mode=0o000)
    monkeypatch.setenv("HOME", str(locked))
    if os.access(locked, os.W_OK):  # als root greift die Sperre nicht – dann nur den Normalfall prüfen
        monkeypatch.setenv("HOME", "")
    env = trivy._base_env()
    assert os.access(env["HOME"], os.W_OK)


def test_push_log_links_ntfy_id_and_resend(dh, cfg, client, ntfy_calls):
    from app.models import NotificationLog, NotificationState

    with session_factory()() as s:
        dockhand.poll(s, cfg)
        web = s.query(Container).filter_by(name="web").one()
        web.stage, web.watch_all = 4, True  # eigene Image-Regel greift sicher
        s.commit()
        asyncio.run(rules.evaluate(s, cfg))
        entry = s.query(NotificationLog).filter(NotificationLog.subject == f"ctr:{web.id}").first()
        assert entry.ok and entry.ntfy_id == "abc" and entry.subject == f"ctr:{web.id}"
        state = s.query(NotificationState).filter_by(subject=f"ctr:{web.id}").first()
        assert state.log_id == entry.id
        log_id = entry.id
    page = client.get("/pushes").text
    assert f'id="push-{log_id}"' in page and "ntfy-ID" in page and "abc" in page
    assert f'href="/pushes#push-{log_id}"' in client.get("/").text  # Fund → Push
    n = len(ntfy_calls)
    r = client.post(f"/pushes/{log_id}/erneut")
    assert "Erneut gesendet" in r.text and len(ntfy_calls) == n + 1
    assert json.loads(ntfy_calls[-1].content)["title"].endswith("(erneut)")
