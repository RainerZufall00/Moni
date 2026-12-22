"""Scanner-Container: getrennte Trivy-Ausführung, Aufruf aus Moni per HTTP."""

import httpx
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app import scanner, trivy


def test_scanner_api(monkeypatch, tmp_path):
    calls = []

    def fake_execute(trivy_bin, kind, target, cache_dir, server="", creds=None):
        calls.append((kind, target, server, creds))
        if kind == "fs":
            files = sorted(str(p.relative_to(target)) for p in __import__("pathlib").Path(target).rglob("*") if p.is_file())
            return {"Results": [{"Target": f} for f in files]}
        if target.endswith(":kaputt"):
            raise trivy.ScanFailed("FATAL Fatal error: MANIFEST_UNKNOWN: manifest unknown")
        return {"Results": []}

    monkeypatch.setattr(scanner, "execute", fake_execute)
    c = TestClient(scanner.app)
    assert c.get("/healthz").json() == {"status": "ok"}
    r = c.post("/scan/image", json={"ref": "ghcr.io/me/app:1", "registries": {"ghcr.io": "me:ghp_x"}})
    assert r.json() == {"report": {"Results": []}}
    assert calls[-1] == ("image", "ghcr.io/me/app:1", "", {"ghcr.io": "me:ghp_x"})  # eigenständig, ohne Server
    assert "MANIFEST_UNKNOWN" in c.post("/scan/image", json={"ref": "ghcr.io/me/app:kaputt"}).json()["error"]
    assert c.post("/scan/image", json={"ref": "--help"}).status_code == 400  # keine Optionen einschleusen

    r = c.post("/scan/files", json={"files": {"App.xcodeproj/x/Package.resolved": "{}", "Podfile.lock": "PODS:"}})
    assert [x["Target"] for x in r.json()["report"]["Results"]] == ["App.xcodeproj/x/Package.resolved", "Podfile.lock"]
    for bad in ("../etc/passwd", "/abs/path", "a/../../b"):
        assert c.post("/scan/files", json={"files": {bad: "x"}}).status_code == 400


def test_moni_uses_scanner_and_falls_back(cfg, monkeypatch):
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return TestClient(scanner.app).post(request.url.path, content=request.content,
                                            headers={"content-type": "application/json"})

    monkeypatch.setattr(scanner, "execute", lambda *a, **k: {"Results": [], "Metadata": {"RepoDigests": ["x@sha256:1"]}})
    cfg.scanner_url = "http://scanner:8000"
    cfg.registry_auth = SecretStr('{"ghcr.io": "me:ghp_x"}')
    trivy.scanner_transport = httpx.MockTransport(lambda r: httpx.Response(**_to_kwargs(handler(r))))
    try:
        assert trivy.run_trivy(cfg, "ghcr.io/me/app:1")["Metadata"]["RepoDigests"] == ["x@sha256:1"]
        assert b'"ghcr.io":"me:ghp_x"' in seen[-1].content  # Zugang nur in diesem Aufruf
        assert trivy.run_trivy_files(cfg, {"Package.resolved": "{}"}) == {"Results": [], "Metadata": {"RepoDigests": ["x@sha256:1"]}}
    finally:
        trivy.scanner_transport = None

    # Kein Scanner im Netz (alte Compose) → Trivy-Client in Moni gegen den Trivy-Server
    def refused(request):
        raise httpx.ConnectError("Name or service not known", request=request)

    trivy.scanner_transport = httpx.MockTransport(refused)
    local = []
    monkeypatch.setattr(trivy, "execute", lambda *a, **k: local.append(a) or {"Results": []})
    try:
        # Standard: kein Trivy-Server → nie in Moni (bei den Zugangsdaten) scannen
        assert cfg.trivy_server == ""
        try:
            trivy.run_trivy(cfg, "alpine:3.20")
            raise AssertionError("ohne Scanner und Server muss ein Fehler kommen")
        except trivy.TrivyError as exc:
            assert "moni-scanner" in str(exc)
        assert not local
        # Nur ausdrücklich gesetzt (alte Compose): Trivy-Client in Moni gegen den Trivy-Server
        cfg.trivy_server = "http://trivy:4954"
        trivy.run_trivy(cfg, "alpine:3.20")
        assert local and local[-1][4] == cfg.trivy_server
    finally:
        trivy.scanner_transport = None


def _to_kwargs(resp) -> dict:
    return {"status_code": resp.status_code, "content": resp.content, "headers": {"content-type": resp.headers["content-type"]}}


def test_only_the_matching_registry_login_is_sent(cfg, monkeypatch):
    """Ein fremdes Image bekommt nie die Zugänge anderer Registries zu sehen."""
    cfg.trivy_server = "http://trivy:4954"  # ohne Scanner: Trivy-Client in Moni
    cfg.registry_auth = SecretStr('{"ghcr.io": "me:ghp_x", "index.docker.io": "me:dckr_x"}')
    seen = []
    monkeypatch.setattr(trivy, "execute", lambda *a, **k: seen.append(a[5]) or {"Results": []})
    for ref in ("ghcr.io/me/app:1", "nginx:1", "docker.io/evil/image@sha256:1", "quay.io/x/y:1"):
        trivy.run_trivy(cfg, ref)
    docker = {"index.docker.io": "me:dckr_x"}
    assert seen == [{"ghcr.io": "me:ghp_x"}, docker, docker, {}]
