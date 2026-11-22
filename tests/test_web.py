import json

from fastapi.testclient import TestClient

from app.main import create_app


def test_pages_render(client):
    for path in ["/", "/systeme", "/container", "/pushes", "/einstellungen", "/login", "/offline"]:
        r = client.get(path)
        assert r.status_code == 200, path
        assert "<!doctype html>" in r.text.lower()


def test_dashboard_shows_settings_thresholds(client):
    r = client.get("/")
    assert "Risikoübersicht" in r.text
    assert "CVSS ≥ 9 oder EPSS ≥ 10 %" in r.text


def test_security_headers(client):
    r = client.get("/")
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"


def test_foreign_origin_post_rejected(client):
    r = client.post("/einstellungen", data={}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


def test_pwa_manifest_and_sw(client):
    m = client.get("/manifest.webmanifest")
    assert m.headers["content-type"].startswith("application/manifest+json")
    data = m.json()
    assert data["display"] == "standalone"
    assert {i["sizes"] for i in data["icons"]} == {"192x192", "512x512"}
    sw = client.get("/sw.js")
    assert "__VERSION__" not in sw.text
    assert sw.headers["service-worker-allowed"] == "/"
    for icon in data["icons"]:
        assert client.get(icon["src"]).status_code == 200
    assert client.get("/static/icons/apple-touch-icon.png").status_code == 200


def test_login_required_when_auth_enabled(cfg):
    cfg.auth_disabled = False
    cfg.oidc_issuer = "https://id.example.org"
    cfg.oidc_client_id = "moni"
    app = create_app(cfg, start_scheduler=False)
    with TestClient(app, follow_redirects=False) as c:
        r = c.get("/einstellungen")
        assert r.status_code == 303
        assert r.headers["location"] == "/login?next=/einstellungen"

        r = c.get("/", headers={"HX-Request": "true"})
        assert r.headers["hx-redirect"] == "/login"

        r = c.get("/api/v1/settings")
        assert r.status_code == 401

        assert c.get("/api/v1/health").status_code == 200
        assert c.get("/healthz").status_code == 200
        assert c.get("/login").status_code == 200
        assert c.get("/manifest.webmanifest").status_code == 200
        assert c.get("/offline").status_code == 200


def test_openapi_available(client):
    spec = client.get("/api/openapi.json").json()
    assert "/api/v1/settings" in spec["paths"]
    assert json.dumps(spec)  # serialisierbar
