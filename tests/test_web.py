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
    # Cache-Busting: CSS/JS-Adressen und Service Worker tragen die Prüfsumme der Dateien
    from app.templating import ASSET_VERSION
    assert f"moni-shell-${{VERSION}}" in sw.text and f'"{ASSET_VERSION}"' in sw.text
    assert f"/static/css/app.css?v={ASSET_VERSION}" in client.get("/einstellungen").text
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


def test_openapi_requires_login(cfg):
    cfg.auth_disabled = False
    cfg.oidc_issuer, cfg.oidc_client_id = "https://id.example.org", "moni"
    with TestClient(create_app(cfg, start_scheduler=False), follow_redirects=False) as c:
        assert c.get("/api/openapi.json").status_code == 401


def test_safe_url_and_trivy_ref_validation(cfg):
    import pytest

    from app import trivy
    from app.templating import safe_url

    assert safe_url("javascript:alert(1)") == "#" and safe_url("https://x.org/a") == "https://x.org/a"
    for bad in ("--output=/data/x", "-x", "alpine;rm -rf /", ""):
        with pytest.raises(trivy.TrivyError):
            trivy.run_trivy(cfg, bad)


def test_housekeeping_keeps_notification_state(client):
    from datetime import timedelta

    from app.db import session_factory
    from app.housekeeping import cleanup
    from app.models import NotificationLog, NotificationState, utcnow

    with session_factory()() as s:
        s.add(NotificationLog(kind="test", priority=3, title="alt", created_at=utcnow() - timedelta(days=200)))
        s.add(NotificationLog(kind="test", priority=3, title="neu"))
        s.add(NotificationState(subject="host:1", item="CVE-1", level="kev", notified_at=utcnow() - timedelta(days=900)))
        s.commit()
        assert cleanup(s)["pushes"] == 1
        assert [n.title for n in s.query(NotificationLog)] == ["neu"]
        assert s.query(NotificationState).count() == 1


def test_api_docs_load_only_pinned_scripts(client):
    """Swagger kommt vom CDN: feste Version und Prüfsumme, sonst liefe ein manipuliertes Skript in der Sitzung."""
    import re

    page = client.get("/api/docs").text
    tags = re.findall(r"<(?:script|link)\b[^>]*https://cdn[^>]*>", page)
    assert len(tags) == 2
    for tag in tags:
        assert re.search(r"swagger-ui-dist@\d+\.\d+\.\d+/", tag)
        assert re.search(r'integrity="sha384-[A-Za-z0-9+/=]{64}" crossorigin="anonymous"', tag)
