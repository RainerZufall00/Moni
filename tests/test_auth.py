import html
import re
import time
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from app import auth
from app.main import create_app

METADATA = {
    "issuer": "https://id.example.org",
    "authorization_endpoint": "https://id.example.org/authorize",
    "token_endpoint": "https://id.example.org/api/oidc/token",
    "jwks_uri": "https://id.example.org/.well-known/jwks.json",
    "_loaded_at": time.time(),
}


@pytest.fixture
def oidc_client(cfg, monkeypatch):
    cfg.auth_disabled = False
    cfg.oidc_issuer = "https://id.example.org"
    cfg.oidc_client_id = "moni"
    cfg.oidc_allowed_groups = "homelab-admins"
    cfg.base_url = "https://moni.example.org"
    auth._registered = False
    auth.oauth._registry.clear()
    auth.oauth._clients.clear()
    client = auth._client(cfg)
    client.server_metadata.update(METADATA)
    app = create_app(cfg, start_scheduler=False)
    with TestClient(app, follow_redirects=False, base_url="https://moni.example.org") as c:
        yield c, client


def test_start_redirects_to_pocket_id_with_pkce(oidc_client):
    c, _ = oidc_client
    r = c.get("/auth/start?next=/einstellungen")
    assert r.status_code == 302
    url = urlsplit(r.headers["location"])
    assert f"{url.scheme}://{url.netloc}{url.path}" == "https://id.example.org/authorize"
    q = parse_qs(url.query)
    assert q["client_id"] == ["moni"]
    assert q["redirect_uri"] == ["https://moni.example.org/auth/callback"]
    assert q["code_challenge_method"] == ["S256"]
    assert "groups" in q["scope"][0]


def _fake_token(monkeypatch, client, userinfo):
    async def fake(request, **kwargs):
        return {"access_token": "x", "userinfo": userinfo}

    monkeypatch.setattr(client, "authorize_access_token", fake)


def test_callback_logs_in_member_and_returns_to_next(oidc_client, monkeypatch):
    c, client = oidc_client
    c.get("/auth/start?next=/einstellungen")
    _fake_token(monkeypatch, client, {"sub": "u1", "name": "Admin", "email": "a@example.org",
                                      "groups": ["homelab-admins"]})
    r = c.get("/auth/callback?code=abc&state=xyz")
    assert r.status_code == 303
    assert r.headers["location"] == "/einstellungen"
    assert c.get("/einstellungen").status_code == 200
    assert c.get("/api/v1/me").json()["name"] == "Admin"

    r = c.post("/logout")
    assert r.headers["location"] == "/login?logged_out=1"
    assert c.get("/einstellungen").status_code == 303


def test_callback_rejects_user_without_group(oidc_client, monkeypatch):
    c, client = oidc_client
    _fake_token(monkeypatch, client, {"sub": "u2", "name": "Gast", "groups": ["family"]})
    r = c.get("/auth/callback?code=abc&state=xyz")
    assert r.headers["location"] == "/login?error=forbidden"
    assert c.get("/").status_code == 303


@pytest.mark.parametrize("value,expected", [
    ("/einstellungen", "/einstellungen"),
    ("https://evil.example/", "/"),
    ("//evil.example/x", "/"),
    ("einstellungen", "/"),
    (None, "/"),
])
def test_safe_next(value, expected):
    assert auth.safe_next(value) == expected


def test_group_restriction_applies_to_existing_sessions(oidc_client, monkeypatch):
    """Wird die Gruppe erst später verlangt, endet der Zugriff bestehender Sitzungen sofort."""
    c, client = oidc_client
    app_cfg = c.app.state.cfg
    app_cfg.oidc_allowed_groups = ""
    _fake_token(monkeypatch, client, {"sub": "u2", "name": "Gast", "groups": ["family"]})
    c.get("/auth/callback?code=abc&state=xyz")
    assert c.get("/einstellungen").status_code == 200

    app_cfg.oidc_allowed_groups = "homelab-admins"
    r = c.get("/einstellungen")
    assert r.status_code == 303 and r.headers["location"].startswith("/login")
    assert c.get("/api/v1/me").status_code == 401
    assert c.get("/login").status_code == 200  # keine Endlosschleife zwischen Login und Startseite

    app_cfg.oidc_allowed_groups = "homelab-admins, family"  # Gruppe passt wieder: kein neuer Login nötig
    assert c.get("/einstellungen").status_code == 200


def test_login_returns_to_page_with_all_parameters(oidc_client, monkeypatch):
    c, client = oidc_client
    r = c.get("/einrichtung?a=1&entfernt=x")
    page = c.get(r.headers["location"]).text
    start = re.search(r'href="(/auth/start[^"]*)"', page).group(1)
    c.get(html.unescape(start))
    _fake_token(monkeypatch, client, {"sub": "u1", "name": "A", "groups": ["homelab-admins"]})
    assert c.get("/auth/callback?code=abc&state=xyz").headers["location"] == "/einrichtung?a=1&entfernt=x"
