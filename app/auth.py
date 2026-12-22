"""Login per OIDC (Pocket ID) – gilt für alle Zugriffe, auch aus dem LAN.

Die Sitzung liegt in einem signierten Cookie (Starlette SessionMiddleware).
Sie hält standardmäßig 30 Tage, weil iOS die installierte PWA vom Safari-
Speicher trennt und man sich dort sonst ständig neu anmelden müsste.
"""

import logging
from typing import Any
from urllib.parse import quote, urlsplit

from authlib.integrations.base_client.errors import OAuthError
from authlib.integrations.starlette_client import OAuth
from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response

from app.config import Config, get_config
from app.i18n import _

log = logging.getLogger(__name__)

router = APIRouter()
oauth = OAuth()
_registered = False

DEV_USER = {"sub": "dev", "name": "Admin", "email": "", "groups": []}


class NotAuthenticated(Exception):
    pass


def _client(cfg: Config):
    global _registered
    if not _registered:
        kwargs: dict[str, Any] = {
            "client_id": cfg.oidc_client_id,
            "server_metadata_url": f"{cfg.oidc_issuer.rstrip('/')}/.well-known/openid-configuration",
            "client_kwargs": {"scope": cfg.oidc_scopes, "code_challenge_method": "S256"},
        }
        secret = cfg.oidc_client_secret.get_secret_value()
        if secret:
            kwargs["client_secret"] = secret
        else:  # öffentlicher Client, nur PKCE
            kwargs["client_kwargs"]["token_endpoint_auth_method"] = "none"
        oauth.register("pocketid", **kwargs)
        _registered = True
    return oauth.pocketid


def optional_user(request: Request, cfg: Config = Depends(get_config)) -> dict | None:
    if cfg.auth_disabled:
        return DEV_USER
    user = request.session.get("user")
    # Auch für bestehende Sitzungen prüfen: Die Gruppe kann nach dem Login vorgeschrieben worden sein
    if user and cfg.allowed_groups and not cfg.allowed_groups.intersection(user.get("groups") or []):
        return None
    return user


def current_user(request: Request, cfg: Config = Depends(get_config)) -> dict:
    user = optional_user(request, cfg)
    if not user:
        raise NotAuthenticated()
    return user


def safe_next(value: str | None) -> str:
    """Nur relative Pfade auf dieser Seite zulassen (kein Open Redirect)."""
    if not value:
        return "/"
    parts = urlsplit(value)
    if parts.scheme or parts.netloc or not value.startswith("/") or value.startswith("//"):
        return "/"
    return value


def callback_url(request: Request, cfg: Config) -> str:
    if cfg.base_url:
        return f"{cfg.base_url.rstrip('/')}/auth/callback"
    return str(request.url_for("auth_callback"))


def not_authenticated_response(request: Request) -> Response:
    if request.url.path.startswith("/api/"):
        return Response('{"detail":"Nicht angemeldet"}', status_code=401, media_type="application/json")
    target = request.url.path
    if request.url.query:
        target += f"?{request.url.query}"
    login = f"/login?next={quote(target)}" if target != "/" else "/login"
    if request.headers.get("HX-Request"):
        return Response(status_code=204, headers={"HX-Redirect": login})
    return RedirectResponse(login, status_code=303)


@router.get("/auth/start", include_in_schema=False)
async def auth_start(request: Request, next: str | None = None, cfg: Config = Depends(get_config)):
    if cfg.auth_disabled:
        return RedirectResponse("/", status_code=303)
    request.session["next"] = safe_next(next)
    return await _client(cfg).authorize_redirect(request, callback_url(request, cfg))


@router.get("/auth/callback", name="auth_callback", include_in_schema=False)
async def auth_callback(request: Request, cfg: Config = Depends(get_config)):
    try:
        token = await _client(cfg).authorize_access_token(request)
    except OAuthError as exc:
        log.warning("OIDC-Fehler: %s", exc)
        return RedirectResponse("/login?error=oidc", status_code=303)

    info = token.get("userinfo") or {}
    groups = info.get("groups") or []
    if isinstance(groups, str):
        groups = [groups]
    allowed = cfg.allowed_groups
    if allowed and not allowed.intersection(groups):
        log.warning("Anmeldung abgelehnt für %s: keine erlaubte Gruppe", info.get("sub"))
        request.session.clear()
        return RedirectResponse("/login?error=forbidden", status_code=303)

    _remember_language(request)
    nxt = safe_next(request.session.pop("next", None))
    request.session["user"] = {
        "sub": info.get("sub"),
        "name": info.get("name") or info.get("preferred_username") or info.get("email") or _("Benutzer"),
        "email": info.get("email") or "",
        "groups": list(groups),
    }
    return RedirectResponse(nxt, status_code=303)


def _remember_language(request: Request) -> None:
    """Browsersprache beim Login merken – Pushes nutzen sie bei Sprache „automatisch“."""
    from app import i18n
    from app.db import session_factory
    from app.settings import remember_browser_language

    try:
        with session_factory()() as session:
            remember_browser_language(session, i18n.pick(request.headers.get("accept-language")))
    except Exception:  # noqa: BLE001 - Login nie daran scheitern lassen
        log.exception("Browsersprache nicht gespeichert")


@router.post("/logout", include_in_schema=False)
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login?logged_out=1", status_code=303)
