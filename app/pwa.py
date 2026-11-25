"""PWA: Manifest und Service Worker (muss unter / liegen, damit sein Scope
die ganze App umfasst)."""

from fastapi import APIRouter
from fastapi.responses import JSONResponse, Response

from app.templating import ASSET_VERSION, STATIC_DIR

router = APIRouter(include_in_schema=False)

MANIFEST = {
    "name": "Moni – Homelab-Updates",
    "short_name": "Moni",
    "description": "Ausstehende Updates und Sicherheitslücken im Homelab",
    "lang": "de",
    "start_url": "/",
    "scope": "/",
    "display": "standalone",
    "orientation": "any",
    "background_color": "#0f172a",
    "theme_color": "#0f172a",
    "icons": [
        {"src": "/static/icons/icon-192.png", "sizes": "192x192", "type": "image/png"},
        {"src": "/static/icons/icon-512.png", "sizes": "512x512", "type": "image/png"},
        {"src": "/static/icons/icon-maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
    ],
}


@router.get("/manifest.webmanifest")
def manifest():
    from app import i18n

    data = {**MANIFEST, "lang": i18n.current(), "name": i18n.gettext("Moni – Homelab-Updates"),
            "description": i18n.gettext("Ausstehende Updates und Sicherheitslücken im Homelab")}
    return JSONResponse(data, media_type="application/manifest+json")


@router.get("/sw.js")
def service_worker():
    # Version einsetzen: ändert sich die Version, installiert der Browser den
    # Service Worker neu und verwirft den alten Cache.
    body = (STATIC_DIR / "js" / "sw.js").read_text().replace("__VERSION__", ASSET_VERSION)
    return Response(body, media_type="text/javascript",
                    headers={"Cache-Control": "no-cache", "Service-Worker-Allowed": "/"})
