"""PWA: Manifest und Service Worker (muss unter / liegen, damit sein Scope
die ganze App umfasst)."""

from fastapi import APIRouter
from fastapi.responses import JSONResponse, Response

from app import __version__
from app.templating import STATIC_DIR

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
    return JSONResponse(MANIFEST, media_type="application/manifest+json")


@router.get("/sw.js")
def service_worker():
    # Version einsetzen: ändert sich die Version, installiert der Browser den
    # Service Worker neu und verwirft den alten Cache.
    body = (STATIC_DIR / "js" / "sw.js").read_text().replace("__VERSION__", __version__)
    return Response(body, media_type="text/javascript",
                    headers={"Cache-Control": "no-cache", "Service-Worker-Allowed": "/"})
