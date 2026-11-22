from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from fastapi.templating import Jinja2Templates

from app import __version__
from app.config import get_config

TEMPLATES_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

NAV = [
    {"id": "risk", "href": "/", "label": "Risiko", "icon": "shield-alert"},
    {"id": "systems", "href": "/systeme", "label": "Systeme", "icon": "server"},
    {"id": "containers", "href": "/container", "label": "Container", "icon": "box"},
    {"id": "pushes", "href": "/pushes", "label": "Pushes", "icon": "bell"},
    {"id": "settings", "href": "/einstellungen", "label": "Einstellungen", "icon": "sliders"},
]

WEEKDAYS = ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"]


def _tz() -> ZoneInfo:
    return ZoneInfo(get_config().timezone)


def local_dt(value: datetime | None) -> str:
    """Zeitpunkt relativ zu heute: 'heute 07:00', 'gestern 18:05', '17.11. 06:12'."""
    if value is None:
        return "–"
    if value.tzinfo is None:
        value = value.replace(tzinfo=ZoneInfo("UTC"))
    local = value.astimezone(_tz())
    today = datetime.now(_tz()).date()
    day = local.date()
    hm = local.strftime("%H:%M")
    if day == today:
        return f"heute {hm}"
    if day == today - timedelta(days=1):
        return f"gestern {hm}"
    if day == today + timedelta(days=1):
        return f"morgen {hm}"
    if today < day < today + timedelta(days=7):
        return f"{WEEKDAYS[local.weekday()]} {hm}"
    return local.strftime("%d.%m. %H:%M")


def ago(value: datetime | None) -> str:
    """Relative Dauer: 'vor 5 min', 'vor 3 h', 'vor 2 Tagen'."""
    if value is None:
        return "–"
    if value.tzinfo is None:
        value = value.replace(tzinfo=ZoneInfo("UTC"))
    seconds = (datetime.now(ZoneInfo("UTC")) - value).total_seconds()
    if seconds < 90:
        return "gerade eben"
    if seconds < 3600:
        return f"vor {int(seconds // 60)} min"
    if seconds < 48 * 3600:
        return f"vor {int(seconds // 3600)} h"
    return f"vor {int(seconds // 86400)} Tagen"


def de_number(value: float | int) -> str:
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    return str(value).replace(".", ",")


def safe_url(value: str | None) -> str:
    """Nur http(s)-Links aus fremden Quellen (RSS, Advisories) übernehmen."""
    value = (value or "").strip()
    return value if value.lower().startswith(("https://", "http://")) else "#"


templates.env.filters["local_dt"] = local_dt
templates.env.filters["safe_url"] = safe_url
templates.env.filters["de_number"] = de_number
templates.env.filters["ago"] = ago
templates.env.globals["version"] = __version__
templates.env.globals["nav"] = NAV
