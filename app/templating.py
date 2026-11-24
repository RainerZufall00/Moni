import hashlib
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import jinja2
from fastapi.templating import Jinja2Templates

from app import __version__, i18n
from app.i18n import N_
from app.config import get_config

TEMPLATES_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"


def _asset_version() -> str:
    """Prüfsumme über alle statischen Dateien: ändert sich CSS/JS, ändert sich die Adresse
    (?v=…) und der Service Worker – Browser und iOS-App laden dann garantiert neu."""
    digest = hashlib.sha256(__version__.encode())
    for path in sorted(p for p in STATIC_DIR.rglob("*") if p.is_file()):
        digest.update(str(path.relative_to(STATIC_DIR)).encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()[:12]


ASSET_VERSION = _asset_version()

templates = Jinja2Templates(env=jinja2.Environment(
    loader=jinja2.FileSystemLoader(str(TEMPLATES_DIR)), autoescape=True, extensions=["jinja2.ext.i18n"]))
# newstyle: {{ _("Text %(n)s", n=x) }} – Variablen werden escaped, der Text selbst gilt als sicher.
# Deshalb in Templates _() nur mit festen Texten aufrufen, nie mit Werten aus Daten.
templates.env.install_gettext_callables(i18n.gettext, i18n.ngettext, newstyle=True)
templates.env.policies["ext.i18n.trimmed"] = True  # Leerraum in {% trans %}-Blöcken zusammenfassen

NAV = [
    {"id": "risk", "href": "/", "label": N_("Risiko"), "icon": "shield-alert"},
    {"id": "systems", "href": "/systeme", "label": N_("Systeme"), "icon": "server"},
    {"id": "containers", "href": "/container", "label": N_("Container"), "icon": "box"},
    {"id": "pushes", "href": "/pushes", "label": N_("Pushes"), "icon": "bell"},
    {"id": "settings", "href": "/einstellungen", "label": N_("Einstellungen"), "icon": "sliders"},
]

WEEKDAYS = [N_("Mo"), N_("Di"), N_("Mi"), N_("Do"), N_("Fr"), N_("Sa"), N_("So")]
MONTHS_EN = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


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
        return i18n.gettext("heute {time}").format(time=hm)
    if day == today - timedelta(days=1):
        return i18n.gettext("gestern {time}").format(time=hm)
    if day == today + timedelta(days=1):
        return i18n.gettext("morgen {time}").format(time=hm)
    if today < day < today + timedelta(days=7):
        return f"{WEEKDAYS[local.weekday()]} {hm}"
    if i18n.current() == "en":
        return f"{MONTHS_EN[local.month - 1]} {local.day}, {hm}"
    return local.strftime("%d.%m. %H:%M")


def ago(value: datetime | None) -> str:
    """Relative Dauer: 'vor 5 min', 'vor 3 h', 'vor 2 Tagen'."""
    if value is None:
        return "–"
    if value.tzinfo is None:
        value = value.replace(tzinfo=ZoneInfo("UTC"))
    seconds = (datetime.now(ZoneInfo("UTC")) - value).total_seconds()
    if seconds < 90:
        return i18n.gettext("gerade eben")
    if seconds < 3600:
        return i18n.gettext("vor {n} min").format(n=int(seconds // 60))
    if seconds < 48 * 3600:
        return i18n.gettext("vor {n} h").format(n=int(seconds // 3600))
    return i18n.gettext("vor {n} Tagen").format(n=int(seconds // 86400))


def de_number(value: float | int) -> str:
    """Zahl im Format der aktiven Sprache (Deutsch: Komma, Englisch: Punkt)."""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    return str(value) if i18n.current() == "en" else str(value).replace(".", ",")


def thousands(value: int) -> str:
    """12345 → „12.345“ (Deutsch) bzw. „12,345“ (Englisch)."""
    text = f"{int(value):,}"
    return text if i18n.current() == "en" else text.replace(",", ".")


def safe_url(value: str | None) -> str:
    """Nur http(s)-Links aus fremden Quellen (RSS, Advisories) übernehmen."""
    value = (value or "").strip()
    return value if value.lower().startswith(("https://", "http://")) else "#"


templates.env.filters["local_dt"] = local_dt
templates.env.filters["safe_url"] = safe_url
templates.env.filters["de_number"] = de_number
templates.env.filters["ago"] = ago
templates.env.filters["thousands"] = thousands
templates.env.globals["version"] = ASSET_VERSION
templates.env.globals["nav"] = NAV
templates.env.globals["lang"] = i18n.current
templates.env.globals["languages"] = i18n.LANGUAGES
