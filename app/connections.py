"""Verbindungen zu den Quellen – in der Oberfläche gepflegt statt per Umgebungsvariable.

Gespeichert als JSON in ``settings`` (Schlüssel ``connections``); Tokens und Passwörter
verschlüsselt (siehe ``secretbox``). Leere Felder fallen auf die Umgebungsvariablen zurück,
damit bestehende Installationen mit ``.env``/Docker-Secrets weiter funktionieren.

``effective_config()`` liefert die Konfiguration aus Umgebung + Oberfläche; alle Abfragen
und Seiten arbeiten damit.
"""

import json
import logging
import re
from typing import Any

import httpx
from pydantic import BaseModel, Field, SecretStr, field_validator
from sqlalchemy.orm import Session

from app import secretbox
from app.i18n import _, ngettext
from app.config import Config
from app.models import SettingRow

log = logging.getLogger(__name__)

KEY = "connections"
CHECK_TIMEOUT = 10
_URL_RE = re.compile(r"^https?://[A-Za-z0-9.\-_:\[\]/]+$")


def _url(v: str) -> str:
    v = (v or "").strip().rstrip("/")
    if v and not _URL_RE.match(v):
        raise ValueError(_("Adresse mit http:// oder https:// angeben, z. B. https://192.168.33.10:8006"))
    return v


class Source(BaseModel):
    url: str = ""
    verify_tls: bool = True

    @field_validator("url")
    @classmethod
    def _check_url(cls, v: str) -> str:
        return _url(v)


class Proxmox(Source):
    token: str = ""  # verschlüsselt
    ca: str = ""  # verschlüsselt (PEM)


class HomeAssistant(Source):
    token: str = ""


class Synology(Source):
    user: str = ""
    password: str = ""


class Dockhand(Source):
    token: str = ""
    auth_header: str = ""
    auth_prefix: str = ""


_HOST_RE = re.compile(r"^[a-z0-9.-]+(:[0-9]{1,5})?$")


class Registry(BaseModel):
    """Zugang zu einer privaten Container-Registry (nur lesen), für Trivy."""

    host: str
    user: str = ""
    token: str = ""

    @field_validator("host")
    @classmethod
    def _check_host(cls, v: str) -> str:
        v = v.strip().lower().removeprefix("https://").removeprefix("http://").split("/", 1)[0]
        v = {"index.docker.io": "docker.io", "registry-1.docker.io": "docker.io", "hub.docker.com": "docker.io"}.get(v, v)
        if not _HOST_RE.match(v):
            raise ValueError(_("Registry: nur der Hostname, z. B. ghcr.io"))
        return v


_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")


class GitHub(BaseModel):
    token: str = ""
    repos: list[str] = Field(default_factory=list, max_length=200)  # owner/name

    @field_validator("repos")
    @classmethod
    def _check_repos(cls, v: list[str]) -> list[str]:
        return sorted({r.strip() for r in v if _REPO_RE.match(r.strip())})


class Connections(BaseModel):
    ntfy_token: str = ""
    nvd_api_key: str = ""
    proxmox: Proxmox = Proxmox()
    homeassistant: HomeAssistant = HomeAssistant()
    synology: Synology = Synology()
    dockhand: Dockhand = Dockhand()
    trivy_server: str = ""
    scans_per_run: int | None = Field(default=None, ge=1, le=200)
    registries: list[Registry] = Field(default_factory=list)
    github: GitHub = GitHub()

    @field_validator("trivy_server")
    @classmethod
    def _check_trivy(cls, v: str) -> str:
        return _url(v)


# (Abschnitt, Feld) der verschlüsselten Werte
SECRET_FIELDS = [(None, "ntfy_token"), (None, "nvd_api_key"), ("proxmox", "token"), ("proxmox", "ca"),
                 ("homeassistant", "token"), ("synology", "password"), ("dockhand", "token"),
                 ("github", "token")]


def _walk(data: dict, fn) -> dict:
    out = {k: (dict(v) if isinstance(v, dict) else v) for k, v in data.items()}
    for section, name in SECRET_FIELDS:
        target = out if section is None else out.setdefault(section, {})
        if target.get(name):
            target[name] = fn(target[name])
    out["registries"] = [{**r, "token": fn(r["token"]) if r.get("token") else ""}
                         for r in out.get("registries") or [] if isinstance(r, dict)]
    return out


def load(session: Session, cfg: Config) -> Connections:
    row = session.get(SettingRow, KEY)
    if row is None:
        return Connections()
    try:
        return Connections.model_validate(_walk(row.value, lambda v: secretbox.decrypt(cfg, v)))
    except ValueError:
        log.exception("Gespeicherte Verbindungen ungültig – ignoriert")
        return Connections()


def save(session: Session, cfg: Config, conn: Connections) -> None:
    data = _walk(conn.model_dump(), lambda v: secretbox.encrypt(cfg, v))
    row = session.get(SettingRow, KEY)
    if row is None:
        session.add(SettingRow(key=KEY, value=data))
    else:
        row.value = data
    session.commit()


def overrides(conn: Connections) -> dict[str, Any]:
    """Nur gesetzte Werte überschreiben die Umgebung."""
    o: dict[str, Any] = {}

    def put(field: str, value, secret: bool = False):
        if value not in ("", None):
            o[field] = SecretStr(value) if secret else value

    put("ntfy_token", conn.ntfy_token, True)
    put("nvd_api_key", conn.nvd_api_key, True)
    for prefix, src in (("proxmox", conn.proxmox), ("ha", conn.homeassistant),
                        ("synology", conn.synology), ("dockhand", conn.dockhand)):
        if src.url:  # Quelle in der Oberfläche eingerichtet → auch TLS-Einstellung von dort
            o[f"{prefix}_url"] = src.url
            o[f"{prefix}_verify_tls"] = src.verify_tls
    put("proxmox_token", conn.proxmox.token, True)
    put("proxmox_ca", conn.proxmox.ca.strip(), True)
    put("ha_token", conn.homeassistant.token, True)
    put("synology_user", conn.synology.user)
    put("synology_password", conn.synology.password, True)
    put("dockhand_token", conn.dockhand.token, True)
    put("github_token", conn.github.token, True)
    put("dockhand_auth_header", conn.dockhand.auth_header)
    put("dockhand_auth_prefix", conn.dockhand.auth_prefix)
    put("trivy_server", conn.trivy_server)
    put("scans_per_run", conn.scans_per_run)
    if conn.registries:
        o["registry_auth"] = {r.host: f"{r.user}:{r.token}" for r in conn.registries if r.user and r.token}
    return o


def effective_config(session: Session, base: Config) -> Config:
    conn = load(session, base)
    o = overrides(conn)
    # Weicht die Adresse aus der Oberfläche von der aus der Umgebung ab, gelten die
    # Zugangsdaten aus der Umgebung (Docker-Secrets) nicht für sie.
    for section, names in CREDENTIALS.items():
        src = getattr(conn, section)
        if src.url and _norm(src.url) != _env_url(base, section):
            for name in names:
                if not getattr(src, name):
                    o[f"{ENV_PREFIX[section]}_{name}"] = SecretStr("")
    from app.settings import load_settings

    ntfy_url = _norm(load_settings(session).ntfy.url)
    if ntfy_url and ntfy_url != _norm(base.ntfy_url) and not conn.ntfy_token:
        o["ntfy_token"] = SecretStr("")
    if "registry_auth" in o:  # Umgebung + Oberfläche zusammenführen, Oberfläche gewinnt
        o["registry_auth"] = SecretStr(json.dumps({**base.registry_credentials(), **o["registry_auth"]}))
    return base.model_copy(update=o)


# ---------------------------------------------------------------------------
# Formular
# ---------------------------------------------------------------------------

FIELDS = {
    "proxmox": ["url", "verify_tls", "token", "ca"],
    "homeassistant": ["url", "verify_tls", "token"],
    "synology": ["url", "verify_tls", "user", "password"],
    "dockhand": ["url", "verify_tls", "token", "auth_header", "auth_prefix"],
    "general": ["ntfy_token", "nvd_api_key", "trivy_server", "scans_per_run"],
}
SECRETS = {"token", "ca", "password", "ntfy_token", "nvd_api_key"}


# Zugangsdaten gehören zu genau einer Adresse. Ändert sich die Adresse, werden sie nicht
# mitgenommen – sonst könnte jeder Angemeldete die Adresse auf einen eigenen Server stellen
# und sich die gespeicherten Tokens/Passwörter schicken lassen.
CREDENTIALS = {"proxmox": ("token",), "homeassistant": ("token",), "synology": ("password",),
               "dockhand": ("token",)}
ENV_PREFIX = {"proxmox": "proxmox", "homeassistant": "ha", "synology": "synology", "dockhand": "dockhand"}


def _norm(url: str | None) -> str:
    return (url or "").strip().rstrip("/")


def _env_url(base: Config | None, section: str) -> str:
    return _norm(getattr(base, f"{ENV_PREFIX[section]}_url", "")) if base is not None else ""


def url_moved(conn: Connections, section: str, form, base: Config | None = None) -> bool:
    """Ändert das Formular die wirksame Adresse einer Quelle, für die schon eine Adresse galt?"""
    key = f"{section}.url"
    if section not in CREDENTIALS or key not in form:
        return False
    before = _norm(getattr(conn, section).url) or _env_url(base, section)
    after = _norm(str(form.get(key, ""))) or _env_url(base, section)
    return bool(before) and after != before


def apply_form(conn: Connections, section: str, form, base: Config | None = None) -> Connections:
    """Formular eines Abschnitts übernehmen. Leere Geheimnis-Felder behalten den alten Wert,
    außer „löschen“ ist angehakt – oder die Adresse ändert sich (dann neu eintragen)."""
    moved = url_moved(conn, section, form, base)
    data = conn.model_dump()
    target = data if section == "general" else data[section]
    for name in FIELDS[section]:
        key = f"{section}.{name}"
        if name != "verify_tls" and key not in form and f"{key}.clear" not in form:
            continue  # Feld nicht im Formular (z. B. Teilformular) → unverändert lassen
        if name == "verify_tls":
            target[name] = key in form
        elif name in SECRETS:
            value = str(form.get(key, "")).strip()
            if f"{key}.clear" in form:
                target[name] = ""
            elif value:
                target[name] = value
        elif name == "scans_per_run":
            value = str(form.get(key, "")).strip()
            target[name] = int(value) if value.isdigit() else None
        else:
            target[name] = str(form.get(key, "")).strip()
    if moved:
        for name in CREDENTIALS[section]:
            if not str(form.get(f"{section}.{name}", "")).strip():
                target[name] = ""
    return Connections.model_validate(data)


# ---------------------------------------------------------------------------
# Verbindung prüfen
# ---------------------------------------------------------------------------


def check(section: str, cfg: Config) -> tuple[bool, str]:
    """Kurze Probe-Abfrage mit der wirksamen Konfiguration."""
    try:
        if section == "proxmox":
            if not cfg.proxmox_configured:
                return False, _("Adresse und Token fehlen")
            from app import proxmox

            with proxmox.client(cfg, timeout=CHECK_TIMEOUT) as c:
                nodes = proxmox._get(c, "/nodes") or []
            return True, _("Verbunden") + " – " + ngettext("{n} Knoten", "{n} Knoten", len(nodes)).format(n=len(nodes))
        if section == "homeassistant":
            if not cfg.ha_configured:
                return False, _("Adresse und Token fehlen")
            from app import homeassistant

            state = homeassistant.fetch(cfg, timeout=CHECK_TIMEOUT)
            seen = {u["component"] for u in state.updates}
            missing = [n for n, k in (("Supervisor", "supervisor"), ("OS", "os")) if k not in seen]
            msg = _("Verbunden") + " – " + _("Home Assistant {version}, {n} Update-Einträge").format(
                version=state.core_version, n=len(state.updates))
            if missing:
                msg += " " + _("(nicht sichtbar: {what} – ggf. Admin-Rechte nötig)").format(what=", ".join(missing))
            return True, msg
        if section == "synology":
            if not cfg.synology_configured:
                return False, _("Adresse, Benutzer und Passwort fehlen")
            from app import synology

            data = synology.fetch(cfg, timeout=CHECK_TIMEOUT)
            return True, (_("Verbunden") + f" – {data['info'].get('model', 'NAS')}, {data['info'].get('version_string', '')}").strip(", ")
        if section == "dockhand":
            if not cfg.dockhand_configured:
                return False, _("Adresse und Token fehlen")
            from app import dockhand

            with dockhand.client(cfg, timeout=CHECK_TIMEOUT) as c:
                envs = dockhand.as_list(dockhand._get(c, "/api/environments"), "environments")
            return True, _("Verbunden") + " – " + ngettext("{n} Umgebung", "{n} Umgebungen", len(envs)).format(n=len(envs))
        if section == "registries":
            creds = cfg.registry_credentials()
            if not creds:
                return False, _("Keine Registry eingetragen")
            results = [(host, *registry_login(host, auth)) for host, auth in creds.items()]
            failed = [f"{h}: {m}" for h, ok, m in results if not ok]
            if failed:
                return False, "; ".join(failed)
            return True, _("Anmeldung erfolgreich bei {hosts}").format(hosts=", ".join(r[0] for r in results))
        if section == "github":
            from app import repos

            if not cfg.github_token.get_secret_value():
                return False, _("Kein Token eingetragen")
            available = repos.list_accessible(cfg.github_token.get_secret_value(), timeout=CHECK_TIMEOUT)
            return True, _("Verbunden") + " – " + _("{n} Repositories lesbar").format(n=len(available))
        if section == "nvd":
            key = cfg.nvd_api_key.get_secret_value()
            if not key:
                return False, _("Kein Key eingetragen")
            resp = httpx.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                             params={"cveId": "CVE-2021-44228"}, headers={"apiKey": key}, timeout=CHECK_TIMEOUT)
            if resp.status_code in (401, 403, 404):
                return False, _("HTTP {code}: Die NVD lehnt den Key ab").format(code=resp.status_code)
            resp.raise_for_status()
            return True, _("Key gültig – die NVD antwortet")
        return True, _("Gespeichert")
    except Exception as exc:  # noqa: BLE001 - jede Fehlermeldung anzeigen
        return False, str(exc)[:300]


def registry_login(host: str, auth: str) -> tuple[bool, str]:
    """Anmeldung an einer Registry nach dem Docker-Registry-Protokoll prüfen (nur lesen)."""
    user, _sep, token = auth.partition(":")
    api = "registry-1.docker.io" if host == "docker.io" else host
    try:
        with httpx.Client(timeout=CHECK_TIMEOUT) as c:
            resp = c.get(f"https://{api}/v2/", auth=(user, token))
            if resp.status_code == 200:
                return True, _("angemeldet")
            challenge = resp.headers.get("www-authenticate", "")
            if resp.status_code != 401 or not challenge.lower().startswith("bearer"):
                return False, _("HTTP {code} – ist das eine Container-Registry?").format(code=resp.status_code)
            params = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
            realm = params.pop("realm", "")
            if not realm:
                return False, _("Registry nennt keinen Anmelde-Server")
            tok = c.get(realm, params={k: v for k, v in params.items() if k in ("service", "scope")}, auth=(user, token))
            if tok.status_code == 200:
                return True, _("angemeldet")
            return False, _("HTTP {code}: Benutzer oder Token abgelehnt").format(code=tok.status_code)
    except httpx.HTTPError as exc:
        return False, _("nicht erreichbar ({error})").format(error=exc)
