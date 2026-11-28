"""Einstellungen, die in der Web-UI gepflegt werden (Push-Regeln, Bericht, Zeitplan).

Gespeichert als ein JSON-Dokument in der Tabelle ``settings``. Unbekannte oder
fehlende Felder werden mit den Vorgaben aufgefüllt, damit neue Optionen in
späteren Versionen ohne Migration dazukommen können.
"""

import logging
import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, ValidationError, field_validator
from sqlalchemy.orm import Session

from app.i18n import N_, _
from app.models import SettingRow

log = logging.getLogger(__name__)

SETTINGS_KEY = "app"

Priority = Annotated[int, Field(ge=1, le=5)]

PRIORITY_LABELS: dict[int, str] = {
    5: N_("5 · dringend"),
    4: N_("4 · hoch"),
    3: N_("3 · normal"),
    2: N_("2 · niedrig"),
    1: N_("1 · minimal"),
}

STAGE_LABELS: dict[int, str] = {
    1: N_("Stufe 1 · public ohne Auth / Bypass"),
    2: N_("Stufe 2 · public mit Auth (Pocket ID)"),
    3: N_("Stufe 3 · private Ressource"),
    4: N_("Stufe 4 · nicht über Pangolin"),
}

_TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def _check_time(value: str) -> str:
    value = value.strip()
    if not _TIME_RE.match(value):
        raise ValueError(_("Uhrzeit im Format HH:MM angeben"))
    return value


class NtfySettings(BaseModel):
    url: str = Field(default="", description="Leer = Vorgabe aus MONI_NTFY_URL")
    topic: str = Field(default="", description="Leer = Vorgabe aus MONI_NTFY_TOPIC")

    @field_validator("url")
    @classmethod
    def _url(cls, v: str) -> str:
        v = v.strip().rstrip("/")
        if v and not v.startswith(("http://", "https://")):
            raise ValueError(_("URL muss mit http:// oder https:// beginnen"))
        return v

    @field_validator("topic")
    @classmethod
    def _topic(cls, v: str) -> str:
        v = v.strip()
        if v and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", v):
            raise ValueError(_("Topic: nur Buchstaben, Ziffern, - und _ (max. 64)"))
        return v


class ReportSettings(BaseModel):
    enabled: bool = True
    time: str = "07:00"
    priority: Priority = 3
    send_when_empty: bool = False  # nur „ausführlich“
    # „important“: nur Wichtiges, eine Zeile je System; „full“: alles wie bisher
    detail: Literal["important", "full"] = "important"
    min_cvss: float = Field(default=7.0, ge=0, le=10)  # ab hier ist eine Lücke „wichtig“
    only_new: bool = True  # nur senden, wenn Wichtiges dazukommt …
    remind_days: int = Field(default=7, ge=1, le=60)  # … sonst Erinnerung nach so vielen Tagen

    @field_validator("time")
    @classmethod
    def _valid_time(cls, v: str) -> str:
        return _check_time(v)


class Rule(BaseModel):
    enabled: bool = True
    priority: Priority = 4


class HighRiskRule(Rule):
    cvss_min: float = Field(default=9.0, ge=0, le=10)
    epss_min_percent: float = Field(default=10.0, ge=0, le=100)
    stages: list[int] = Field(default_factory=lambda: [1, 2])

    @field_validator("stages")
    @classmethod
    def _stages(cls, v: list[int]) -> list[int]:
        return sorted({s for s in v if s in STAGE_LABELS})


class OwnImageRule(Rule):
    critical_only: bool = False


class StaleRule(Rule):
    priority: Priority = 2
    factor: float = Field(default=2.0, ge=1.0, le=10.0)


class Rules(BaseModel):
    kev: Rule = Rule(priority=5)
    high_risk: HighRiskRule = HighRiskRule()
    image_fixes_critical: Rule = Rule(priority=4)
    own_image: OwnImageRule = OwnImageRule()
    repo_vuln: OwnImageRule = OwnImageRule()
    dsm_advisory: Rule = Rule(priority=4)
    host_stale: StaleRule = StaleRule()


class Escalation(BaseModel):
    new_kev: bool = True
    epss_threshold: bool = True
    stage_raised: bool = True


class Schedule(BaseModel):
    poll_interval_hours: int = Field(default=6, ge=1, le=24)
    host_interval_hours: int = Field(default=6, ge=1, le=48)
    feeds_time: str = "03:00"

    @field_validator("feeds_time")
    @classmethod
    def _valid_time(cls, v: str) -> str:
        return _check_time(v)


class AppSettings(BaseModel):
    # Oberfläche, Pushes und Sammelbericht. "auto": Oberfläche nach Browser, Pushes in der Sprache
    # des Browsers beim letzten Login (siehe push_language)
    language: Literal["auto", "de", "en"] = "auto"
    ntfy: NtfySettings = NtfySettings()
    report: ReportSettings = ReportSettings()
    rules: Rules = Rules()
    escalation: Escalation = Escalation()
    schedule: Schedule = Schedule()


RULE_TEXTS: dict[str, tuple[str, str]] = {
    "kev": (N_("CVE in CISA KEV"), N_("Fix verfügbar (Host, Proxmox oder neues Image) – unabhängig von der Stufe")),
    "high_risk": (N_("Hohes Risiko bei erreichbaren Diensten"), N_("CVSS oder EPSS über der Schwelle in den gewählten Stufen")),
    "image_fixes_critical": (N_("Neues Image behebt kritische CVE"), N_("Ergebnis des Trivy-Vergleichs alt/neu")),
    "repo_vuln": (N_("Lücke in einem Repository"), N_("GitHub-Repositories (z. B. iOS-Apps): Abhängigkeit mit Fix – aktualisieren und neu bauen")),
    "own_image": (N_("Lücke in eigenem Image"), N_("als „eigenes Image“ markierte Container: Abhängigkeit mit Fix – Image neu bauen")),
    "dsm_advisory": (N_("Neues Synology-Advisory"), N_("nennt DSM oder ein installiertes Paket")),
    "host_stale": (N_("Host meldet sich nicht"), N_("einmal pro Ausfall")),
}


def load_settings(session: Session) -> AppSettings:
    row = session.get(SettingRow, SETTINGS_KEY)
    if row is None:
        return AppSettings()
    try:
        return AppSettings.model_validate(row.value)
    except ValidationError:
        log.exception("Gespeicherte Einstellungen ungültig – verwende Vorgaben")
        return AppSettings()


def save_settings(session: Session, settings: AppSettings) -> None:
    data = settings.model_dump(mode="json")
    row = session.get(SettingRow, SETTINGS_KEY)
    if row is None:
        session.add(SettingRow(key=SETTINGS_KEY, value=data))
    else:
        row.value = data
    session.commit()


PUSH_LANGUAGE_KEY = "push_language"


def push_language(session: Session, settings: AppSettings | None = None) -> str:
    """Sprache für Pushes und Sammelbericht (ohne Anfrage, also ohne Browser)."""
    from app import i18n

    settings = settings or load_settings(session)
    if settings.language != "auto":
        return settings.language
    row = session.get(SettingRow, PUSH_LANGUAGE_KEY)
    lang = (row.value or {}).get("lang") if row is not None else None
    return lang if lang in i18n.LANGUAGES else i18n.DEFAULT


def remember_browser_language(session: Session, lang: str) -> None:
    """Beim Login: Browsersprache merken (für Pushes bei Sprache „automatisch“)."""
    row = session.get(SettingRow, PUSH_LANGUAGE_KEY)
    if row is None:
        session.add(SettingRow(key=PUSH_LANGUAGE_KEY, value={"lang": lang}))
    elif (row.value or {}).get("lang") != lang:
        row.value = {"lang": lang}
    session.commit()


def request_language(session: Session, accept_language: str | None) -> str:
    """Sprache der Oberfläche für eine Anfrage."""
    from app import i18n

    setting = load_settings(session).language
    return setting if setting != "auto" else i18n.pick(accept_language)


def form_to_dict(form: Any) -> dict[str, Any]:
    """Formularfelder (``abschnitt.feld``) in ein verschachteltes dict umwandeln.

    Checkboxen fehlen im Formular, wenn sie nicht gesetzt sind – deshalb wird
    jedes bool-Feld explizit auf ``feld in form`` gesetzt.
    """

    def build(model: type[BaseModel], prefix: str) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for name, field in model.model_fields.items():
            key = f"{prefix}{name}"
            ann = field.annotation
            if isinstance(ann, type) and issubclass(ann, BaseModel):
                out[name] = build(ann, f"{key}.")
            elif ann is bool:
                out[name] = key in form
            elif ann == list[int]:
                out[name] = [int(v) for v in form.getlist(key) if str(v).isdigit()]
            elif key in form:
                value = form.get(key)
                if ann is float and isinstance(value, str):
                    value = value.replace(",", ".")  # deutsche Eingabe 9,5
                out[name] = value
        return out

    return build(AppSettings, "")


def settings_from_form(form: Any) -> AppSettings:
    return AppSettings.model_validate(form_to_dict(form))


def merge_invalid(data: dict[str, Any], current: AppSettings, error_locs: list[tuple]) -> AppSettings:
    """Ungültige Felder durch den gespeicherten Wert ersetzen, Rest der Eingabe behalten
    (damit das Formular nach einem Fehler nicht alles zurücksetzt)."""
    fallback = current.model_dump()
    for loc in error_locs:
        target, source = data, fallback
        for part in loc[:-1]:
            target, source = target.setdefault(part, {}), source[part]
        if loc and loc[-1] in source:
            target[loc[-1]] = source[loc[-1]]
    try:
        return AppSettings.model_validate(data)
    except ValidationError:
        return current
