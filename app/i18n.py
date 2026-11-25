"""Übersetzung: Deutsch (Quelltexte) und Englisch.

Die Texte im Code und in den Templates sind deutsch und werden mit ``_()`` markiert; der
englische Katalog liegt in ``app/locale/en/LC_MESSAGES/messages.po`` (kompiliert: ``.mo``).

- ``_("…")`` übersetzt sofort in die aktive Sprache (Anfrage, Push, Bericht).
- ``N_("…")`` liefert einen Lazy-Text für Beschriftungen, die beim Import definiert werden
  (Dict-Konstanten); übersetzt wird erst, wenn er ausgegeben wird.
- Die aktive Sprache steckt in einer Kontextvariablen: pro Anfrage (Middleware) bzw. per
  ``with use(lang):`` für Pushes und den Sammelbericht.

Katalog aktualisieren:  ``uv run pybabel extract -F babel.cfg -o app/locale/messages.pot .``,
``uv run pybabel update -i app/locale/messages.pot -d app/locale``, übersetzen,
``uv run pybabel compile -d app/locale``.
"""

import gettext as _gettext
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache
from pathlib import Path

LOCALE_DIR = Path(__file__).parent / "locale"
LANGUAGES = {"de": "Deutsch", "en": "English"}
DEFAULT = "de"

_current: ContextVar[str] = ContextVar("moni_lang", default=DEFAULT)


@lru_cache(maxsize=4)
def _translations(lang: str) -> _gettext.NullTranslations:
    if lang == "de":  # Quelltexte sind deutsch
        return _gettext.NullTranslations()
    return _gettext.translation("messages", localedir=str(LOCALE_DIR), languages=[lang], fallback=True)


def current() -> str:
    return _current.get()


def set_language(lang: str):
    """Sprache für den laufenden Kontext setzen (Rückgabe: Token für ``reset``)."""
    return _current.set(lang if lang in LANGUAGES else DEFAULT)


def reset(token) -> None:
    _current.reset(token)


@contextmanager
def use(lang: str):
    token = set_language(lang)
    try:
        yield
    finally:
        _current.reset(token)


def gettext(message: str) -> str:
    return _translations(current()).gettext(message)


def ngettext(singular: str, plural: str, n: int) -> str:
    return _translations(current()).ngettext(singular, plural, n)


_ = gettext


class LazyText:
    """Übersetzt erst bei der Ausgabe – für Konstanten, die beim Import entstehen."""

    __slots__ = ("message",)

    def __init__(self, message: str):
        self.message = message

    def __str__(self) -> str:
        return gettext(self.message)

    def __html__(self) -> str:  # Jinja: wie normaler Text behandeln (wird escaped)
        from markupsafe import escape

        return str(escape(str(self)))

    def __format__(self, spec: str) -> str:
        return format(str(self), spec)

    def __repr__(self) -> str:
        return f"N_({self.message!r})"

    def __eq__(self, other) -> bool:
        return str(self) == str(other)

    def __hash__(self) -> int:
        return hash(self.message)

    def __add__(self, other) -> str:
        return str(self) + str(other)

    def __radd__(self, other) -> str:
        return str(other) + str(self)

    def __len__(self) -> int:
        return len(str(self))

    def __getattr__(self, name):  # z. B. .lower(), .format(), .startswith()
        return getattr(str(self), name)


def N_(message: str) -> LazyText:  # noqa: N802 - übliche gettext-Bezeichnung
    return LazyText(message)


def pick(accept_language: str | None) -> str:
    """Sprache aus dem Accept-Language-Header (erste unterstützte; sonst Deutsch)."""
    if not accept_language:
        return DEFAULT
    weighted = []
    for i, part in enumerate(accept_language.split(",")):
        code, _sep, params = part.strip().partition(";")
        q = 1.0
        if params.strip().startswith("q="):
            try:
                q = float(params.strip()[2:])
            except ValueError:
                q = 0.0
        weighted.append((-q, i, code.strip().lower().split("-", 1)[0]))
    for _q, _i, code in sorted(weighted):
        if code in LANGUAGES:
            return code
    return "en"  # Browser ohne Deutsch/Englisch: Englisch ist die bessere Wahl
