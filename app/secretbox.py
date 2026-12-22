"""Verschlüsselung von Zugangsdaten, die in der Oberfläche gepflegt werden.

Der Schlüssel liegt als Datei im Datenordner (``.secret_key``), getrennt von der Datenbank.
Eine kopierte Datenbankdatei allein enthält die Tokens also nicht im Klartext.
"""

import os
import secrets
from functools import lru_cache
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from app.config import Config

PREFIX = "enc:"


def data_dir(cfg: Config) -> Path | None:
    if not cfg.database_url.startswith("sqlite:///"):
        return None
    path = cfg.database_url.removeprefix("sqlite:///")
    return None if path in ("", ":memory:") else Path(path).parent


def write_private(path: Path, data: bytes) -> None:
    """Datei schreiben, die von Anfang an nur der eigene Benutzer lesen darf."""
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as fh:
        path.chmod(0o600)  # falls die Datei schon mit anderen Rechten da war
        fh.write(data)


def _key_file(cfg: Config, name: str, generate) -> str:
    directory = data_dir(cfg)
    if directory is None:
        return generate()
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    if not path.exists():
        write_private(path, generate().encode())
    return path.read_text().strip()


def session_secret(cfg: Config) -> str:
    configured = cfg.session_secret.get_secret_value()
    return configured or _key_file(cfg, ".session_secret", lambda: secrets.token_urlsafe(48))


@lru_cache(maxsize=8)
def _fernet(key: str) -> Fernet:
    return Fernet(key.encode())


def fernet(cfg: Config) -> Fernet:
    return _fernet(_key_file(cfg, ".secret_key", lambda: Fernet.generate_key().decode()))


def encrypt(cfg: Config, value: str) -> str:
    return PREFIX + fernet(cfg).encrypt(value.encode()).decode() if value else ""


def decrypt(cfg: Config, value: str) -> str:
    if not value:
        return ""
    if not value.startswith(PREFIX):
        return value
    try:
        return fernet(cfg).decrypt(value[len(PREFIX):].encode()).decode()
    except InvalidToken:
        return ""  # Schlüssel verloren/ersetzt → Wert neu eingeben
