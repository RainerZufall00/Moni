"""Konsistente Sicherung der SQLite-Datenbank im laufenden Betrieb.

    docker compose exec -u 10001 moni python -m app.backup             # → /data/backup/moni-JJJJ-MM-TT.db
    docker compose cp moni:/data/backup/ ./moni-backup/          # auf die Docker-VM kopieren

Wiederherstellen: ``moni-…db`` als ``/data/moni.db`` und ``moni-secret.key`` als
``/data/.secret_key`` ins Volume legen.

Nutzt die Online-Backup-API von SQLite (sicher auch während Moni schreibt).
Hebt die letzten 7 Sicherungen auf.
"""

import sqlite3
import sys
from datetime import date
from pathlib import Path

from app.config import get_config

KEEP = 7


def backup(target_dir: Path | None = None) -> Path:
    url = get_config().database_url
    if not url.startswith("sqlite:///"):
        raise SystemExit("Nur SQLite wird unterstützt")
    source = Path(url.removeprefix("sqlite:///"))
    target_dir = target_dir or source.parent / "backup"
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / f"moni-{date.today().isoformat()}.db"
    with sqlite3.connect(source) as src, sqlite3.connect(target) as dst:
        src.backup(dst)
    for old in sorted(target_dir.glob("moni-*.db"))[:-KEEP]:
        old.unlink()
    # Schlüssel der in der Oberfläche gespeicherten Zugangsdaten – ohne ihn sind sie nach
    # einer Wiederherstellung unlesbar. Die Sicherung enthält damit Zugangsdaten: sicher ablegen!
    key = source.parent / ".secret_key"
    if key.exists():
        (target_dir / "moni-secret.key").write_bytes(key.read_bytes())
        (target_dir / "moni-secret.key").chmod(0o600)
    return target


if __name__ == "__main__":
    path = backup(Path(sys.argv[1]) if len(sys.argv) > 1 else None)
    print(f"Sicherung geschrieben: {path}")
