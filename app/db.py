import logging
import os
from collections.abc import Iterator
from pathlib import Path

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


log = logging.getLogger(__name__)


class Base(DeclarativeBase):
    pass


_engine: Engine | None = None
_SessionLocal: sessionmaker[Session] | None = None


def init_engine(database_url: str) -> Engine:
    global _engine, _SessionLocal
    if database_url.startswith("sqlite:///"):
        path = database_url.removeprefix("sqlite:///")
        if path and path != ":memory:":
            folder = Path(path).parent
            folder.mkdir(parents=True, exist_ok=True)
            if not os.access(folder, os.W_OK):
                raise SystemExit(
                    f"Moni: Datenordner {folder} ist für UID {os.getuid()} nicht beschreibbar. "
                    "Compose-Datei mit cap_add CHOWN/SETUID/SETGID verwenden (siehe compose.dockhand.yaml) "
                    "oder den Ordner bzw. das Volume der UID 10001 geben."
                )
    engine = create_engine(
        database_url,
        connect_args={"check_same_thread": False, "timeout": 30} if database_url.startswith("sqlite") else {},
    )
    if database_url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_conn, _record):  # pragma: no cover - trivial
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

    _engine = engine
    _SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)

    from app import models  # noqa: F401  (Tabellen registrieren)

    Base.metadata.create_all(engine)
    add_missing_columns(engine)
    return engine


def add_missing_columns(engine: Engine) -> None:
    """Einfache Migration: neue Spalten in bestehenden Tabellen ergänzen.

    Reicht für additive Änderungen (neue Felder mit Vorgabewert). Umbenennen oder
    Löschen von Spalten bräuchte eine echte Migration (dann: Alembic).
    """
    insp = inspect(engine)
    with engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            existing = {c["name"] for c in insp.get_columns(table.name)}
            for column in table.columns:
                if column.name in existing:
                    continue
                ddl_type = column.type.compile(dialect=engine.dialect)
                default = column.default.arg if column.default is not None and column.default.is_scalar else None
                clause = ""
                if default is not None:
                    value = int(default) if isinstance(default, bool) else default
                    clause = f" DEFAULT {value!r}" if isinstance(value, str) else f" DEFAULT {value}"
                if not column.nullable and default is None:
                    clause = " DEFAULT ''" if "CHAR" in ddl_type or "TEXT" in ddl_type else " DEFAULT 0"
                conn.execute(text(f'ALTER TABLE "{table.name}" ADD COLUMN "{column.name}" {ddl_type}{clause}'))
                log.info("Spalte ergänzt: %s.%s", table.name, column.name)
                if (table.name, column.name) == ("containers", "stage_source"):
                    # Vorgabe war Stufe 3 – alles andere wurde von Hand eingestuft
                    conn.execute(text("UPDATE containers SET stage_source = 'user' WHERE stage != 3"))


def session_factory() -> sessionmaker[Session]:
    if _SessionLocal is None:
        raise RuntimeError("Datenbank nicht initialisiert")
    return _SessionLocal


def get_session() -> Iterator[Session]:
    with session_factory()() as session:
        yield session
