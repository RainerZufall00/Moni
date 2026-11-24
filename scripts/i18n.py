"""Übersetzungskatalog pflegen (Quelltexte deutsch, Katalog englisch).

    uv run python scripts/i18n.py            # Texte sammeln, Katalog abgleichen, fehlende anzeigen, kompilieren
    uv run python scripts/i18n.py --check    # nur prüfen (Exit-Code 1, wenn etwas fehlt)

Neue Texte erscheinen mit leerem ``msgstr`` in ``app/locale/en/LC_MESSAGES/messages.po`` –
dort übersetzen und das Skript erneut ausführen. Nicht mehr verwendete Einträge werden entfernt.
"""

import sys
import tempfile
from pathlib import Path

from babel.messages.frontend import CommandLineInterface
from babel.messages.mofile import write_mo
from babel.messages.pofile import read_po, write_po

ROOT = Path(__file__).resolve().parent.parent
PO = ROOT / "app/locale/en/LC_MESSAGES/messages.po"
MO = PO.with_suffix(".mo")


def main(check: bool) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        pot = Path(tmp) / "messages.pot"
        CommandLineInterface().run(["pybabel", "-q", "extract", "-F", str(ROOT / "babel.cfg"), "-o", str(pot),
                                    "--no-location", "--sort-output", str(ROOT)])
        template = read_po(pot.open("rb"))
    catalog = read_po(PO.open("rb"), locale="en")
    catalog.update(template, no_fuzzy_matching=True)
    catalog.obsolete.clear()
    catalog.fuzzy = False
    missing = [m.id for m in catalog if m.id and not (all(m.string) if isinstance(m.string, tuple) else m.string)]
    if not check:
        with PO.open("wb") as fh:
            write_po(fh, catalog, width=0, sort_output=True, no_location=True)
        with MO.open("wb") as fh:
            write_mo(fh, catalog)
    for msg in missing:
        print(f"ohne Übersetzung: {msg!r}")
    print(f"{len([m for m in catalog if m.id])} Texte, {len(missing)} ohne Übersetzung")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main("--check" in sys.argv))
