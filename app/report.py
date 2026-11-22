"""Täglicher Sammelbericht.

In Schritt 1 gibt es noch keine Datenquellen – der Bericht hat deshalb noch
keine Abschnitte. Die Quellen (Hosts, Proxmox, Container, DSM) liefern später
``ReportSection``-Einträge, die hier zusammengeführt werden.
"""

from dataclasses import dataclass, field
from datetime import datetime
from zoneinfo import ZoneInfo

from sqlalchemy.orm import Session

from app.config import Config


@dataclass
class ReportSection:
    title: str
    lines: list[str] = field(default_factory=list)


@dataclass
class Report:
    title: str
    sections: list[ReportSection]

    @property
    def empty(self) -> bool:
        return not any(s.lines for s in self.sections)

    def to_markdown(self) -> str:
        if self.empty:
            return "Keine neuen Einträge. Alle Systeme ohne offene Security-Updates oder neue Images."
        parts: list[str] = []
        for section in self.sections:
            if section.lines:
                parts.append(f"**{section.title}**")
                parts.extend(f"- {line}" for line in section.lines)
                parts.append("")
        return "\n".join(parts).strip()


def build_daily_report(session: Session, cfg: Config) -> Report:
    today = datetime.now(ZoneInfo(cfg.timezone)).strftime("%d.%m.%Y")
    sections: list[ReportSection] = []  # wird mit den Datenquellen gefüllt
    return Report(title=f"Sammelbericht {today}", sections=sections)
