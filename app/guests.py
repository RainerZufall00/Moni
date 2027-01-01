"""Proxmox-Gäste (VMs und LXCs) gegen die überwachten Systeme abgleichen.

Proxmox liefert nur Name, Typ, Status und Betriebssystem-Typ der Gäste – nicht deren Pakete.
Ein Gast gilt als überwacht, wenn ein System in Moni zu ihm gehört: per Hand zugeordnet,
gleicher Name/Hostname (Push-Script) oder bei Home Assistant die HAOS-VM. Gäste, die bewusst
nicht überwacht werden sollen, lassen sich ausblenden.
"""

import re
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Host, SettingRow

LINKS_KEY = "proxmox_guests"  # {"pve/101": host_id | 0 (= nicht überwachen)}
OS_LABEL = {
    "debian": "Debian", "ubuntu": "Ubuntu", "alpine": "Alpine", "centos": "CentOS", "fedora": "Fedora",
    "archlinux": "Arch", "opensuse": "openSUSE", "nixos": "NixOS", "l26": "Linux", "l24": "Linux",
    "other": "anderes", "solaris": "Solaris",
}


@dataclass
class GuestRow:
    key: str
    vmid: int
    kind: str  # vm | lxc
    name: str
    status: str
    os: str
    state: str  # linked | auto | ignored | missing
    host: Host | None = None

    @property
    def looks_like_ha(self) -> bool:
        return self.kind == "vm" and re.search(r"home|hass|haos", self.name, re.I) is not None

    @property
    def agent_possible(self) -> bool:
        """Push-Script (Debian) kommt in Frage – bei VMs kennt Proxmox die Distribution nicht."""
        return self.os in ("Debian", "Linux", "")

    @property
    def label(self) -> str:
        return f"{'VM' if self.kind == 'vm' else 'LXC'} {self.vmid}"

    @property
    def start_cmd(self) -> str:
        return f"{'qm' if self.kind == 'vm' else 'pct'} start {self.vmid}"


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").split(".", 1)[0].lower())


def links(session: Session) -> dict[str, int]:
    row = session.get(SettingRow, LINKS_KEY)
    return dict(row.value) if row and isinstance(row.value, dict) else {}


def set_link(session: Session, key: str, value: int | None) -> None:
    data = links(session)
    if value is None:
        data.pop(key, None)
    else:
        data[key] = value
    row = session.get(SettingRow, LINKS_KEY)
    if row is None:
        session.add(SettingRow(key=LINKS_KEY, value=data))
    else:
        row.value = data
    session.commit()


def coverage(session: Session, pve: Host) -> list[GuestRow]:
    systems = session.scalars(select(Host).where(Host.kind != "proxmox")).all()
    by_id = {h.id: h for h in systems}
    by_name: dict[str, Host] = {}
    for h in systems:
        for n in (h.name, h.hostname):
            if _norm(n):
                by_name.setdefault(_norm(n), h)
    ha = next((h for h in systems if h.kind == "homeassistant"), None)
    manual = links(session)
    rows = []
    for g in pve.guests or []:
        key = f"{pve.node}/{g['vmid']}"
        os_label = OS_LABEL.get(g.get("ostype", ""), g.get("ostype", "") or "")
        row = GuestRow(key, g["vmid"], g["type"], g["name"], g.get("status", ""), os_label, "missing")
        link = manual.get(key)
        if link == 0:
            row.state = "ignored"
        elif link and link in by_id:
            row.state, row.host = "linked", by_id[link]
        elif _norm(g["name"]) in by_name:
            row.state, row.host = "auto", by_name[_norm(g["name"])]
        elif ha and row.looks_like_ha:
            row.state, row.host = "auto", ha
        rows.append(row)
    return rows


def find(session: Session, host: Host) -> tuple[Host, GuestRow] | None:
    """Knoten und Gast zu einem stillen System. Nur wenn Proxmox nach dessen letzter Meldung noch
    geantwortet hat – sonst stammt der Status aus der Zeit vor dem Ausfall."""
    hits = [(pve, r) for pve in session.scalars(select(Host).where(Host.kind == "proxmox"))
            if pve.last_seen_at and host.last_seen_at and pve.last_seen_at > host.last_seen_at
            for r in coverage(session, pve) if r.host and r.host.id == host.id]
    # Zuordnung von Hand vor gleichem Namen; bei mehreren (z. B. alter Klon) zählt der laufende Gast
    return min(hits, key=lambda hit: (hit[1].state != "linked", hit[1].status != "running"), default=None)


def unmonitored(session: Session) -> list[tuple[Host, GuestRow]]:
    out = []
    for pve in session.scalars(select(Host).where(Host.kind == "proxmox")):
        out += [(pve, r) for r in coverage(session, pve) if r.state == "missing"]
    return out
