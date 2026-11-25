from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    TypeDecorator,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class UTCDateTime(TypeDecorator):
    """SQLite speichert keine Zeitzone – beim Lesen immer als UTC zurückgeben."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is not None and value.tzinfo is not None:
            value = value.astimezone(UTC).replace(tzinfo=None)
        return value

    def process_result_value(self, value, dialect):
        if value is not None and value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value


class SettingRow(Base):
    """Schlüssel/Wert-Speicher für Einstellungen aus der UI (JSON)."""

    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)


class NotificationLog(Base):
    """Jeder Versuch, eine Nachricht an ntfy zu senden."""

    __tablename__ = "notification_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    kind: Mapped[str] = mapped_column(String(32))
    priority: Mapped[int] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(255))
    message: Mapped[str] = mapped_column(Text, default="")
    ok: Mapped[bool] = mapped_column(Boolean, default=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    ntfy_id: Mapped[str] = mapped_column(String(32), default="")  # ID, die ntfy zurückgibt
    subject: Mapped[str] = mapped_column(String(64), default="")  # z. B. "ctr:7"


# ---------------------------------------------------------------------------
# Debian-Hosts (Push-Modell)
# ---------------------------------------------------------------------------


class Host(Base):
    """Ein Debian-System: per Push-Script (kind="agent") oder per Proxmox-API (kind="proxmox")."""

    __tablename__ = "hosts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    kind: Mapped[str] = mapped_column(String(16), default="agent")
    node: Mapped[str] = mapped_column(String(64), default="")  # Proxmox-Knotenname
    poll_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    stage: Mapped[int] = mapped_column(Integer, default=3)
    interval_hours: Mapped[int | None] = mapped_column(Integer, nullable=True)  # None = Vorgabe
    moni_url: Mapped[str] = mapped_column(String(255), default="")  # Adresse, über die der Host pusht
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    token_hint: Mapped[str] = mapped_column(String(16))  # Anfang des Tokens zur Wiedererkennung
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    # Aus dem letzten Push
    last_seen_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    hostname: Mapped[str] = mapped_column(String(255), default="")
    os_pretty: Mapped[str] = mapped_column(String(128), default="")
    os_codename: Mapped[str] = mapped_column(String(32), default="")
    debian_version: Mapped[str] = mapped_column(String(32), default="")
    kernel: Mapped[str] = mapped_column(String(128), default="")
    reboot_required: Mapped[bool] = mapped_column(Boolean, default=False)
    reboot_pkgs: Mapped[list] = mapped_column(JSON, default=list)
    agent_version: Mapped[str] = mapped_column(String(16), default="")
    # Proxmox-Knoten: VMs und LXCs [{vmid, type, name, status, ostype}]
    guests: Mapped[list | None] = mapped_column(JSON, nullable=True)
    # unattended-upgrades laut Agent (ab v2): {"installed": "1", "enabled": "1", "timer": "enabled", "last": "…"}
    unattended: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    stale_notified_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    installed_names: Mapped[list | None] = mapped_column(JSON, nullable=True)  # Synology: installierte Pakete
    installed_versions: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # Synology: {"dsm": …, Paket: Version}

    packages: Mapped[list["HostPackage"]] = relationship(
        back_populates="host", cascade="all, delete-orphan", order_by="HostPackage.name"
    )
    cves: Mapped[list["HostCVE"]] = relationship(back_populates="host", cascade="all, delete-orphan")


class HostPackage(Base):
    """Ein Paket mit ausstehendem Update (Stand des letzten Pushes)."""

    __tablename__ = "host_packages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(128))
    source: Mapped[str] = mapped_column(String(128))
    arch: Mapped[str] = mapped_column(String(16), default="")
    installed: Mapped[str] = mapped_column(String(128))
    candidate: Mapped[str] = mapped_column(String(128))
    origin: Mapped[str] = mapped_column(String(255), default="")
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    host: Mapped[Host] = relationship(back_populates="packages")

    @property
    def from_security_repo(self) -> bool:
        return "security" in self.origin

    @property
    def tracked(self) -> bool:
        """Nur Debian-Pakete lassen sich mit dem Security Tracker abgleichen."""
        return self.origin.lower() not in ("proxmox", "unknown", "add-on", "dsm", "synology-paket")

    @property
    def origin_label(self) -> str:
        """``stable,stable-security`` → ``stable-security`` (das aussagekräftigste Archiv)."""
        parts = [p for p in self.origin.split(",") if p and p != "now"]
        for marker in ("security", "updates", "backports"):
            for part in parts:
                if marker in part:
                    return part
        return parts[0] if parts else ""


class HostCVE(Base):
    """Eine CVE, die ein ausstehendes Update auf einem Host behebt.

    Bleibt nach dem Einspielen mit ``resolved_at`` erhalten – daraus ergeben
    sich „offen seit“ und später die Regel „pro Host und CVE nur einmal melden“.
    """

    __tablename__ = "host_cves"
    __table_args__ = (
        UniqueConstraint("host_id", "cve", "source"),
        Index("ix_host_cves_open", "host_id", "resolved_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"))
    cve: Mapped[str] = mapped_column(String(32), index=True)
    source: Mapped[str] = mapped_column(String(128))
    fixed_version: Mapped[str] = mapped_column(String(128))
    urgency: Mapped[str] = mapped_column(String(32), default="")
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    host: Mapped[Host] = relationship(back_populates="cves")


# ---------------------------------------------------------------------------
# Debian Security Tracker (lokale Kopie, täglich aktualisiert)
# ---------------------------------------------------------------------------


class DebianFix(Base):
    """Eine im Tracker als behoben markierte CVE pro Quellpaket und Release."""

    __tablename__ = "debian_fixes"

    source: Mapped[str] = mapped_column(String(128), primary_key=True)
    release: Mapped[str] = mapped_column(String(32), primary_key=True)
    cve: Mapped[str] = mapped_column(String(32), primary_key=True)
    fixed_version: Mapped[str] = mapped_column(String(128))
    urgency: Mapped[str] = mapped_column(String(32), default="")


class DebianBinary(Base):
    """Binärpaket → Quellpaket (aus den Debian-Paketindizes).

    Nötig für Proxmox: dessen API liefert nur Binärpaketnamen, der Tracker
    arbeitet mit Quellpaketen. Gespeichert werden nur abweichende Namen.
    """

    __tablename__ = "debian_binaries"

    release: Mapped[str] = mapped_column(String(32), primary_key=True)
    binary: Mapped[str] = mapped_column(String(128), primary_key=True)
    source: Mapped[str] = mapped_column(String(128))


class DebianCVE(Base):
    __tablename__ = "debian_cves"

    cve: Mapped[str] = mapped_column(String(32), primary_key=True)
    description: Mapped[str] = mapped_column(Text, default="")
    scope: Mapped[str] = mapped_column(String(16), default="")


class FeedStatus(Base):
    """Stand externer Datenquellen (Debian-Tracker, später KEV/EPSS)."""

    __tablename__ = "feed_status"

    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    checked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    updated_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_modified: Mapped[str] = mapped_column(String(64), default="")
    entries: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


# ---------------------------------------------------------------------------
# CVE-Bewertung (KEV, EPSS, CVSS) und Benachrichtigungen
# ---------------------------------------------------------------------------


class KevEntry(Base):
    """CISA Known Exploited Vulnerabilities (täglich komplett ersetzt)."""

    __tablename__ = "kev"

    cve: Mapped[str] = mapped_column(String(32), primary_key=True)
    date_added: Mapped[str] = mapped_column(String(16), default="")
    name: Mapped[str] = mapped_column(String(255), default="")
    ransomware: Mapped[bool] = mapped_column(Boolean, default=False)


class CveInfo(Base):
    """CVSS (NVD) und EPSS (FIRST) je CVE, lokal zwischengespeichert."""

    __tablename__ = "cve_info"

    cve: Mapped[str] = mapped_column(String(32), primary_key=True)
    cvss: Mapped[float | None] = mapped_column(nullable=True)
    cvss_version: Mapped[str] = mapped_column(String(8), default="")
    cvss_vector: Mapped[str] = mapped_column(String(160), default="")
    severity: Mapped[str] = mapped_column(String(16), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    nvd_status: Mapped[str] = mapped_column(String(32), default="")
    nvd_checked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    epss: Mapped[float | None] = mapped_column(nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(nullable=True)
    epss_checked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class NotificationState(Base):
    """Was schon gemeldet wurde – pro System und CVE einmal, erneut nur bei Eskalation."""

    __tablename__ = "notification_state"
    __table_args__ = (UniqueConstraint("subject", "item"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    subject: Mapped[str] = mapped_column(String(64))  # z. B. "host:3", "image:12"
    item: Mapped[str] = mapped_column(String(64))  # CVE oder Advisory-ID
    level: Mapped[str] = mapped_column(String(16))  # kev | high | image | dsm | ha
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    epss: Mapped[float] = mapped_column(default=0.0)
    stage: Mapped[int] = mapped_column(Integer, default=4)
    notified_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    log_id: Mapped[int | None] = mapped_column(Integer, nullable=True)  # NotificationLog des Pushes


# ---------------------------------------------------------------------------
# Container (Dockhand) und Image-Scans (Trivy)
# ---------------------------------------------------------------------------


class Container(Base):
    """Ein Container aus Dockhand. Schlüssel ist Umgebung + Name (die ID ändert sich beim Neuanlegen)."""

    __tablename__ = "containers"
    __table_args__ = (UniqueConstraint("env_id", "name"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    env_id: Mapped[str] = mapped_column(String(64))
    env_name: Mapped[str] = mapped_column(String(128), default="")
    name: Mapped[str] = mapped_column(String(255))
    image: Mapped[str] = mapped_column(String(512), default="")  # z. B. ghcr.io/immich-app/immich-server:latest
    state: Mapped[str] = mapped_column(String(32), default="")
    image_id: Mapped[str] = mapped_column(String(128), default="")
    current_digest: Mapped[str] = mapped_column(String(128), default="")  # sha256:… des laufenden Images
    # Herkunft des Digests: "api" (von Dockhand), "tag" (per Trivy-Scan des Tags ermittelt) oder ""
    digest_source: Mapped[str] = mapped_column(String(16), default="")
    new_digest: Mapped[str] = mapped_column(String(128), default="")
    has_update: Mapped[bool] = mapped_column(Boolean, default=False)
    update_seen_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    stage: Mapped[int] = mapped_column(Integer, default=3)
    # "user" = von Hand eingestuft, "labels" = aus Pangolin-Labels, "" = Vorgabe (noch nicht eingestuft)
    stage_source: Mapped[str] = mapped_column(String(16), default="")
    # Fehlt in Dockhand seit … (z. B. während eines Redeploys); gelöscht wird erst nach 7 Tagen
    missing_since: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    # Eigenes Image: alle Lücken mit Fix im laufenden Image melden, nicht nur die, die ein Update behebt
    watch_all: Mapped[bool] = mapped_column(Boolean, default=False)
    last_seen_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    scanned_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    scan_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw_keys: Mapped[list] = mapped_column(JSON, default=list)  # Diagnose: Feldnamen aus Dockhand

    cves: Mapped[list["ContainerCVE"]] = relationship(back_populates="container", cascade="all, delete-orphan")

    @property
    def repo(self) -> str:
        """Image ohne Tag/Digest: ghcr.io/x/y:latest → ghcr.io/x/y."""
        ref = self.image.split("@", 1)[0]
        last = ref.rsplit("/", 1)[-1]
        return ref.rsplit(":", 1)[0] if ":" in last else ref


class ContainerCVE(Base):
    """Ergebnis des Image-Vergleichs: fixed (neues Image behebt), new (kommt neu hinzu),
    open (bleibt bzw. ohne neues Image offen)."""

    __tablename__ = "container_cves"
    __table_args__ = (UniqueConstraint("container_id", "cve", "pkg"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    container_id: Mapped[int] = mapped_column(ForeignKey("containers.id", ondelete="CASCADE"), index=True)
    cve: Mapped[str] = mapped_column(String(64))
    pkg: Mapped[str] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(8))  # fixed | new | open
    severity: Mapped[str] = mapped_column(String(16), default="")
    cvss: Mapped[float | None] = mapped_column(nullable=True)
    installed: Mapped[str] = mapped_column(String(128), default="")
    fixed_version: Mapped[str] = mapped_column(String(255), default="")
    title: Mapped[str] = mapped_column(Text, default="")
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    container: Mapped[Container] = relationship(back_populates="cves")


class ImageScan(Base):
    """Trivy-Ergebnis je Image (Cache), Schlüssel: Referenz mit Digest oder Tag."""

    __tablename__ = "image_scans"

    ref: Mapped[str] = mapped_column(String(600), primary_key=True)
    digest: Mapped[str] = mapped_column(String(128), default="")
    scanned_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    vulns: Mapped[list] = mapped_column(JSON, default=list)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class HaAdvisory(Base):
    """Sicherheitshinweis zu Home Assistant (Core über OSV, Supervisor/OS über GitHub Advisories)."""

    __tablename__ = "ha_advisories"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)  # GHSA-… bzw. OSV-ID
    component: Mapped[str] = mapped_column(String(16))  # core | supervisor | os
    cve: Mapped[str] = mapped_column(String(32), default="")
    summary: Mapped[str] = mapped_column(Text, default="")
    ranges: Mapped[list] = mapped_column(JSON, default=list)  # [[introduced, fixed], …]
    cvss: Mapped[float | None] = mapped_column(nullable=True)
    url: Mapped[str] = mapped_column(String(255), default="")


class SynologyAdvisory(Base):
    """Eintrag aus dem Synology-Security-RSS."""

    __tablename__ = "synology_advisories"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)  # z. B. Synology-SA-26:21
    title: Mapped[str] = mapped_column(String(255))
    products: Mapped[list] = mapped_column(JSON, default=list)
    link: Mapped[str] = mapped_column(String(255), default="")
    published: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    summary: Mapped[str] = mapped_column(Text, default="")
    cves: Mapped[list] = mapped_column(JSON, default=list)
    not_affected: Mapped[bool] = mapped_column(Boolean, default=False)
    # Tabelle „Affected Products“ der Detailseite: [{product, severity, status, fixed: [..], note}]
    affected: Mapped[list | None] = mapped_column(JSON, nullable=True)
    details_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class Repo(Base):
    """GitHub-Repository, dessen Lockfiles Moni auf Lücken prüft (z. B. iOS-Apps)."""

    __tablename__ = "repos"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    full_name: Mapped[str] = mapped_column(String(200), unique=True)  # owner/name
    branch: Mapped[str] = mapped_column(String(200), default="")
    commit_sha: Mapped[str] = mapped_column(String(64), default="")
    private: Mapped[bool] = mapped_column(Boolean, default=False)
    files: Mapped[list] = mapped_column(JSON, default=list)  # gefundene Lockfiles
    ecosystems: Mapped[dict] = mapped_column(JSON, default=dict)  # {"swift": 12, "cocoapods": 3} Pakete je Typ
    stage: Mapped[int] = mapped_column(Integer, default=4)  # Apps auf dem Gerät: nicht über Pangolin erreichbar
    scanned_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    scan_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    cves: Mapped[list["RepoCVE"]] = relationship(back_populates="repo", cascade="all, delete-orphan")


class RepoCVE(Base):
    __tablename__ = "repo_cves"
    __table_args__ = (UniqueConstraint("repo_id", "cve", "pkg", "file"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    repo_id: Mapped[int] = mapped_column(ForeignKey("repos.id", ondelete="CASCADE"), index=True)
    cve: Mapped[str] = mapped_column(String(64))
    pkg: Mapped[str] = mapped_column(String(255))
    file: Mapped[str] = mapped_column(String(300), default="")
    ecosystem: Mapped[str] = mapped_column(String(32), default="")
    severity: Mapped[str] = mapped_column(String(16), default="")
    cvss: Mapped[float | None] = mapped_column(nullable=True)
    installed: Mapped[str] = mapped_column(String(128), default="")
    fixed_version: Mapped[str] = mapped_column(String(255), default="")
    title: Mapped[str] = mapped_column(Text, default="")
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    repo: Mapped[Repo] = relationship(back_populates="cves")
