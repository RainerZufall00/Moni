"""Konfiguration aus Umgebungsvariablen (Präfix MONI_) und Docker-Secrets.

Secrets (Client-Secret, Tokens) werden als Dateien unter /run/secrets gelesen,
der Dateiname ist der Variablenname in Kleinbuchstaben
(z. B. /run/secrets/moni_oidc_client_secret).
Alles, was man im Betrieb ändern will (Push-Regeln, Berichtszeit), liegt dagegen
in der Datenbank und wird in der Web-UI unter Einstellungen gepflegt.
"""

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

SECRETS_DIR = Path("/run/secrets")


class Config(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="MONI_",
        env_file=".env",
        extra="ignore",
        secrets_dir=str(SECRETS_DIR) if SECRETS_DIR.is_dir() else None,
    )

    # Allgemein
    base_url: str | None = Field(
        default=None,
        description="Öffentliche Basis-URL, z. B. https://moni.example.org. "
        "Ohne Angabe wird sie aus der Anfrage abgeleitet (Proxy-Header).",
    )
    database_url: str = "sqlite:///./data/moni.db"
    timezone: str = "Europe/Berlin"
    session_secret: SecretStr = SecretStr("")
    session_days: int = 30

    # OIDC (Pocket ID)
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: SecretStr = SecretStr("")
    oidc_scopes: str = "openid profile email groups"
    oidc_allowed_groups: str = Field(
        default="",
        description="Kommagetrennt. Leer = jeder erfolgreich angemeldete Benutzer.",
    )

    # ntfy (Server und Topic sind Vorgaben, in der UI überschreibbar)
    ntfy_url: str = "https://ntfy.sh"
    ntfy_topic: str = ""
    ntfy_token: SecretStr = SecretStr("")

    # Proxmox VE (nur lesend: API-Token mit Rolle PVEAuditor bzw. Sys.Audit)
    proxmox_url: str = Field(default="", description="z. B. https://192.168.33.10:8006")
    proxmox_token: SecretStr = Field(default=SecretStr(""), description="user@realm!tokenid=geheimnis")
    proxmox_verify_tls: bool = True
    proxmox_ca: SecretStr = Field(default=SecretStr(""), description="PEM der Proxmox-CA (pve-root-ca.pem)")

    # Dockhand (nur GET-Aufrufe) und Trivy
    dockhand_url: str = Field(default="", description="z. B. http://192.168.33.222:3000")
    dockhand_token: SecretStr = SecretStr("")
    dockhand_auth_header: str = "Authorization"
    dockhand_auth_prefix: str = "Bearer "
    dockhand_verify_tls: bool = True
    # Eigener Scanner-Container (python -m app.scanner); leer = Trivy-Client in Moni
    scanner_url: str = "http://scanner:8000"
    # Nur für alte Compose ohne Scanner-Container: Trivy-Client in Moni gegen diesen Trivy-Server.
    # Leer (Standard) = nie in Moni scannen – dort liegen die Zugangsdaten.
    trivy_server: str = ""
    trivy_bin: str = "trivy"
    trivy_cache_dir: str = "/tmp/trivy-cache"
    scans_per_run: int = Field(default=20, description="Höchstzahl Trivy-Scans je Abfrage (Registry-Limits)")

    # Home Assistant (REST-API, Long-Lived Access Token eines eigenen Benutzers)
    ha_url: str = Field(default="", description="z. B. http://192.168.33.40:8123")
    ha_token: SecretStr = SecretStr("")
    ha_verify_tls: bool = True

    # Synology DSM (eigener Admin-Account nur für Moni, ohne 2FA)
    synology_url: str = Field(default="", description="z. B. https://192.168.33.20:5001")
    synology_user: str = ""
    synology_password: SecretStr = SecretStr("")
    synology_verify_tls: bool = True

    # NVD-API-Key (optional): 50 statt 5 Anfragen je 30 s für CVSS
    nvd_api_key: SecretStr = SecretStr("")
    # GitHub-Repositories (Lockfiles auf Lücken prüfen): Token nur mit Lese-Rechten
    github_token: SecretStr = SecretStr("")
    # Private Registries für Trivy: JSON {"ghcr.io": "benutzer:token", …}
    registry_auth: SecretStr = SecretStr("")

    # Nur für lokale Entwicklung und Tests: Login abschalten.
    auth_disabled: bool = False

    @field_validator("session_secret", "oidc_client_secret", "ntfy_token", "proxmox_token", "proxmox_ca",
                     "nvd_api_key", "dockhand_token", "ha_token", "synology_password", "registry_auth", "github_token",
                     mode="before")
    @classmethod
    def _strip_secret(cls, v):
        # Secret-Dateien enden oft mit Zeilenumbruch
        return v.strip() if isinstance(v, str) else v

    def registry_credentials(self) -> dict[str, str]:
        """{host: "benutzer:token"} aus MONI_REGISTRY_AUTH bzw. der Oberfläche."""
        import json

        raw = self.registry_auth.get_secret_value()
        if not raw:
            return {}
        try:
            data = json.loads(raw)
        except ValueError:
            return {}
        return {str(k).lower(): str(v) for k, v in data.items() if ":" in str(v)} if isinstance(data, dict) else {}

    @field_validator("proxmox_ca", mode="before")
    @classmethod
    def _ca_newlines(cls, v):
        # Als Umgebungsvariable einzeilig mit \n statt Zeilenumbrüchen
        return v.replace("\\n", "\n").strip() if isinstance(v, str) else v

    @property
    def allowed_groups(self) -> set[str]:
        return {g.strip() for g in self.oidc_allowed_groups.split(",") if g.strip()}

    @property
    def proxmox_configured(self) -> bool:
        return bool(self.proxmox_url and self.proxmox_token.get_secret_value())

    @property
    def synology_configured(self) -> bool:
        return bool(self.synology_url and self.synology_user and self.synology_password.get_secret_value())

    @property
    def ha_configured(self) -> bool:
        return bool(self.ha_url and self.ha_token.get_secret_value())

    @property
    def dockhand_configured(self) -> bool:
        return bool(self.dockhand_url and self.dockhand_token.get_secret_value())

    @property
    def oidc_configured(self) -> bool:
        return bool(self.oidc_issuer and self.oidc_client_id)


@lru_cache
def get_config() -> Config:
    try:
        return Config()
    except Exception as exc:  # pydantic_settings.SettingsError beim Lesen der Secrets
        if "SecretsSettingsSource" in str(exc):
            raise SystemExit(
                f"Moni: Secret-Datei unter {SECRETS_DIR} nicht lesbar ({exc}). Moni läuft als UID 10001 – "
                "auf dem Host z. B. 'chown 10001 /opt/moni/secrets/* && chmod 600 /opt/moni/secrets/*'."
            ) from exc
        raise
