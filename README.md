# Moni

Selbst gehostetes Update-Dashboard fürs Homelab: sammelt ausstehende Updates von Debian-Hosts,
Proxmox, Dockhand-Containern und Synology DSM, bewertet die behobenen CVEs mit CVSS, EPSS und
CISA KEV und meldet sich per [ntfy](https://ntfy.sh). **Moni ist rein lesend und führt keine
Updates aus.**

Plan und Stand: [docs/PLAN.md](docs/PLAN.md)

## Stand

Schritt 1 (Grundgerüst) ist fertig:

- FastAPI + SQLite + APScheduler, server-gerenderte UI mit Jinja und htmx (ohne Build-Schritt)
- Login per OIDC mit Pocket ID (PKCE, optional auf Gruppen beschränkt)
- ntfy-Anbindung mit Test-Push, Push-Protokoll und Sammelbericht zur einstellbaren Uhrzeit
- Einstellungsseite für alle Push-Regeln, Prioritäten, Schwellen und Zeiten
- PWA für iPhone und iPad, Hell/Dunkel automatisch mit Umschalter
- REST-API unter `/api/v1` (OpenAPI unter `/api/docs`, nach Login)

Die Datenquellen folgen in den nächsten Schritten.

## Betrieb (Docker Compose über Dockhand)

1. `.env.example` nach `.env` kopieren und ausfüllen.
2. In Pocket ID einen OIDC-Client anlegen, Callback-URL: `<MONI_BASE_URL>/auth/callback`.
3. Secrets als Dateien anlegen (werden als Docker-Secrets eingebunden, nicht ins Repo):
   ```sh
   mkdir -p secrets
   openssl rand -base64 48 > secrets/moni_session_secret
   printf '%s' '<Client-Secret aus Pocket ID>' > secrets/moni_oidc_client_secret   # leer = öffentlicher Client
   printf '%s' '<ntfy-Zugriffstoken>'         > secrets/moni_ntfy_token           # leer = ohne Token
   chmod 600 secrets/*
   ```
4. `docker compose up -d --build`

Daten (SQLite) liegen im Volume `moni-data`. Der Container läuft read-only, ohne Capabilities
und als unprivilegierter Benutzer.

**HTTPS:** Für die Installation als PWA (Service Worker) und sichere Cookies muss Moni über
HTTPS erreichbar sein, z. B. als Pangolin-Ressource. `FORWARDED_ALLOW_IPS` auf die Adresse des
Proxys setzen, damit Moni dessen `X-Forwarded-*`-Header vertraut.

### Auf dem iPhone/iPad installieren

In Safari die Moni-Adresse öffnen → Teilen → „Zum Home-Bildschirm“. Die installierte App hat
einen eigenen Speicher, man meldet sich dort einmal separat an (Sitzung hält 30 Tage).

## Entwicklung

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest
MONI_AUTH_DISABLED=true uvicorn app.main:create_app --factory --reload
```

`MONI_AUTH_DISABLED=true` schaltet den Login ab – nur lokal verwenden.
Die PWA-Icons werden aus `app/static/icons/icon.svg` erzeugt: `node scripts/make_icons.mjs`
(benötigt Playwright).
