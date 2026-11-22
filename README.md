# Moni

Selbst gehostetes Update-Dashboard fürs Homelab: sammelt ausstehende Updates von Debian-Hosts,
Proxmox, Dockhand-Containern und Synology DSM, bewertet die behobenen CVEs mit CVSS, EPSS und
CISA KEV und meldet sich per [ntfy](https://ntfy.sh). **Moni ist rein lesend und führt keine
Updates aus.**

Plan und Stand: [docs/PLAN.md](docs/PLAN.md)

## Stand

Schritt 1 (Grundgerüst) und Schritt 2 (Debian-Hosts) sind fertig.

Schritt 1:

- FastAPI + SQLite + APScheduler, server-gerenderte UI mit Jinja und htmx (ohne Build-Schritt)
- Login per OIDC mit Pocket ID (PKCE, optional auf Gruppen beschränkt)
- ntfy-Anbindung mit Test-Push, Push-Protokoll und Sammelbericht zur einstellbaren Uhrzeit
- Einstellungsseite für alle Push-Regeln, Prioritäten, Schwellen und Zeiten
- PWA für iPhone und iPad, Hell/Dunkel automatisch mit Umschalter
- REST-API unter `/api/v1` (OpenAPI unter `/api/docs`, nach Login)

Schritt 2:

- Hosts in der UI anlegen (Pangolin-Stufe, Intervall, Adresse) → Token + Install-Befehl
- Push-Script mit systemd-Timer, nur ausgehend, außer `curl` keine Zusatzsoftware
- CVE-Berechnung zentral über den Debian Security Tracker (täglich zur einstellbaren Uhrzeit)
- Übersicht, Host-Detail mit Paketen und behobenen CVEs, „offen seit“, Reboot, stille Hosts
- Sammelbericht mit Security-Updates, Reboots und stillen Hosts

Schritt 3:

- Proxmox VE per API (nur lesend): ausstehende Updates, laufender vs. neuester Kernel (Reboot),
  gleiche CVE-Berechnung; das Quellpaket kommt aus den Debian-Paketindizes
- Proxmox-eigene Pakete (Kernel, QEMU, pve-*) werden angezeigt, haben aber keinen Security-Feed

Schritt 4:

- CVE-Bewertung: CISA KEV (täglich), EPSS von FIRST (täglich + sofort für neue CVEs),
  CVSS aus der NVD (lokal gespeichert, Rate-Limit beachtet)
- Sofort-Pushes nach den Regeln aus den Einstellungen, gebündelt je System; jede Kombination aus
  System und CVE nur einmal, erneut nur bei Eskalation (neu in KEV, EPSS über Schwelle, höhere Stufe)
- Alarm, wenn sich ein System nicht mehr meldet (einmal pro Ausfall)
- Risikoübersicht mit KEV/CVSS/EPSS und Push-Status, CVE-Detailseite, Sammelbericht mit „offen und kritisch“

Schritt 5:

- Container aus Dockhand (alle Umgebungen, nur GET), Pangolin-Stufe je Container
- Bei neuem Image: Trivy scannt altes und neues Image direkt aus der Registry und zeigt den
  Unterschied (behoben / neu / bleibt offen); Sofort-Push, wenn das Update eine kritische CVE behebt
  oder eine behobene CVE in KEV steht bzw. über den CVSS/EPSS-Schwellen liegt
- Ohne neues Image: offene CVEs nur in der Anzeige („Ohne Fix“), kein Push

Schritt 6:

- Synology DSM per Web-API: DSM-Update und Paket-Updates (installiert vs. Katalog)
- Security-RSS von Synology: neue Hinweise (letzte 30 Tage), die DSM oder ein installiertes Paket
  nennen, werden einmal gemeldet; ohne Versionslogik

Schritt 3b:

- Home Assistant (HAOS) per REST-API: Updates für Core, Supervisor, OS, Add-ons und HACS
- Sicherheitshinweise für Core (OSV.dev) sowie Supervisor und OS (GitHub Security Advisories);
  behebt ein verfügbares Update einen Hinweis, gelten dieselben Regeln wie bei den Hosts

## Host anbinden

1. In Moni unter **Systeme → Host hinzufügen** Namen, Pangolin-Stufe und die Adresse eintragen,
   unter der der Host Moni erreicht (bei den VPS: durch den Pangolin-CLI-Tunnel).
2. Den angezeigten Befehl auf dem Host ausführen (als root bzw. mit sudo). Der Token erscheint nur einmal.
3. Der Host meldet sich sofort und danach im eingestellten Intervall.

Entfernen auf dem Host: `sudo moni-agent uninstall`. Ausgehende Verbindungen: nur zu Moni
(und `apt-get update` zu den eigenen Paketquellen).

Moni selbst braucht ausgehend: `security-tracker.debian.org` (CVE-Daten), `deb.debian.org`
(Paketindizes, nur für Proxmox), `www.cisa.gov` (KEV), `api.first.org` (EPSS) und
`services.nvd.nist.gov` (CVSS).

**NVD-API-Key (empfohlen, kostenlos):** Ohne Key erlaubt die NVD nur 5 Abfragen je 30 Sekunden –
beim ersten Start mit ein paar hundert CVEs dauert die CVSS-Bewertung dann rund eine halbe Stunde.
Key beantragen unter <https://nvd.nist.gov/developers/request-an-api-key> und als
`secrets/moni_nvd_api_key` ablegen.

## Proxmox anbinden

Auf dem Proxmox-Host (als root) einen Benutzer und Token nur zum Lesen anlegen:

```sh
pveum user add moni@pve --comment "Moni (nur lesend)"
pveum acl modify / --users moni@pve --roles PVEAuditor
pveum user token add moni@pve moni --privsep 1          # zeigt das Token-Geheimnis einmal an
pveum acl modify / --tokens 'moni@pve!moni' --roles PVEAuditor
```

Bei `--privsep 1` gilt die Schnittmenge aus Benutzer- und Token-Rechten – deshalb bekommen
beide die Rolle `PVEAuditor` (enthält `Sys.Audit`, kein Schreibrecht).

```sh
```

Dann in Moni:

```sh
printf '%s' 'moni@pve!moni=<geheimnis>' > secrets/moni_proxmox_token
cp /etc/pve/pve-root-ca.pem secrets/moni_proxmox_ca      # vom Proxmox-Host holen, für TLS-Prüfung
```

und in `.env` `MONI_PROXMOX_URL=https://<proxmox-ip>:8006` setzen. Moni fragt im Intervall
unter Einstellungen → Zeitplan ab (Standard 6 h), sofort über Systeme → „Jetzt abfragen“.
Alle Knoten eines Clusters erscheinen als eigene Systeme (Pangolin-Stufe 4 voreingestellt).

## Home Assistant anbinden

1. In Home Assistant einen eigenen Benutzer für Moni anlegen und als dieser Benutzer unter
   *Profil → Sicherheit* einen Long-Lived Access Token erzeugen.
2. Token als `secrets/moni_ha_token` ablegen, `MONI_HA_URL=http://<ha-ip>:8123` in `.env` setzen
   (direkt im LAN – über Pangolin würde dessen Anmeldung die API-Aufrufe abfangen).
3. Unter **Systeme → Home Assistant → Jetzt abfragen** prüfen. Sieht der Benutzer die Updates für
   Supervisor, OS oder Add-ons nicht, braucht er Admin-Rechte (Moni liest trotzdem nur).

Kein Zugriff auf die VM, kein SSH, keine Rechte in Proxmox nötig. Moni braucht ausgehend
`api.osv.dev` und `api.github.com` für die Sicherheitshinweise.

## Synology anbinden

1. In DSM einen Benutzer nur für Moni anlegen, Gruppe *administrators* (die Update- und
   Paket-APIs verlangen Admin-Rechte), 2-Faktor-Anmeldung für diesen Benutzer aus.
   Am besten Anmeldung nur aus dem LAN erlauben (Systemsteuerung → Sicherheit → Konto).
2. `MONI_SYNOLOGY_URL=https://<nas-ip>:5001` und `MONI_SYNOLOGY_USER` in `.env`, Passwort als
   `secrets/moni_synology_password`.
3. Unter **Systeme → Synology DSM → Jetzt abfragen** prüfen.

Moni braucht ausgehend `www.synology.com` (Security-RSS).

## Dockhand anbinden

1. In Dockhand einen eigenen Benutzer nur für Moni anlegen und für ihn einen API-Token erzeugen.
   (Rollen gibt es nur in der Enterprise-Version – der Token hat Admin-Rechte; Moni ruft
   ausschließlich GET-Endpunkte auf. Behandle Moni deshalb selbst als kritisches System.)
2. Token als `secrets/moni_dockhand_token` ablegen, `MONI_DOCKHAND_URL` in `.env` setzen.
3. In Dockhand die eigenen Benachrichtigungen für Updates und CVEs abschalten – Moni meldet.
4. Unter **Container → Jetzt abfragen** prüfen. Die Diagnose auf jeder Container-Seite zeigt,
   welche Felder Dockhand liefert. Fehlt der Digest des laufenden Images, ist kein Vergleich möglich.

Genutzt werden `/api/environments`, `/api/containers?env=…`, `/api/containers/pending-updates?env=…`
und `/api/images?env=…`. Die Feldnamen liest Moni tolerant (z. B. `currentDigest`, `RepoDigests`).
Trivy lädt die Images direkt aus der Registry; Images aus privaten Registries brauchen Zugangsdaten
und werden derzeit nicht gescannt. Damit Docker-Hub-Limits nicht greifen, scannt Moni höchstens
`MONI_SCANS_PER_RUN` Images je Abfrage und speichert Ergebnisse je Digest.

## Betrieb (Docker Compose über Dockhand)

1. `.env.example` nach `.env` kopieren und ausfüllen.
2. In Pocket ID einen OIDC-Client anlegen, Callback-URL: `<MONI_BASE_URL>/auth/callback`.
3. Secrets als Dateien anlegen (werden als Docker-Secrets eingebunden, nicht ins Repo):
   ```sh
   mkdir -p secrets
   openssl rand -base64 48 > secrets/moni_session_secret
   printf '%s' '<Client-Secret aus Pocket ID>' > secrets/moni_oidc_client_secret   # leer = öffentlicher Client
   printf '%s' '<ntfy-Zugriffstoken>'         > secrets/moni_ntfy_token           # leer = ohne Token
   touch secrets/moni_proxmox_token secrets/moni_proxmox_ca                     # leer = ohne Proxmox
   printf '%s' '<NVD-API-Key>'               > secrets/moni_nvd_api_key          # optional, siehe unten
   touch secrets/moni_dockhand_token secrets/moni_ha_token secrets/moni_synology_password  # leer = ohne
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
