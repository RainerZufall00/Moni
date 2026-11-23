# Moni

Selbst gehostetes Update-Dashboard fürs Homelab. Moni sammelt ausstehende Updates von
Debian- und Ubuntu-Hosts, Proxmox, Home Assistant, Synology DSM und Dockhand-Containern. Es bewertet,
welche Sicherheitslücken ein Update wirklich behebt (CISA KEV, EPSS, CVSS), und meldet sich
per [ntfy](https://ntfy.sh). **Moni ist rein lesend und führt keine Updates aus.**

- Plan und Entscheidungen: [docs/PLAN.md](docs/PLAN.md)
- Go-live-Checkliste: [docs/DEPLOY.md](docs/DEPLOY.md)

## Funktionen

| Quelle | Wie | Sicherheitsbewertung |
|---|---|---|
| Debian-Hosts (VMs, VPS, LXC) | Push-Script mit systemd-Timer, nur ausgehend | Debian Security Tracker: CVEs, die das ausstehende Update behebt |
| Ubuntu-Hosts | dasselbe Push-Script | Sicherheitsdaten von Canonical über OSV.dev (auch Ubuntu Pro/ESM) |
| Proxmox VE | API, Token mit `PVEAuditor` | wie Debian; Proxmox-eigene Pakete ohne Feed |
| Home Assistant OS | REST-API, Long-Lived Token | Core über OSV.dev, Supervisor/OS über GitHub Advisories |
| Synology DSM | Web-API, eigener Benutzer | Synology-Security-RSS (Hinweise zu DSM/installierten Paketen) |
| Container (Dockhand) | Dockhand-API, nur GET | Trivy vergleicht altes und neues Image: behoben / neu / bleibt |

Jede CVE wird mit **CISA KEV**, **EPSS** (FIRST) und **CVSS** (NVD) angereichert. Grundregel: nur
CVEs mit verfügbarem Fix zählen.

**Benachrichtigungen** (alles unter *Einstellungen* anpassbar):

- Sofort-Push: CVE in KEV · CVSS/EPSS über Schwelle bei öffentlich erreichbaren Diensten
  (Pangolin-Stufe 1–2) · neues Image behebt kritische CVE · neuer Synology-Hinweis
- Einmal pro System und CVE; erneut nur bei Eskalation (neu in KEV, EPSS über Schwelle, höhere Stufe)
- Alarm, wenn sich ein System nicht mehr meldet
- Täglicher Sammelbericht mit allem Übrigen und „offen seit“

**Oberfläche:** server-gerendert (Jinja + htmx), als PWA für iPhone und iPad, Hell/Dunkel
automatisch mit Umschalter. Login per OIDC mit Pocket ID. REST-API unter `/api/v1`
(OpenAPI unter `/api/docs`, nach Login).

## Installation

Moni läuft mit Docker Compose auf einer Docker-VM im LAN (z. B. als Stack in Dockhand).

**Als Stack in Dockhand:** [`compose.dockhand.yaml`](compose.dockhand.yaml) verwenden. Sie zieht
das fertige Image `ghcr.io/rainerzufall00/moni:latest`. Als Umgebungsvariablen braucht der Stack nur
die Anmeldung: `MONI_BASE_URL`, `MONI_OIDC_ISSUER`, `MONI_OIDC_CLIENT_ID` (und ggf.
`MONI_OIDC_CLIENT_SECRET`). Alles andere – ntfy, Proxmox, Home Assistant, Synology, Dockhand,
NVD-Key – richtest du danach in Moni unter **Einstellungen → Einrichtung** ein: Jede Quelle hat dort eine
Schritt-für-Schritt-Anleitung mit Befehlen zum Kopieren und einem Verbindungstest.
Zugangsdaten werden dort verschlüsselt gespeichert. Weil das Image privat ist, in Dockhand die
Registry `ghcr.io` mit GitHub-Benutzer und einem Token (`read:packages`) hinterlegen.

**Selbst bauen** (`compose.yaml`, mit `.env`):

1. `.env.example` nach `.env` kopieren und ausfüllen.
2. In Pocket ID einen OIDC-Client anlegen, Callback-URL: `<MONI_BASE_URL>/auth/callback`.
3. Secrets als Dateien anlegen (werden als Docker-Secrets eingebunden, nie ins Repo):
   ```sh
   mkdir -p secrets
   openssl rand -base64 48 > secrets/moni_session_secret
   printf '%s' '<Client-Secret aus Pocket ID>' > secrets/moni_oidc_client_secret  # leer = öffentlicher Client
   printf '%s' '<ntfy-Zugriffstoken>'         > secrets/moni_ntfy_token          # leer = ohne Token
   printf '%s' '<NVD-API-Key>'               > secrets/moni_nvd_api_key         # empfohlen, siehe unten
   # leer lassen, solange die Quelle nicht angebunden ist:
   touch secrets/moni_proxmox_token secrets/moni_proxmox_ca secrets/moni_dockhand_token \
         secrets/moni_ha_token secrets/moni_synology_password
   chmod 600 secrets/* && chown 10001 secrets/*                               # Moni läuft als UID 10001
   ```
4. `docker compose up -d --build`, anmelden, unter *Einstellungen* einen Test-Push senden.

Der Container läuft read-only, ohne Capabilities und als unprivilegierter Benutzer; Daten
(SQLite) liegen im Volume `moni-data`.

**Scanner-Container:** Trivy läuft im eigenen Container `moni-scanner` (gleiches Image,
`python -m app.scanner`) – ohne Zugangsdaten, ohne Datenverzeichnis, ohne Port nach außen. Moni
schickt ihm Scan-Aufträge im Compose-Netz; Registry-Zugänge nur für den jeweiligen Aufruf. So
wertet Trivy fremde Image-Schichten nie dort aus, wo die Tokens liegen. Die Trivy-Datenbank liegt
im Volume `trivy-cache`. Moni selbst führt Trivy nie aus – ist der Scanner nicht erreichbar, schlagen
Scans fehl, statt auf Moni auszuweichen (nur alte Compose mit `MONI_TRIVY_SERVER` nutzen noch den alten Weg).

**HTTPS** ist für die PWA (Service Worker) und sichere Cookies nötig, z. B. als Pangolin-Ressource.
`FORWARDED_ALLOW_IPS` auf die Adresse des Proxys setzen.

**NVD-API-Key** (kostenlos, <https://nvd.nist.gov/developers/request-an-api-key>): Ohne Key
erlaubt die NVD nur 5 Abfragen je 30 Sekunden – die erste CVSS-Bewertung dauert dann deutlich länger.

**Ausgehende Verbindungen von Moni:** `security-tracker.debian.org`, `deb.debian.org`,
`www.cisa.gov`, `api.first.org`, `services.nvd.nist.gov`, `api.osv.dev`, `api.github.com`,
`www.synology.com`, für Repositories `api.github.com`; Trivy zusätzlich `mirror.gcr.io` und die Registries der Images (bei ghcr.io
auch `pkg-containers.githubusercontent.com`).

### Auf dem iPhone/iPad

In Safari die Moni-Adresse öffnen → Teilen → „Zum Home-Bildschirm“. Die installierte App hat
einen eigenen Speicher; man meldet sich dort einmal separat an (Sitzung hält 30 Tage).

## Quellen anbinden

Am einfachsten über **Einstellungen → Einrichtung** in Moni: Dort steht für jede Quelle genau, was
zu tun ist, mit Befehlen zum Kopieren und einem Verbindungstest. Hier dasselbe zum Nachlesen.

### Debian- und Ubuntu-Hosts

Ubuntu-Hosts richtest du genauso ein. Statt des Debian Security Trackers nutzt Moni dort die
Sicherheitsdaten von Canonical über OSV.dev (`api.osv.dev`): Behoben ist, was in der installierten
Version als Lücke gilt und in der neuen nicht mehr. Neue Ubuntu-Hinweise erscheinen dort meist
innerhalb eines Tages; Moni rechnet bei jeder Meldung und täglich neu.

1. *Einrichtung → Debian-Hosts* (oder *Systeme → Debian-Host*): Name, ob der Host selbst aus dem
   Internet erreichbar ist (VPS) oder nur im Heimnetz, und die Adresse, unter der der Host Moni
   erreicht (bei den VPS: durch den Pangolin-CLI-Tunnel).
2. Den angezeigten Befehl auf dem Host ausführen (root/sudo). Der Token erscheint nur einmal.
   Der Befehl lädt das Script, prüft es gegen die in Moni angezeigte Prüfsumme und startet es erst
   dann als root – auch über `http://` im LAN kann so niemand ein anderes Script unterschieben.
   Über `http://` gehen Token und Paketliste allerdings im Klartext übers Netz: nur im Heimnetz
   oder durch einen Tunnel, sonst eine `https://`-Adresse nehmen.
3. Der Host meldet sich sofort – die Seite zeigt das live an – und danach im eingestellten Intervall.

Das Script legt `/usr/local/sbin/moni-agent`, `/etc/moni-agent.conf` (nur root lesbar) und
`moni-agent.timer` an; außer `curl` keine Zusatzsoftware. Entfernen: `sudo moni-agent uninstall`.
Ab Agent v4 kommt ein apt-Hook dazu (`/etc/apt/apt.conf.d/99moni-agent`): Nach jedem apt-/dpkg-Lauf,
auch durch unattended-upgrades, meldet sich der Agent zwei Minuten später – eingespielte Updates und
ihre CVEs verschwinden so gleich aus Moni statt erst bei der nächsten regulären Meldung. Abschalten
mit `MONI_APT_HOOK=0` in `/etc/moni-agent.conf`.
Aktualisieren: `sudo moni-agent update <sha256>` – die Prüfsumme steht in Moni beim Host.

### Proxmox VE

Auf dem Proxmox-Host einen Benutzer und Token nur zum Lesen anlegen:

```sh
pveum user add moni@pve --comment "Moni (nur lesend)"
pveum acl modify / --users moni@pve --roles PVEAuditor
pveum user token add moni@pve moni --privsep 0          # zeigt das Token-Geheimnis einmal an
```

Mit `--privsep 0` hat der Token genau die Rechte des Benutzers – Rolle `PVEAuditor` (enthält
`Sys.Audit`, kein Schreibrecht). Ein vorhandener Token mit `--privsep 1` funktioniert weiter, wenn
auch er die Rolle hat. Dann in Moni unter *Einrichtung → Proxmox VE*: Adresse
`https://<proxmox-ip>:8006`, Token-Geheimnis (Zeile `value`) und für die TLS-Prüfung den Inhalt
von `/etc/pve/pve-root-ca.pem` eintragen, *Speichern & prüfen*. Jeder Knoten wird ein System (Pangolin-Stufe 4 voreingestellt).

### Home Assistant

1. Eigenen Benutzer für Moni anlegen, als dieser unter *Profil → Sicherheit* einen
   Long-Lived Access Token erzeugen.
2. In Moni unter *Einrichtung → Home Assistant* Adresse
   (`http://<ha-ip>:8123`, direkt im LAN – über Pangolin würde dessen Anmeldung die API-Aufrufe
   abfangen) und Token eintragen, *Speichern & prüfen*. Meldet die Prüfung, dass Supervisor- oder
   OS-Updates nicht sichtbar sind, braucht der Benutzer Admin-Rechte (Moni liest trotzdem nur).

Kein Zugriff auf die VM, kein SSH, keine Rechte in Proxmox nötig.

### Synology DSM

1. In DSM einen Benutzer nur für Moni anlegen, Gruppe *administrators* (die Update- und
   Paket-APIs verlangen Admin-Rechte), ohne 2-Faktor; am besten Anmeldung nur aus dem LAN.
2. In Moni unter *Einrichtung → Synology DSM* Adresse (`https://<nas-ip>:5001`),
   Benutzer und Passwort eintragen, *Speichern & prüfen* (bei selbst signiertem Zertifikat
   „TLS-Zertifikat prüfen“ abwählen).

### Dockhand (Container)

1. In Dockhand einen eigenen Benutzer für Moni anlegen und einen API-Token erzeugen. Rollen gibt
   es nur in der Enterprise-Version – der Token hat Admin-Rechte; Moni ruft nur GET-Endpunkte auf.
2. In Moni unter *Einrichtung → Dockhand* Adresse und Token eintragen,
   *Speichern & prüfen*.
3. In Dockhand die eigenen Benachrichtigungen für Updates und CVEs abschalten.
4. Unter *Container* jeden Container einstufen (Spalte „Erreichbarkeit“, Pangolin-Stufe 1–4).
   Container mit Pangolin-Docker-Labels (`pangolin.public-resources.*`, `pangolin.private-resources.*`)
   stuft Moni selbst ein; eine Handeinstufung hat Vorrang.

Den Digest des laufenden Images nimmt Moni von Dockhand, wenn es ihn liefert. Sonst scannt Trivy
das Image über seinen Tag – solange Dockhand kein Update meldet, ist das genau das laufende Image –
und Moni merkt sich den Digest für den Vergleich alt gegen neu beim nächsten Update. Die
**Diagnose** auf jeder Container-Seite zeigt die Felder aus Dockhand und woher der Digest stammt.

**Eigene Images:** Selbst gebaute Images (oder solche, die nie eine neue Version bekommen) auf
der Container-Seite als *Eigenes Image* markieren. Dann meldet Moni jede kritische oder hohe Lücke
im laufenden Image, für die es in einer Abhängigkeit einen Fix gibt (Regel „Lücke in eigenem
Image“, wahlweise nur kritische), scannt bei jeder Abfrage (Standard alle 6 h) und sofort nach einem
neuen Build, und listet sie im Sammelbericht. Fremde Images ohne Update prüft Moni wöchentlich –
neue Lücken darin zählen erst, wenn ein neues Image sie behebt; das wird sofort gescannt.

**Private Registries:** Trivy lädt die Images direkt aus der Registry. Für private Images unter
*Einrichtung → Private Registries* einen Lese-Zugang hinterlegen (ghcr.io: Token mit
`read:packages`; Docker Hub: Read-only-Token). Moni gibt ihn Trivy nur für den jeweiligen Aufruf
als eigene Docker-Konfiguration mit. Alternativ `MONI_REGISTRY_AUTH='{"ghcr.io":"benutzer:token"}'`.
Nur lokal gebaute Images, die in keiner Registry liegen (z. B. `image: voya` mit `build: .`), kann
Trivy nicht scannen – Moni zeigt dann „Nur lokal gebaut“. Abhilfe: das Image per GitHub Actions nach
`ghcr.io/<benutzer>/<name>` bauen lassen (wie Moni selbst, siehe `.github/workflows/ci.yml`) und den
Container mit diesem Namen starten.
Wegen der Docker-Hub-Limits scannt Moni höchstens `MONI_SCANS_PER_RUN` Images je Abfrage und
speichert Ergebnisse je Digest.

### GitHub-Repositories (eigene Apps)

Für Apps, die nicht im Homelab laufen (z. B. iOS-Apps): *Einrichtung → GitHub-Repositories*.

1. Feingranularen Token anlegen: nur die gewünschten Repositories, Recht **Contents: Read-only**.
2. Token eintragen, speichern – dann die Repositories auswählen.
3. Moni liest täglich und bei neuen Commits die Lockfiles des Standard-Branches
   (`Package.resolved`, `Podfile.lock`, `package-lock.json`, `requirements.txt`, `go.mod`, …) und lässt sie
   im Scanner-Container prüfen. Gemeldet wird nach der Regel „Lücke in einem Repository“:
   Abhängigkeit aktualisieren, App neu bauen.

Grenzen: Für CocoaPods gibt es keine Lücken-Datenbank (Pakete werden nur erkannt); Swift-Pakete sind
in der GitHub Advisory Database dünn vertreten; Lücken in Apples Frameworks behebt das iOS-Update.

## Betrieb

**Sicherung** (konsistent, auch im laufenden Betrieb; die letzten 7 bleiben im Volume):

```sh
docker exec -u 10001 moni python -m app.backup   # als Moni-Benutzer (Container ohne Root-Rechte)
docker cp moni:/data/backup/ ./moni-backup/
```

Die Sicherung enthält `moni-secret.key`, den Schlüssel der in der Oberfläche gespeicherten
Zugangsdaten – sicher ablegen. Wiederherstellen: Datenbank als `/data/moni.db`, Schlüssel als
`/data/.secret_key` ins Volume.

**Update von Moni:** `git pull && docker compose up -d --build`. Neue Datenbank-Spalten werden
beim Start automatisch ergänzt. Moni räumt täglich auf (Push-Protokoll 180 Tage, erledigte CVEs
ein Jahr); was schon gemeldet wurde, bleibt gespeichert.

**Container-Image aus GitHub Actions:** Die Pipeline testet jeden Push und baut das Image; auf
`main` und bei Versions-Tags (`v1.0.0`) wird es nach `ghcr.io/<owner>/moni` veröffentlicht.
Bei einem privaten Repository ist auch das Image privat – zum Ziehen braucht Dockhand einen
GitHub-Token mit `read:packages` (Registry `ghcr.io`). Alternativ baut `compose.yaml` das Image
weiterhin selbst (`build: .`).

## Entwicklung

```sh
uv sync --extra dev          # genau die Versionen aus uv.lock (mit Prüfsummen)
uv run pytest
MONI_AUTH_DISABLED=true uv run uvicorn app.main:create_app --factory --reload
```

Abhängigkeiten ändern: in `pyproject.toml` eintragen, dann `uv lock` und `uv.lock` mit committen.
Alle Versionen sind fest gepinnt – Python-Pakete in `uv.lock` (mit Hashes, im Image per
`pip --require-hashes` geprüft), Basis-Images im `Dockerfile` per Digest, GitHub Actions per
Commit. Updates schlägt Dependabot wöchentlich als Pull-Request vor (`.github/dependabot.yml`).

`MONI_AUTH_DISABLED=true` schaltet den Login ab – nur lokal verwenden.
Die PWA-Icons werden aus `app/static/icons/icon.svg` erzeugt: `node scripts/make_icons.mjs`
(benötigt Playwright).
