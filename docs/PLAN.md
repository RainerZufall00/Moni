# Projekt: Homelab Update-Dashboard (nur Anzeige und Benachrichtigung)

## Ziel
Ein selbst gehostetes Dashboard, das alle Systeme im Homelab auf ausstehende Updates
und Sicherheitslücken überwacht, sie bewertet und per Push benachrichtigt.
**Das Dashboard führt selbst keine Updates aus.** Es ist rein lesend. Updates mache ich
weiterhin manuell (Container über Dockhand, Hosts per SSH/apt).

Neu gegenüber vorhandenen Tools (Dockhand, PatchMon usw.) ist vor allem:
- Bewertung der CVEs mit KEV, EPSS und CVSS – für **Debian-Updates und Container**
- Image-Vergleich: Welche CVEs behebt ein Container-Update wirklich?
- Eine Übersicht über alle Systeme

## Umgebung
- **Proxmox-VE-Host** (`proxmox.local`), Community-Repo `pve-no-subscription`, mehrere VMs (**Debian**, dazu **Home Assistant OS**)
- **2 VPS** bei einem externen Anbieter, Container über Dockhand per Hawser-Agent verwaltet
- **Dockhand** läuft auf einer VM vor Ort (192.168.33.222); Hawser-Agents verbinden sich über die Pangolin-CLI (systemd-Dienst)
- **Synology NAS** mit DSM, Container dort ebenfalls über Dockhand
- **Pangolin** (Reverse Proxy auf VPS) mit **Pocket ID** als Identity Provider
- Benachrichtigung: **ntfy** (self-hosted)
- Container-Images: **immer `latest`**

## Architektur
- **Ein LXC-Container im LAN** mit Docker Compose (Deployment über Dockhand)
- **Backend:** Python mit FastAPI, SQLite als Datenbank, APScheduler
- **Web-UI:** vollständig, server-gerendert (Jinja + htmx), kein eigenes Frontend-Build
- **REST-API** mit OpenAPI (für eine spätere iOS-App, aktuell kein Thema)
- **Trivy** als eigener Container im Server-Modus, nur für Image-Scans
- **Login:** OIDC mit Pocket ID direkt im Dashboard (gilt auch beim Zugriff aus dem LAN)
- **Takt:** Datenabfrage bzw. Push alle 6 h, KEV/EPSS täglich cachen, Sammelbericht um 7:00 – **alle Zeiten in der UI einstellbar**

## Datenquellen

### 1. Debian-Hosts (VMs und VPS)
- **Push-Modell:** systemd-Timer pro Host, alle 6 h, nur ausgehende Verbindung
- Die VPS pushen durch den bestehenden **Pangolin-CLI-Tunnel** (kein öffentlicher Endpunkt)
- Inhalt (schlank, keine Zusatzsoftware auf dem Host, kein debsecan, kein Trivy):
  - Liste der ausstehenden Updates (`apt list --upgradable`: Paket, installierte Version, Kandidat, Quelle)
  - Hostname, Debian-Version, Kernel, Reboot nötig (`/var/run/reboot-required`)
- **CVE-Berechnung zentral auf dem Server:** Abgleich der ausstehenden Updates mit dem
  Debian Security Tracker → welche CVEs behebt das Update (Debian-Versionsvergleich mit `python-debian`)
- Nur CVEs mit verfügbarem Fix; CVEs ohne Fix werden bei Hosts nicht erfasst
- Host wird **in der UI angelegt** → Token pro Host + Install-Befehl für Script und Timer

**Umsetzung (Schritt 2):**
- Install-Befehl: Script mit `curl` laden, gegen die in Moni angezeigte SHA-256 prüfen, dann
  `sudo MONI_URL=… MONI_TOKEN=mn_… sh` (Agent-Update ebenso: `moni-agent update <sha256>`)
  → legt `/usr/local/sbin/moni-agent`, `/etc/moni-agent.conf` (0600) und `moni-agent.timer` an; Entfernen mit `moni-agent uninstall`
- Der Agent schickt nur Rohdaten (`/etc/os-release`, `apt list --upgradable`, `dpkg-query` mit Quellpaket,
  Reboot-Datei) per `curl -F` an `POST /api/v1/ingest`; ausgewertet wird auf dem Server
- Vor dem Melden `apt-get update` (abschaltbar mit `MONI_APT_UPDATE=0`)
- Token nur als SHA-256-Hash gespeichert, wird nur beim Anlegen/Erneuern einmal angezeigt
- Tracker-JSON (~90 MB) wird täglich per Datenstrom (ijson) eingelesen; gespeichert werden nur behobene
  CVEs je Quellpaket und Release (ohne sid). CVE gilt als „vom Update behoben“, wenn
  `installiert < fixed_version ≤ Kandidat` (Debian-Versionsvergleich)
- „Offen seit“ = erster Push, in dem die CVE auftauchte; nach dem Einspielen wird sie als erledigt markiert
- Getestet mit einem Debian-13.0-Container: 31 Updates, 68 CVEs – identisch mit einer unabhängigen
  Neuberechnung aus den Tracker-Rohdaten

### 2. Proxmox-Host
- **API:** `GET /nodes/{node}/apt/update` mit eigenem Token (`Sys.Audit`, nur lesen)
- CVE-Bewertung der Debian-Pakete **zentral auf dem Server**, gleiche Logik wie bei den Hosts
- Bewertet werden nur Pakete mit ausstehendem Update
- `pve-*`-Pakete: kein maschinenlesbarer Security-Feed (nur Forum-Threads) → offener Punkt

**Umsetzung (Schritt 3):**
- Token-Benutzer `moni@pve` mit Rolle `PVEAuditor` (Token mit `--privsep 0`, erbt die Benutzerrechte), nur GET-Aufrufe:
  `/nodes`, `/nodes/{node}/version`, `/nodes/{node}/status`, `/nodes/{node}/apt/update`, `/nodes/{node}/apt/versions`
- `apt/update` liefert die von Proxmox gecachte Liste (`pveupdate` aktualisiert sie täglich); Moni löst kein `apt update` aus
- Die API nennt **kein Quellpaket** → Zuordnung Binär → Quelle aus den Debian-Paketindizes
  (`Packages.xz` von main, -updates, -security; ~10 MB je Release, täglich mit dem Tracker)
- Debian-Release aus der PVE-Version (8 → bookworm, 9 → trixie)
- Nur Pakete mit Origin „Debian“ werden mit dem Tracker abgeglichen; „Proxmox“-Pakete erscheinen mit „kein Feed“
- Reboot nötig, wenn der neueste installierte Kernel nicht der laufende ist (`apt/versions`: `RunningKernel`)
- Jeder Knoten wird ein eigenes System (Stufe 4 voreingestellt); TLS-Prüfung mit der Proxmox-CA als Secret

### 5. Home Assistant (HAOS-VM auf Proxmox)
- HAOS ist kein Debian (Buildroot-Appliance, kein apt, keine Root-Shell) → kein Push-Script, kein Debian-Tracker
- **Pull über die REST-API** von HA im LAN (`http://<ha-ip>:8123`), nicht über Pangolin (dessen Auth würde die API-Aufrufe abfangen)
  - Benötigt nur einen eigenen HA-Benutzer mit Long-Lived Access Token (Docker-Secret) – kein Zugriff auf die VM, kein SSH
  - Update-Status: `GET /api/states` → `update.*`-Entities (Core, Supervisor, OS, Add-ons, HACS) mit installierter/neuester Version
  - Zu prüfen: Sieht ein Nicht-Admin-Benutzer alle Update-Entities (v. a. Add-ons/OS)? Sonst Admin-Benutzer nur für Moni (Ausnahme wie Dockhand/DSM)
- **Security:** GitHub Security Advisories von Home Assistant (Core, Supervisor, OS) mit CVE, CVSS, betroffenen und
  gepatchten Versionen; für Core alternativ OSV.dev (PyPI-Paket `homeassistant`)
  - CVE gilt als „vom Update behoben“, wenn installiert < gepatcht ≤ verfügbar → gleiche Regeln (KEV, EPSS, Stufe)
- Lücken: HAOS-Kernel ohne Feed (wie `pve-*`; ggf. CVE-Nummern aus den Release-Notes lesen), Add-ons nur „Update verfügbar“
  (später optional Trivy-Vergleich der offiziellen Add-on-Images von ghcr.io), HACS ohne Feed
- Optional: HA-Alerts (alerts.home-assistant.io) mit den installierten Integrationen (`GET /api/config`) abgleichen
- Moni braucht ausgehend `api.github.com` bzw. `api.osv.dev`

**Umsetzung (Schritt 3b):** HA wird als System (`kind=homeassistant`, Stufe 2 voreingestellt) geführt; Updates erscheinen
als Pakete (Add-ons/HACS mit „kein Feed“), Funde als CVEs mit Fix. Core-Hinweise über OSV (echte Daten getestet),
Supervisor/OS über die GitHub-API (in der Entwicklungsumgebung nicht erreichbar, gegen das dokumentierte Format getestet).
CVSS aus dem Advisory, falls die NVD keinen Wert hat. HA-Alerts und CVEs aus OS-Release-Notes: noch nicht umgesetzt.

### 3. Container (Dockhand)
- **Admin-Token** von Dockhand (Rollen/RBAC gibt es nur in der Enterprise-Version)
  - Eigener Dockhand-User nur fürs Dashboard
  - Token als Docker-Secret, nicht im Compose-File
  - Code verwendet ausschließlich GET-Aufrufe
- Update-Status: `GET /api/containers/pending-updates?env=ID` (`hasImageUpdate`, `newerVersion`, …)
- Dockhands eigene Benachrichtigungen (Updates, CVEs) **abschalten** → nur das Dashboard pusht

### 4. Synology DSM
- Eigener Account nur fürs Dashboard (**Admin-Rechte nötig**)
- DSM-Updates: `SYNO.Core.Upgrade.Server` → `check`
- Paket-Updates: installierte Pakete (`SYNO.Core.Package` → `list`) mit Katalog (`SYNO.Core.Package.Server` → `list`) vergleichen
- Security: **Synology-Advisory-RSS** (`https://www.synology.com/api/rssfeed/security/en-uk`) –
  neue Advisories, die DSM oder ein installiertes Paket nennen, werden gemeldet (keine exakte Versionslogik)

**Umsetzung (Schritt 6):** DSM-API über `entry.cgi` (POST, Sitzung wird nach jeder Abfrage abgemeldet), Antworten tolerant
gelesen; NAS als System (`kind=synology`, Stufe 3). RSS alle 6 h; Abgleich der Produkte im Titel mit „DSM“ und den Namen
der installierten Pakete (ohne „Synology“-Präfix, ohne Klammerzusatz); gemeldet werden nur Hinweise der letzten 30 Tage,
„None of Synology's products are affected“ wird ignoriert. Der Status „ongoing/resolved“ steht nicht im RSS.
DSM-API gegen das dokumentierte Format getestet, **noch nicht gegen die echte NAS**.

## CVE-Bewertung
Für jede CVE mit verfügbarem Fix:
- **CVSS** (NVD): Schweregrad 0–10
- **EPSS** (FIRST): `https://api.first.org/data/v1/epss?cve=…` (ohne Auth, 1000 Anfragen/min)
- **CISA KEV**: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`

Grundregel: **Nur CVEs mit verfügbarem Fix zählen.** Alles ohne Fix höchstens im Dashboard, nie per Push.

**Umsetzung (Schritt 4):**
- KEV täglich komplett; EPSS täglich für alle offenen CVEs (100 je Anfrage) und alle 30 min für neue
- CVSS aus der NVD-API 2.0: bevorzugt v3.1 (Primary), dann v3.0, v4.0, v2; gespeichert; unbewertete CVEs
  („Awaiting Analysis“) täglich erneut, bewertete wöchentlich; Rate-Limit 5/30 s bzw. 50/30 s mit API-Key
- Regel-Auswertung alle 5 min und wenige Sekunden nach jedem Host-Push/jeder Abfrage
- Pushes gebündelt je System und Stufe (KEV bzw. hoch); fehlgeschlagene Pushes werden beim nächsten Lauf wiederholt
- Sortierung: KEV → kritisch (CVSS ≥ 9 oder EPSS ≥ 10 %) → jeweils nach Stufe, dann EPSS, CVSS

## Container-Logik (Image-Vergleich)
1. Dockhand meldet ein Update (neuer Digest für `latest`)
2. Eigener Trivy-Container scannt **aktuelles und neues Image** direkt aus der Registry
   (`--image-src remote`, `--ignore-unfixed`, Severity `CRITICAL,HIGH`) – gleiche DB = sauberer Vergleich
3. Angezeigt wird nur der **Unterschied**: „Update behebt X kritische CVEs, davon Y in KEV“
4. Ohne neues Image: offene CVEs nur im Dashboard, kein Push

**Umsetzung (Schritt 5):**
- Dockhand: `/api/environments`, `/api/containers?env=`, `/api/containers/pending-updates?env=`, `/api/images?env=`;
  Felder werden tolerant gelesen (verschiedene Schreibweisen), Diagnose zeigt die gelieferten Feldnamen.
  Das Dockhand-Repository untersagt das automatische Auslesen des Codes durch KI-Agenten – die Feldnamen
  sind deshalb **gegen die eigene Dockhand-Instanz zu prüfen** (deren `/api/docs`)
- Laufendes Image: Digest aus pending-updates, sonst aus `RepoDigests` des Containers bzw. von `/api/images`
- Trivy-Client im Moni-Image, Trivy-Server als eigener Container (nur intern); Scan per `repo@sha256:…`
  (`--image-src remote`, `--ignore-unfixed`, `CRITICAL,HIGH`); Cache je Digest (30 Tage), Tag-Scans 20 h
- Vergleich je (CVE, Paket): behoben / neu / bleibt; gezählt werden eindeutige CVEs
- Pangolin-Stufe je Container (Standard 3); Container verschwinden, wenn Dockhand sie nicht mehr meldet

## Erreichbarkeit (Gewichtung)
Pro Dienst bzw. Host wird die Pangolin-Stufe **in v1 manuell in der UI** gesetzt:

| Stufe | Bedeutung |
|---|---|
| 1 | Pangolin **public ohne Auth** – auch Ressourcen mit Auth, aber mit Bypass-Regeln |
| 2 | Pangolin **public mit Auth** (Pocket ID) |
| 3 | Pangolin **private** Ressource |
| 4 | Nicht über Pangolin erreichbar |

## Benachrichtigungen (ntfy)
Ein Topic, Unterscheidung über Prioritäten. **Alle Regeln, Prioritäten, Schwellen und Zeiten
sind in der UI unter Einstellungen anpassbar** (gespeichert in der Datenbank, nicht in der
Konfiguration). Die Tabelle zeigt die Vorgaben.

| Fall | Aktion (Vorgabe) | Einstellbar |
|---|---|---|
| CVE in KEV mit verfügbarem Fix (Host, Proxmox oder neues Image) | Sofort-Push, Priorität 5 | an/aus, Priorität |
| CVSS ≥ 9 oder EPSS ≥ 10 % bei Dienst in **Stufe 1 oder 2** | Sofort-Push, Priorität 4 | an/aus, Priorität, CVSS-/EPSS-Schwelle, Stufen |
| Neues Image behebt kritische CVE | Sofort-Push, Priorität 4 | an/aus, Priorität |
| Neues DSM-Advisory zu DSM oder installiertem Paket | Sofort-Push, Priorität 4 | an/aus, Priorität |
| Host meldet sich länger als 2× sein Intervall nicht | Push, Priorität 2 (einmal pro Ausfall) | an/aus, Priorität, Faktor |
| Sonstige Security-Updates, neue Images, Stufe 3/4 | Täglicher Sammelbericht um 7:00 | an/aus, Uhrzeit, Priorität, „auch leer senden“ |
| CVEs ohne Fix / ohne neues Image | Kein Push, nur im Dashboard | – |

- ntfy-Server und Topic: Vorgabe aus der Umgebung, in der UI überschreibbar; Token nur als Docker-Secret
- **Einmal melden:** pro (Host/Dienst, CVE) einmal
- **Erneut melden nur bei Eskalation** (jeweils abschaltbar): CVE landet neu in KEV, EPSS überschreitet die Schwelle oder der Dienst wird höher eingestuft
- Offene kritische CVEs stehen im Sammelbericht mit „offen seit“, ohne neuen Push
- In der UI: Test-Push, Bericht sofort senden, Protokoll aller Pushes
- Push-Links (`Click`) öffnen die passende Seite im Dashboard

## Web-UI
- Stil angelehnt an PatchMon (Slate-Grautöne, Blau als Hauptfarbe); Layout **Variante B „Risiko zuerst“**
- **Hell/Dunkel automatisch** nach System-Einstellung, mit **manuellem Umschalter** (pro Gerät gespeichert)
- **PWA für iPhone und iPad** (responsiv aus denselben Templates):
  - iPhone: Tab-Leiste unten, Listen/Karten statt breiter Tabellen, Safe Areas
  - iPad: Icon-Leiste, Liste + Detail nebeneinander
  - Desktop: volle Seitenleiste
  - Manifest, Home-Screen-Icons, Service Worker nur für die App-Hülle (keine Sicherheitsdaten offline) → **HTTPS nötig**
  - Sitzung hält 30 Tage, weil iOS den Speicher der installierten PWA von Safari trennt
- Übersicht nach Host bzw. Dienst → Pakete/Container mit Security-Markierung, CVSS, EPSS, KEV, „offen seit“
- Hosts anlegen (Token + Install-Befehl), Pangolin-Stufe pro Dienst setzen
- Status pro Host: letzter Push, Reboot nötig, „veraltet“
- Einstellungen: Pushes, Sammelbericht, Eskalation, Zeitplan, Darstellung

## Sicherheit
- Lese-Rechte, wo möglich (Proxmox `Sys.Audit`); Ausnahmen: Dockhand-Admin-Token und DSM-Admin-Account, beide mit eigenem Account
- Secrets (Tokens, Passwörter) als Docker-Secrets bzw. `.env`, nicht im Compose-File
- Eingehende Push-Daten mit Token pro Host absichern
- Login per OIDC mit Pocket ID, auch im LAN; optional nur bestimmte Pocket-ID-Gruppen
- Das Dashboard hält ein Dockhand-Admin-Token → selbst als kritisches System behandeln
  (Container read-only, ohne Capabilities, CSP, kein Fremd-JavaScript)

## Nicht im Umfang
- Keine Updates ausführen, kein Rollback, keine Snapshots
- Kein allgemeines Monitoring (CPU/RAM usw.); einzige Ausnahme: Alarm, wenn sich ein Host nicht mehr meldet
- Kein Erkennen neuer Tags (alle Images laufen auf `latest`)
- iOS-App vorerst kein Thema (die PWA deckt iPhone/iPad ab)

## Offene Punkte
- [ ] **Lücke bei `pve-*`-Paketen** (Kernel, QEMU usw.): kein Feed, nur Forum-Threads – noch zu besprechen
- [ ] Prüfen, ob der Pangolin-CLI-Tunnel von den VPS den Ingest-Port des Dashboards erreicht
  (pro Host ist die „Moni-Adresse aus Sicht des Hosts“ einstellbar)
- [ ] Trivy: Scan per Digest aus der Registry (`--image-src remote`) testen; Verhalten bei den Docker-Hub-Limits
- [ ] Später: Dockhand-Token weiter einschränken; Pangolin-Stufen automatisch über die Pangolin-API (Integration API, `authState`, Regeln pro Ressource)
- [ ] Bekannte Einschränkung: Proxmox-API liefert nur Pakete mit ausstehendem Update; andere Pakete des Hosts werden nicht bewertet
- [ ] Dockhand-API-Feldnamen gegen die echte Instanz prüfen (Diagnose auf der Container-Seite)
- [ ] Erste echte Abfrage gegen den Proxmox-Host (bisher mit nachgebildeten API-Antworten getestet)
- [ ] Home Assistant: Rechte eines Nicht-Admin-Benutzers für die Update-Entities prüfen
- [ ] Liste der Hosts und Dienste mit ihrer Pangolin-Stufe erstellen
- [ ] HTTPS-Zugang fürs Dashboard festlegen (Pangolin-Ressource oder lokaler Proxy) – Voraussetzung für die PWA
- [ ] Erste echte Anmeldung gegen Pocket ID testen (bisher nur mit nachgebildeten Antworten getestet)

## Empfohlene Reihenfolge
1. [x] Grundgerüst: FastAPI, SQLite, Web-UI (htmx), OIDC mit Pocket ID, ntfy-Anbindung, Einstellungen, PWA
2. [x] Push-Script für die Debian-Hosts + zentrale CVE-Berechnung über den Debian Security Tracker
3. [x] Proxmox-Host per API (gleiche CVE-Logik)
   - [x] **3b:** Home Assistant per REST-API + GitHub-Advisories/OSV
4. [x] CVE-Anreicherung mit KEV und EPSS, Benachrichtigungsregeln, Sammelbericht, Alarm für stille Hosts
5. [x] Dockhand-Anbindung und Image-Vergleich mit Trivy
6. [x] DSM (Updates + Advisory-RSS)
