# Änderungen

## 0.10.0 – 2026-11-25

**Sicherheit**
- Trivy läuft im eigenen Container `moni-scanner` – ohne Zugangsdaten, Datenverzeichnis oder Port
  nach außen; der Trivy-Server entfällt (Compose anpassen, siehe README)
- Moni-Image gehärtet: Trivy 0.76.2, pip/setuptools entfernt, Debian-Sicherheitsupdates beim Bauen
  (u. a. libzstd1, zlib); wöchentlicher Neubau montags
- Melde-Status gelöschter Systeme wird entfernt – eine wiederverwendete Datenbank-ID erbt kein
  „gesendet“ mehr

**Neu**
- GitHub-Repositories: Abhängigkeiten eigener Apps (z. B. iOS, Swift Package Manager) prüfen
- Proxmox: VMs und LXCs anzeigen, nicht überwachte Gäste markieren und zuordnen
- Debian-Hosts: Status von unattended-upgrades (Agent v2, `moni-agent update`)
- Container als „Eigenes Image“ markieren: alle Lücken im laufenden Image melden
- Private Registries für Trivy
- Synology-Hinweise werden gegen die installierte DSM-/Paketversion geprüft
- Pushes: Inhalt, ntfy-ID und „Erneut senden“; Fund im Dashboard verlinkt auf seinen Push

**Behoben**
- Container, die bei einer Abfrage fehlen (z. B. während eines Redeploys), werden erst nach
  7 Tagen entfernt – Einstufung und „Eigenes Image“ bleiben erhalten
- Image-Scans scheiterten als „privates Image“ (HOME=/root), Scans ohne Image-ID in Dockhand
- Dashboard-Kachel zählt alle Sofort-Regeln
- Home Assistant: Aussetzer bei GitHub/OSV werden wiederholt
