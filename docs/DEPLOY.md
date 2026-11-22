# Go-live-Checkliste

Reihenfolge so wählen, dass jede Quelle einzeln geprüft werden kann. Jeder Schritt hat einen
Test in der UI. Erst wenn er grün ist, kommt die nächste Quelle dazu.

## 1. Docker-VM und Netz

- [ ] Docker-VM (die Maschine, auf der der Stack läuft): frei ca. 1 GB RAM, 5 GB Platte (Trivy-DB ~1 GB, Moni-DB ~100 MB)
- [ ] Ausgehend erreichbar (Firewall/Pi-hole):
      `security-tracker.debian.org`, `deb.debian.org`, `www.cisa.gov`, `api.first.org`,
      `services.nvd.nist.gov`, `api.osv.dev`, `api.github.com`, `www.synology.com`,
      `mirror.gcr.io` (Trivy-DB) sowie die Registries deiner Images (Docker Hub, ghcr.io …)
- [ ] Im LAN erreichbar: Proxmox `:8006`, Home Assistant `:8123`, NAS `:5001`, Dockhand, ntfy
- [ ] HTTPS-Zugang zu Moni festlegen (Pangolin-Ressource mit Pocket ID oder lokaler Proxy) –
      nötig für die PWA; `MONI_BASE_URL` = diese Adresse

## 2. Grundbetrieb

- [ ] Stack in Dockhand mit `compose.dockhand.yaml` (oder Repo auf die VM und `compose.yaml` mit `.env`)
- [ ] Umgebungsvariablen des Stacks in Dockhand eintragen (Liste im Kopf von `compose.dockhand.yaml`);
      bei `compose.yaml` stattdessen Secret-Dateien anlegen (`chmod 600`, `chown 10001`)
- [ ] In Dockhand die Registry `ghcr.io` mit GitHub-Token (`read:packages`) hinterlegen
- [ ] Pocket ID: OIDC-Client „Moni“, Callback `<MONI_BASE_URL>/auth/callback`,
      optional Gruppe in `MONI_OIDC_ALLOWED_GROUPS`
- [ ] Stack starten (bzw. `docker compose up -d --build`) → Container `moni` healthy
- [ ] Anmelden, **Einstellungen → Test-Push senden** → kommt auf dem iPhone an
- [ ] **Systeme → Datenquellen**: Tracker, KEV geladen (beim ersten Start nach ~1 min)
- [ ] NVD-API-Key beantragen und hinterlegen (sonst dauert die erste Bewertung lange)
- [ ] iPhone/iPad: in Safari öffnen → Teilen → „Zum Home-Bildschirm“, anmelden

## 3. Quellen einzeln anbinden

- [ ] **Ein Debian-Host** (z. B. die Dockhand-VM): Systeme → Host hinzufügen, Befehl ausführen,
      erscheint mit Paketen und CVEs. Danach die übrigen VMs.
- [ ] **VPS**: Moni-Adresse aus Sicht des VPS (durch den Pangolin-CLI-Tunnel) eintragen;
      erste Meldung prüfen. *Offener Punkt aus dem Plan: erreicht der Tunnel den Port?*
- [ ] **Proxmox**: Token (README), `MONI_PROXMOX_URL`, CA → Systeme → Proxmox → Jetzt abfragen
- [ ] **Home Assistant**: Benutzer + Token → Jetzt abfragen; prüfen, ob Supervisor/OS-Updates
      sichtbar sind (sonst Benutzer zum Admin machen)
- [ ] **Synology**: Benutzer (administrators, ohne 2FA) → Jetzt abfragen
- [ ] **Dockhand**: Benutzer + Token → Container → Jetzt abfragen. Auf einer Container-Seite die
      **Diagnose** öffnen: Liefert Dockhand den Digest des laufenden Images? Falls „Digest
      unbekannt“ erscheint, die Feldnamen aus `/api/docs` deiner Dockhand-Instanz abgleichen.
- [ ] Dockhands eigene Benachrichtigungen (Updates/CVEs) abschalten

## 4. Einstufen und Regeln

- [ ] Pangolin-Stufe je Host, Proxmox, HA, NAS und Container setzen
      (offener Punkt aus dem Plan: Liste der Dienste mit Stufe)
- [ ] Einstellungen prüfen: Schwellen, Prioritäten, Uhrzeit des Sammelberichts
- [ ] Nach dem ersten vollständigen Lauf: Risikoübersicht durchsehen – sind die Sofort-Pushes
      plausibel? Ggf. Schwellen nachschärfen.
- [ ] Am nächsten Morgen: Sammelbericht angekommen?

## 5. Betrieb

- [ ] Sicherung einplanen (Cron auf der Docker-VM, z. B. täglich):
      ```sh
      docker compose exec -T moni python -m app.backup && \
        docker compose cp moni:/data/backup/moni-$(date +%F).db /root/moni-backup/
      ```
- [ ] Updates von Moni selbst: `git pull && docker compose up -d --build`
      (Datenbank-Spalten werden automatisch ergänzt)
- [ ] Moni als kritisches System behandeln (hält Admin-Zugänge zu Dockhand und DSM):
      eigene Pangolin-Stufe 2 oder 3, Pocket-ID-Gruppe, Secrets nur root-lesbar
