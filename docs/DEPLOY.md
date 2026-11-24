# Go-live checklist

Work in an order that lets you verify each source on its own. Every step has a test in the UI. Only add the
next source once the current one is green.

## 1. Docker host and network

- [ ] Docker host (the machine running the stack): about 1 GB free RAM, 5 GB disk (Trivy DB ~1 GB, Moni DB ~100 MB)
- [ ] Reachable outbound (firewall/Pi-hole):
      `security-tracker.debian.org`, `deb.debian.org`, `www.cisa.gov`, `api.first.org`,
      `services.nvd.nist.gov`, `api.osv.dev`, `api.github.com`, `www.synology.com`,
      `mirror.gcr.io` (Trivy DB) and the registries of your images (Docker Hub, ghcr.io …)
- [ ] Reachable on the LAN: Proxmox `:8006`, Home Assistant `:8123`, NAS `:5001`, Dockhand, ntfy
- [ ] Decide on HTTPS access to Moni (Pangolin resource with Pocket ID or a local proxy) –
      required for the PWA; `MONI_BASE_URL` = this address

## 2. Basic operation

- [ ] Stack in Dockhand with `compose.dockhand.yaml` (or the repo on the host and `compose.yaml` with `.env`)
- [ ] Stack environment variables in Dockhand: only `MONI_BASE_URL`, `MONI_OIDC_ISSUER`,
      `MONI_OIDC_CLIENT_ID` (and `MONI_OIDC_CLIENT_SECRET` if needed) – see the header of `compose.dockhand.yaml`
- [ ] If the image is private: add the registry `ghcr.io` in Dockhand with a GitHub token (`read:packages`)
- [ ] Pocket ID: OIDC client “Moni”, callback `<MONI_BASE_URL>/auth/callback`,
      restrict it to a group via `MONI_OIDC_ALLOWED_GROUPS`
- [ ] Start the stack (or `docker compose up -d --build`) → containers `moni` and `moni-scanner`
      healthy. The scanner downloads the Trivy database on the first scan (~1 GB in the `trivy-cache` volume)
- [ ] Sign in, **Settings → Setup → ntfy**: enter server and topic (and token if needed),
      *Save & send test push* → arrives on the iPhone
- [ ] **Systems → Data sources**: tracker and KEV loaded (about 1 min after the first start)
- [ ] Request an NVD API key, enter and check it under Setup → NVD API key
- [ ] iPhone/iPad: open in Safari → Share → “Add to Home Screen”, sign in
- [ ] Optional: **Settings → Language** (automatic, German or English)

## 3. Connect sources one by one

- [ ] **One Debian/Ubuntu host** (e.g. the Dockhand VM): Setup → Debian and Ubuntu hosts, run the command,
      it appears with packages and CVEs. Then the other VMs and LXCs.
- [ ] **VPS**: enter Moni's address as seen from the VPS (through the Pangolin CLI tunnel);
      check the first report. *Open point from the plan: does the tunnel reach the port?*
- [ ] **Proxmox**: Setup → Proxmox VE, follow the steps, *Save & check*
- [ ] **Home Assistant**: user + token, enter, *Save & check* – the check tells you when Supervisor/OS
      updates are not visible (then make the user an admin)
- [ ] **Synology**: user (administrators, without 2FA), enter, *Save & check*
- [ ] **Dockhand**: user + token, enter, *Save & check*. Open the **Diagnostics** on a container page: does
      Dockhand provide the digest of the running image? If “Digest unknown” appears, compare the field names
      with `/api/docs` of your Dockhand instance.
- [ ] Turn off Dockhand's own notifications (updates/CVEs)
- [ ] Self-built images: build them into a registry (e.g. GitHub Actions → ghcr.io), add read access under
      Setup → Private registries and mark the containers as *Own image*

## 4. Tiers and rules

- [ ] Set the Pangolin tier for every host, Proxmox, HA, NAS and container
      (containers with Pangolin labels are rated automatically)
- [ ] Review the settings: thresholds, priorities, time of the daily report
- [ ] After the first full run: review the risk overview – are the instant pushes plausible? Tighten the
      thresholds if needed.
- [ ] The next morning: did the daily report arrive?

## 5. Operations

- [ ] Schedule backups (cron on the Docker host, e.g. daily):
      ```sh
      docker exec -u 10001 moni python -m app.backup && docker cp moni:/data/backup/ /root/moni-backup/
      ```
- [ ] Updating Moni itself: pull the new image in Dockhand, or `git pull && docker compose up -d --build`
      (database columns are added automatically)
- [ ] On every host: update the agent when Moni offers it (command with checksum on the host page)
- [ ] Treat Moni as a critical system (it holds admin access to Dockhand and DSM):
      its own Pangolin tier 2 or 3, a Pocket ID group, secrets readable by root only
