# Project: homelab update dashboard (display and notification only)

## Goal
A self-hosted dashboard that monitors every system in the homelab for pending updates and vulnerabilities,
rates them and sends push notifications. **The dashboard never installs updates itself.** It is read-only.
Updates are still done by hand (containers via Dockhand, hosts via SSH/apt).

What's new compared with existing tools (Dockhand, PatchMon etc.):
- Rating CVEs with KEV, EPSS and CVSS – for **Debian/Ubuntu updates and containers**
- Image comparison: which CVEs does a container update actually fix?
- One overview of all systems

## Environment
- **Proxmox VE host** (`proxmox.local`), community repo `pve-no-subscription`, several VMs (**Debian**, plus **Home Assistant OS**)
- **2 VPS** at an external provider, containers managed by Dockhand through the Hawser agent
- **Dockhand** runs on a local VM (192.168.1.222); Hawser agents connect through the Pangolin CLI (systemd service)
- **Synology NAS** with DSM, containers there also managed by Dockhand
- **Pangolin** (reverse proxy on a VPS) with **Pocket ID** as identity provider
- Notifications: **ntfy** (self-hosted)
- Container images: **always `latest`**

## Architecture
- **Docker Compose on a Docker VM in the LAN** (deployed through Dockhand)
- **Backend:** Python with FastAPI, SQLite as database, APScheduler
- **Web UI:** complete, server-rendered (Jinja + htmx), no separate frontend build; German and English
- **REST API** with OpenAPI (for a possible iOS app later, not planned for now)
- **Trivy** in its own scanner container (`python -m app.scanner`) – without credentials, data directory or
  published port; Moni sends it scan jobs inside the Compose network
- **Sign-in:** OIDC with Pocket ID directly in the dashboard (also applies when accessed from the LAN)
- **Cadence:** polling or push every 6 h, KEV/EPSS cached daily, daily report at 7:00 – **all times configurable in the UI**

## Data sources

### 1. Debian and Ubuntu hosts (VMs, LXCs and VPS)
- **Push model:** systemd timer per host, every 6 h, outbound connection only
- The VPS push through the existing **Pangolin CLI tunnel** (no public endpoint)
- Content (lean, no extra software on the host, no debsecan, no Trivy):
  - list of pending updates (`apt list --upgradable`: package, installed version, candidate, origin)
  - hostname, OS version, kernel, reboot required (`/var/run/reboot-required`)
- **CVE calculation centrally on the server:** match pending updates against the Debian Security Tracker →
  which CVEs the update fixes (Debian version comparison with `python-debian`). Ubuntu: Canonical's security
  data via OSV.dev – fixed is what is a vulnerability in the installed version and no longer in the candidate
- Only CVEs with an available fix; CVEs without a fix are not recorded for hosts
- A host is **created in the UI** → token per host + install command for script and timer

**Implementation (step 2):**
- Install command: download the script with `curl`, check it against the SHA-256 shown in Moni, then
  `sudo MONI_URL=… MONI_TOKEN=mn_… sh` (agent update likewise: `moni-agent update <sha256>`)
  → installs `/usr/local/sbin/moni-agent`, `/etc/moni-agent.conf` (0600), `moni-agent.timer` and an apt hook
  that reports again after every apt run; remove with `moni-agent uninstall`
- The agent only sends raw data (`/etc/os-release`, `apt list --upgradable`, `dpkg-query` with source package,
  reboot file, `apt-get -s dist-upgrade`, installed Proxmox kernels) via `curl -F` to `POST /api/v1/ingest`; the server does the analysis
- Hosts with Proxmox packages (e.g. Proxmox Backup Server): `apt list` names their origin only as “stable”, so
  it comes from the simulation → “no feed”. Reboot required also if the newest installed Proxmox kernel is not
  the running one (not in containers)
- `apt-get update` before reporting (can be turned off with `MONI_APT_UPDATE=0`)
- Token stored only as a SHA-256 hash, shown only once when created/renewed
- The tracker JSON (~90 MB) is read daily as a stream (ijson); only fixed CVEs per source package and release
  are stored (without sid). A CVE counts as “fixed by the update” if
  `installed < fixed_version ≤ candidate` (Debian version comparison)
- “Open since” = the first push in which the CVE appeared; after installing the update it is marked as done
- Tested with a Debian 13.0 container: 31 updates, 68 CVEs – identical to an independent recalculation from
  the raw tracker data

### 2. Proxmox host
- **API:** `GET /nodes/{node}/apt/update` with a dedicated token (`Sys.Audit`, read-only)
- CVE rating of the Debian packages **centrally on the server**, same logic as for the hosts
- Only packages with a pending update are rated
- `pve-*` packages: no machine-readable security feed (only forum threads) → open point

**Implementation (step 3):**
- Token user `moni@pve` with the `PVEAuditor` role (token with `--privsep 0`, inherits the user's rights),
  GET calls only: `/nodes`, `/nodes/{node}/version`, `/nodes/{node}/status`, `/nodes/{node}/apt/update`,
  `/nodes/{node}/apt/versions`, plus the guest lists of each node
- `apt/update` returns the list cached by Proxmox (`pveupdate` refreshes it daily); Moni doesn't trigger `apt update`
- The API names **no source package** → binary-to-source mapping from the Debian package indexes
  (`Packages.xz` of main, -updates, -security; ~10 MB per release, daily with the tracker)
- Debian release from the PVE version (8 → bookworm, 9 → trixie)
- Only packages with origin “Debian” are matched against the tracker; “Proxmox” packages appear with “no feed”
- Reboot required if the newest installed kernel is not the running one (`apt/versions`: `RunningKernel`)
- Each node becomes its own system (tier 4 by default); TLS verification with the Proxmox CA as a secret
- VMs and LXCs of each node are listed; guests nobody monitors yet are highlighted

### 3. Home Assistant (HAOS VM on Proxmox)
- HAOS is not Debian (Buildroot appliance, no apt, no root shell) → no push script, no Debian tracker
- **Pull via the REST API** of HA in the LAN (`http://<ha-ip>:8123`), not via Pangolin (its auth would intercept the API calls)
  - Needs only a dedicated HA user with a long-lived access token – no access to the VM, no SSH
  - Update status: `GET /api/states` → `update.*` entities (Core, Supervisor, OS, add-ons, HACS) with installed/latest version
  - Supervisor and OS updates are only visible to administrators (exception like Dockhand/DSM)
- **Security:** Home Assistant's GitHub Security Advisories (Core, Supervisor, OS) with CVE, CVSS, affected and
  patched versions; for Core alternatively OSV.dev (PyPI package `homeassistant`)
  - A CVE counts as “fixed by the update” if installed < patched ≤ available → same rules (KEV, EPSS, tier)
- Gaps: HAOS kernel without a feed (like `pve-*`), add-ons only “update available”
  (later optionally a Trivy comparison of the official add-on images on ghcr.io), HACS without a feed
- Optional: match HA alerts (alerts.home-assistant.io) against the installed integrations (`GET /api/config`)
- Moni needs outbound `api.github.com` and `api.osv.dev`

**Implementation (step 3b):** HA is listed as a system (`kind=homeassistant`, tier 2 by default); updates appear
as packages (add-ons/HACS with “no feed”), findings as CVEs with a fix. Core advisories via OSV (tested with real
data), Supervisor/OS via the GitHub API. CVSS from the advisory if the NVD has no value. HA alerts and CVEs from
OS release notes: not implemented yet.

### 4. Containers (Dockhand)
- **Admin token** from Dockhand (roles/RBAC only exist in the enterprise edition)
  - a dedicated Dockhand user just for the dashboard
  - the code only uses GET requests
- Update status: `GET /api/containers/pending-updates?env=ID` (`hasImageUpdate`, `newerVersion`, …)
- **Turn off** Dockhand's own notifications (updates, CVEs) → only the dashboard pushes

### 5. Synology DSM
- A dedicated account just for the dashboard (**admin rights required**)
- DSM updates: `SYNO.Core.Upgrade.Server` → `check`
- Package updates: compare installed packages (`SYNO.Core.Package` → `list`) with the catalog (`SYNO.Core.Package.Server` → `list`)
- Security: **Synology advisory RSS** (`https://www.synology.com/api/rssfeed/security/en-uk`); the details page of
  each advisory is checked against the installed DSM and package versions (“Affected Products” table)

**Implementation (step 6):** DSM API via `entry.cgi` (POST, the session is logged out after every poll), responses
read tolerantly; the NAS is a system (`kind=synology`, tier 3). RSS every 6 h; only advisories of the last 30 days
that affect you are reported; “None of Synology's products are affected” is ignored.

### 6. GitHub repositories (own apps)
- For apps that don't run in the homelab, e.g. iOS apps: lockfiles of the default branch (read-only token),
  checked by Trivy in the scanner container; reported per the rule “Vulnerability in a repository”

## CVE rating
For every CVE with an available fix:
- **CVSS** (NVD): severity 0–10
- **EPSS** (FIRST): `https://api.first.org/data/v1/epss?cve=…` (no auth, 1000 requests/min)
- **CISA KEV**: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`

Ground rule: **only CVEs with an available fix count.** Everything without a fix appears in the dashboard at
most, never as a push.

**Implementation (step 4):**
- KEV fully every day; EPSS daily for all open CVEs (100 per request) and every 30 min for new ones
- CVSS from the NVD API 2.0: preferably v3.1 (primary), then v3.0, v4.0, v2; stored; unscored CVEs
  (“Awaiting Analysis”) retried daily, scored ones weekly; rate limit 5/30 s or 50/30 s with an API key
- Rule evaluation every 5 min and a few seconds after every host push/poll
- Pushes bundled per system and level (KEV or high); failed pushes are retried in the next run
- Sorting: KEV → critical (CVSS ≥ 9 or EPSS ≥ 10 %) → then by tier, EPSS, CVSS

## Container logic (image comparison)
1. Dockhand reports an update (new digest for `latest`)
2. The scanner container runs Trivy against the **current and the new image** straight from the registry
   (`--image-src remote`, `--ignore-unfixed`, severity `CRITICAL,HIGH`) – same DB = clean comparison
3. Only the **difference** is shown: “The update fixes X critical CVEs, Y of them in KEV”
4. Without a new image: open CVEs only in the dashboard, no push – except for images marked as *own image*,
   where every vulnerability with a fix in a dependency is reported

**Implementation (step 5):**
- Dockhand: `/api/environments`, `/api/containers?env=`, `/api/containers/pending-updates?env=`, `/api/images?env=`;
  fields are read tolerantly (different spellings), the diagnostics show the field names returned.
  The Dockhand repository forbids automated reading of its code by AI agents – the field names therefore
  **have to be checked against your own Dockhand instance** (its `/api/docs`)
- Running image: digest from pending-updates, otherwise from the container's `RepoDigests` or from `/api/images`
- Scans per `repo@sha256:…`; cache per digest (30 days); a changed running image or a new update is scanned
  at the next poll, own images at every poll, other unchanged images weekly
- Comparison per (CVE, package): fixed / new / remains; unique CVEs are counted
- Pangolin tier per container (default 3, automatic from Pangolin labels); containers disappear when Dockhand
  no longer reports them

## Exposure (weighting)
The Pangolin tier is set per service or host in the UI (containers with Pangolin labels automatically):

| Tier | Meaning |
|---|---|
| 1 | Pangolin **public without auth** – also resources with auth but with bypass rules |
| 2 | Pangolin **public with auth** (Pocket ID) |
| 3 | Pangolin **private** resource |
| 4 | Not reachable via Pangolin |

## Notifications (ntfy)
One topic, distinguished by priorities. **All rules, priorities, thresholds and times can be adjusted in the
UI under Settings** (stored in the database, not in the configuration). The table shows the defaults.

| Case | Action (default) | Configurable |
|---|---|---|
| CVE in KEV with an available fix (host, Proxmox or new image) | instant push, priority 5 | on/off, priority |
| CVSS ≥ 9 or EPSS ≥ 10 % for a service in **tier 1 or 2** | instant push, priority 4 | on/off, priority, CVSS/EPSS threshold, tiers |
| New image fixes a critical CVE | instant push, priority 4 | on/off, priority |
| Vulnerability in an own image or a repository | instant push, priority 4 | on/off, priority, critical only |
| New DSM advisory about DSM or an installed package | instant push, priority 4 | on/off, priority |
| Host doesn't report for longer than 2× its interval | push, priority 2 (once per outage) | on/off, priority, factor |
| Other security updates, new images, tier 3/4 | daily report at 7:00 | on/off, time, priority, “send even if empty” |
| CVEs without a fix / without a new image | no push, dashboard only | – |

- ntfy server and topic: default from the environment, can be overridden in the UI
- **Report once:** once per (host/service, CVE)
- **Report again only on escalation** (each can be turned off): the CVE newly lands in KEV, EPSS crosses the
  threshold, or the service gets a higher tier
- Open critical CVEs appear in the daily report with “open since”, without a new push
- In the UI: test push, send report now, log of all pushes
- Push links (`Click`) open the matching page in the dashboard
- Language of pushes and report: Settings → Language (automatic = browser language at the last sign-in)

## Web UI
- Style inspired by PatchMon (slate grays, blue as the main color); layout **variant B “risk first”**
- **Light/dark automatically** following the system setting, with a **manual toggle** (stored per device)
- **German and English**, automatic from the browser or fixed under Settings
- **PWA for iPhone and iPad** (responsive from the same templates):
  - iPhone: tab bar at the bottom, lists/cards instead of wide tables, safe areas
  - iPad: icon bar, list + detail side by side
  - Desktop: full sidebar
  - Manifest, home screen icons, service worker for the app shell only (no security data offline) → **HTTPS required**
  - The session lasts 30 days because iOS separates the installed PWA's storage from Safari
- Overview per host or service → packages/containers with security marking, CVSS, EPSS, KEV, “open since”
- Create hosts (token + install command), set the Pangolin tier per service
- Status per host: last push, reboot required, “stale”
- Settings: language, pushes, daily report, escalation, schedule, appearance

## Security
- Read-only access wherever possible (Proxmox `Sys.Audit`); exceptions: Dockhand admin token and DSM admin
  account, both with a dedicated account
- Secrets (tokens, passwords) as Docker secrets or encrypted in the database, never in the Compose file;
  stored credentials only apply to the address they were entered for
- Incoming push data protected by a token per host; token and size checked before the body is read
- Agent scripts verified against a SHA-256 checksum from the UI before they run as root
- Sign-in via OIDC with Pocket ID, also on the LAN; restricted to Pocket ID groups
- The dashboard holds a Dockhand admin token → treat it as a critical system itself
  (container read-only, without capabilities, CSP, no third-party JavaScript, Trivy isolated)

## Out of scope
- No installing updates, no rollback, no snapshots
- No general monitoring (CPU/RAM etc.); the only exception: an alert when a host stops reporting
- No detection of new tags (all images run on `latest`)
- No iOS app for now (the PWA covers iPhone/iPad)

## Open points
- [ ] **Gap for `pve-*` packages** (kernel, QEMU etc.): no feed, only forum threads – still to be discussed
- [ ] Check whether the Pangolin CLI tunnel from the VPS reaches the dashboard's ingest port
  (the “Moni address as seen from the host” is configurable per host)
- [ ] Later: restrict the Dockhand token further; Pangolin tiers automatically via the Pangolin API
  (Integration API, `authState`, rules per resource)
- [ ] Known limitation: the Proxmox API only returns packages with a pending update; other packages of the host are not rated
- [ ] Check the Dockhand API field names against the real instance (diagnostics on the container page)
- [ ] Create the list of hosts and services with their Pangolin tier
- [ ] Decide on HTTPS access for the dashboard (Pangolin resource or local proxy) – prerequisite for the PWA

## Recommended order
1. [x] Foundation: FastAPI, SQLite, web UI (htmx), OIDC with Pocket ID, ntfy, settings, PWA
2. [x] Push script for the Debian hosts + central CVE calculation via the Debian Security Tracker
3. [x] Proxmox host via API (same CVE logic)
   - [x] **3b:** Home Assistant via REST API + GitHub advisories/OSV
4. [x] CVE enrichment with KEV and EPSS, notification rules, daily report, alert for silent hosts
5. [x] Dockhand integration and image comparison with Trivy
6. [x] DSM (updates + advisory RSS)
7. [x] Ubuntu hosts via OSV.dev, own images, GitHub repositories, English UI
