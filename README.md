<p align="center">
  <img src="app/static/icons/icon-512.png" width="112" alt="Moni icon">
</p>

<h1 align="center">Moni</h1>

<p align="center">
  <b>Which pending updates actually fix a vulnerability – across your whole homelab, in one place.</b><br>
  Self-hosted · read-only · English &amp; German · pushes via <a href="https://ntfy.sh">ntfy</a> · PWA for iPhone &amp; iPad
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/dashboard-dark.webp">
    <img src="docs/images/dashboard.webp" alt="Moni: risk overview with prioritized CVEs">
  </picture>
</p>

## 💡 Why Moni

A homelab has updates waiting everywhere: Debian and Ubuntu VMs, LXCs, the Proxmox nodes, Home Assistant,
the Synology NAS and a stack of containers. Most of those updates are routine. A few close a hole that is
being exploited right now – and those get lost in the noise.

Moni collects the pending updates from every source, works out **which CVEs each update fixes** and
ranks them by what matters: is it in CISA's list of exploited vulnerabilities, how likely is an exploit
(EPSS), how severe is it (CVSS) – and is the service reachable from the internet. Only the urgent ones
trigger an instant push; everything else goes into one daily report.

> **Moni only reads.** It never installs or changes anything – it tells you what to update and why.

## ✨ Features

- 🔍 **Only what an update fixes** – CVEs that the pending update actually resolves, nothing without a fix
- 🚨 **Risk-based pushes** – CISA KEV, EPSS and CVSS, weighted by how exposed the service is
- 🐳 **Old vs. new image** – Trivy compares the running and the new container image: fixed, new, remaining
- 🧱 **Your own images and apps** – vulnerabilities in self-built images and in GitHub repositories (e.g. iOS apps)
- 🔔 **No spam** – each system and CVE is pushed once, again only on escalation; plus one daily report
- 🧭 **Guided setup** – every source has a step-by-step guide with copy-paste commands and a connection test
- 🔐 **Secure by default** – OIDC sign-in, encrypted credentials, read-only tokens, hardened containers
- 📱 **Made for the phone** – installable PWA, light and dark mode, English and German

<table>
  <tr>
    <td width="50%"><img src="docs/images/systems.webp" alt="Systems overview"></td>
    <td width="50%"><img src="docs/images/container.webp" alt="Container image comparison"></td>
  </tr>
  <tr>
    <td align="center"><b>Systems</b> – updates, security packages and fixed CVEs per host</td>
    <td align="center"><b>Containers</b> – what a new image fixes, introduces or leaves open</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/images/host.webp" alt="Host detail"></td>
    <td width="50%"><img src="docs/images/setup.webp" alt="Step-by-step setup for Proxmox"></td>
  </tr>
  <tr>
    <td align="center"><b>Host detail</b> – packages, CVEs, automatic updates, push script</td>
    <td align="center"><b>Setup</b> – a guide with commands and a connection test for every source</td>
  </tr>
</table>

<p align="center">
  <img src="docs/images/phone-dashboard.webp" width="24%" alt="Risk overview on iPhone">
  <img src="docs/images/phone-systems.webp" width="24%" alt="Systems on iPhone">
  <img src="docs/images/phone-container.webp" width="24%" alt="Container detail on iPhone">
</p>

## 🧩 Sources

| Source | How Moni connects | Which CVEs an update fixes |
|---|---|---|
| **Debian** hosts (VMs, LXCs, VPS) | Push script with a systemd timer – outbound only | Debian Security Tracker |
| **Proxmox Backup Server** | the same push script | Debian Security Tracker; Proxmox's own packages have no feed |
| **Ubuntu** hosts | the same push script | Canonical's security data via OSV.dev (incl. Ubuntu Pro/ESM) |
| **Proxmox VE** | API token with the `PVEAuditor` role | Debian Security Tracker; Proxmox's own packages have no feed |
| **Home Assistant OS** | REST API, long-lived access token | Core via OSV.dev, Supervisor/OS via GitHub Security Advisories |
| **Synology DSM** | Web API, dedicated user | Synology security RSS, checked against your DSM and package versions |
| **Containers** (Dockhand) | Dockhand API, GET requests only | Trivy compares the running and the new image |
| **GitHub repositories** | read-only fine-grained token | Trivy checks the lockfiles of the default branch |

Every CVE is enriched with **CISA KEV**, **EPSS** (FIRST) and **CVSS** (NVD).

## 🔔 Notifications

- **Instant push** for a CVE in KEV · CVSS/EPSS above your threshold on services reachable from the
  internet · a new image that fixes a critical CVE · a vulnerability in your own image or repository ·
  a new Synology advisory · a system that stops reporting
- **Once per system and CVE** – again only on escalation (newly in KEV, EPSS crosses the threshold, higher tier)
- **Daily report** with everything else and how long it has been open

Thresholds, priorities and times are set under **Settings**. Exposure is rated in four tiers – Moni was
built around [Pangolin](https://github.com/fosrl/pangolin) and reads its Docker labels:

| Tier | Meaning |
|---|---|
| 1 | public without sign-in (or with bypass rules) |
| 2 | public with sign-in (e.g. Pocket ID) |
| 3 | private resource (client only) |
| 4 | not reachable from the internet |

## 🚀 Get started

Moni runs with Docker Compose on a Docker host in your LAN – for example as a stack in
Dockhand.

**As a Dockhand stack:** use [`compose.dockhand.yaml`](compose.dockhand.yaml). It pulls the ready-made
image `ghcr.io/rainerzufall00/moni:latest` and only needs the sign-in settings as environment variables:

| Variable | |
|---|---|
| `MONI_BASE_URL` | public address, e.g. `https://moni.example.org` (required) |
| `MONI_OIDC_ISSUER` | your OIDC provider, e.g. Pocket ID (required) |
| `MONI_OIDC_CLIENT_ID` | client ID (required) |
| `MONI_OIDC_CLIENT_SECRET` | client secret, if the client has one |
| `MONI_OIDC_ALLOWED_GROUPS` | only members of these groups may sign in – **recommended** |
| `FORWARDED_ALLOW_IPS` | IP of your reverse proxy |

Callback URL for the OIDC client: `<MONI_BASE_URL>/auth/callback`.

Then sign in and open **Settings → Setup**: ntfy, Proxmox, Home Assistant, Synology, Dockhand, GitHub
and the NVD key are set up there, each with a guide and a connection test. Credentials are stored
encrypted.

**Build it yourself** (`compose.yaml` with a `.env`):

1. Copy `.env.example` to `.env` and fill it in.
2. Create the secrets as files (mounted as Docker secrets, never committed):
   ```sh
   mkdir -p secrets
   openssl rand -base64 48 > secrets/moni_session_secret
   printf '%s' '<client secret>' > secrets/moni_oidc_client_secret   # empty = public client
   touch secrets/moni_ntfy_token secrets/moni_nvd_api_key secrets/moni_proxmox_token secrets/moni_proxmox_ca \
         secrets/moni_dockhand_token secrets/moni_ha_token secrets/moni_synology_password
   chmod 600 secrets/* && chown 10001 secrets/*                     # Moni runs as UID 10001
   ```
3. `docker compose up -d --build`, sign in and send a test push under **Settings**.

**HTTPS** is required for the PWA (service worker) and secure cookies – e.g. as a Pangolin resource.

**On iPhone/iPad:** open Moni in Safari → Share → *Add to Home Screen*. The installed app has its own
storage, so you sign in there once (the session lasts 30 days).

**Language:** Moni follows your browser (English or German). Under **Settings → Language** you can fix
it to one language – pushes and the daily report then use it as well.

## 🛠️ Connect your sources

The guides under **Settings → Setup** walk you through every source. The essentials:

<details>
<summary><b>Debian and Ubuntu hosts</b></summary>

1. **Setup → Debian and Ubuntu hosts**: name, whether the host itself is reachable from the internet, and
   the address at which the host reaches Moni (for a VPS: through the Pangolin tunnel).
2. Run the command shown on the host (root/sudo). The token appears only once. The command downloads the
   script, checks it against the **checksum shown in Moni** and only then runs it as root – so nobody on
   the network can slip in a different script, even over `http://`.
3. The host reports right away (the page shows it live) and then at the configured interval.

The script installs `/usr/local/sbin/moni-agent`, `/etc/moni-agent.conf` (root only) and a systemd timer –
nothing besides `curl`. An apt hook (`/etc/apt/apt.conf.d/99moni-agent`) reports again two minutes after
every apt run, including unattended-upgrades, so installed updates disappear from Moni right away
(turn off with `MONI_APT_HOOK=0`). Update: `sudo moni-agent update <sha256>` – the checksum is shown on the
host page. Remove: `sudo moni-agent uninstall`.

If a host stops reporting, the push and the host page say what to do – for a stopped Proxmox guest including
the start command. First check on the host itself: `sudo moni-agent` reports right away or shows the error.

Ubuntu hosts use the same script; Moni then takes Canonical's security data from OSV.dev: an update fixes
what is a vulnerability in the installed version and no longer in the new one.

> Over `http://` the token and the package list travel in plain text – only use it on your home network
> or through an encrypted tunnel.

</details>

<details>
<summary><b>Proxmox VE</b></summary>

Create a read-only user and token on the Proxmox host:

```sh
pveum user add moni@pve --comment "Moni (read-only)"
pveum acl modify / --users moni@pve --roles PVEAuditor
pveum user token add moni@pve moni --privsep 0          # shows the token secret once
```

Then in Moni: **Setup → Proxmox VE** – address `https://<proxmox-ip>:8006`, the token secret (`value` row)
and, for TLS verification, the content of `/etc/pve/pve-root-ca.pem`. Every node becomes a system. Moni also
lists the VMs and LXCs of each node and highlights guests that nobody monitors yet.

</details>

<details>
<summary><b>Home Assistant</b></summary>

1. Create a dedicated user for Moni (*Settings → People*, local network only) and, signed in as that user,
   a long-lived access token (*Profile → Security*).
2. **Setup → Home Assistant**: the LAN address (`http://<ha-ip>:8123` – not the Pangolin address, its
   sign-in would intercept the API calls) and the token. Supervisor and OS updates are only visible to
   administrators; Moni still only reads.

</details>

<details>
<summary><b>Synology DSM</b></summary>

1. Create a user just for Moni in the *administrators* group (DSM's update APIs require it), without
   two-factor, ideally restricted to the LAN.
2. **Setup → Synology DSM**: address (`https://<nas-ip>:5001`), user and password. Uncheck
   *Verify TLS certificate* for a self-signed certificate.

Moni compares the *Affected Products* table of every Synology advisory with your DSM and package versions.

</details>

<details>
<summary><b>Containers (Dockhand)</b></summary>

1. Create a dedicated Dockhand user and an API token. In the free edition every token has admin rights –
   Moni only calls GET endpoints.
2. **Setup → Dockhand**: address and token. Turn off Dockhand's own update/CVE notifications to avoid
   duplicates.
3. Under **Containers**, rate each container's exposure (tier 1–4). Containers with Pangolin Docker labels
   (`pangolin.public-resources.*`, `pangolin.private-resources.*`) are rated automatically.

Trivy runs in its own `moni-scanner` container – without credentials, data directory or published port.
Registry credentials are passed per call only, so Trivy never parses foreign image layers where the tokens
live.

**Own images:** mark self-built images as *Own image* on the container page. Moni then reports every
critical or high vulnerability in the running image that has a fix in a dependency, scans at every poll
and right after a new build. Images have to be in a registry – for private registries add read access
under **Setup → Private registries** (ghcr.io: token with `read:packages`).

</details>

<details>
<summary><b>GitHub repositories (your own apps)</b></summary>

For apps that don't run in the homelab, e.g. iOS apps: **Setup → GitHub repositories** with a fine-grained
token (*Contents: Read-only*, only the repositories you choose). Once a day and on new commits Moni reads
the lockfiles of the default branch (`Package.resolved`, `Podfile.lock`, `package-lock.json`,
`requirements.txt`, `go.mod`, …) and has the scanner check them.

Limits: CocoaPods has no vulnerability database; Swift packages are sparsely covered in the GitHub
Advisory Database; vulnerabilities in Apple's frameworks are fixed by an iOS update.

</details>

<details>
<summary><b>NVD API key</b> (optional, free)</summary>

[Request a key](https://nvd.nist.gov/developers/request-an-api-key) and add it under **Setup → NVD API key**.
Without a key the NVD allows 5 requests per 30 seconds – the first CVSS scoring then takes much longer.

</details>

## 🔐 Security

- **Read-only everywhere** – Proxmox `PVEAuditor`, GET-only calls to Dockhand, read-only GitHub and
  registry tokens; hosts push outbound, Moni never connects to them
- **Sign-in via OIDC** (e.g. Pocket ID) for every request, also from the LAN; restrict it to a group with
  `MONI_OIDC_ALLOWED_GROUPS` – without one, every user of your provider has full access
- **Credentials** entered in the UI are encrypted (Fernet); the key lives separately from the database.
  Stored credentials are bound to their address: changing the address requires entering them again
- **Push endpoint** checks the host token and the size limit before reading any data
- **Agent scripts** are verified against a SHA-256 checksum shown in the UI before running as root
- **Hardened containers** – read-only file system, no capabilities, unprivileged user; Trivy isolated in
  its own container
- **Supply chain** – Python dependencies locked with hashes (`uv.lock`), base images pinned by digest,
  GitHub Actions pinned by commit; Dependabot proposes updates
- Strict Content Security Policy, CSRF protection, no open redirects

**Outbound connections:** `security-tracker.debian.org`, `deb.debian.org`, `www.cisa.gov`,
`api.first.org`, `services.nvd.nist.gov`, `api.osv.dev`, `api.github.com`, `www.synology.com`; the scanner
additionally `mirror.gcr.io` and the registries of your images (for ghcr.io also
`pkg-containers.githubusercontent.com`).

## ⚙️ Operations

**Backup** (consistent while running, the last 7 are kept in the volume):

```sh
docker exec -u 10001 moni python -m app.backup
docker cp moni:/data/backup/ ./moni-backup/
```

The backup contains `moni-secret.key`, the key for the stored credentials – keep it safe. Restore: database
as `/data/moni.db`, key as `/data/.secret_key`.

**Updating:** pull the new image (Dockhand shows the update) or `git pull && docker compose up -d --build`.
New database columns are added automatically on start. Moni cleans up daily (push log after 180 days,
resolved CVEs after a year).

**REST API** under `/api/v1`, OpenAPI docs under `/api/docs` (after sign-in).

## 🧑‍💻 Development

```sh
uv sync --extra dev                    # exactly the versions from uv.lock
uv run pytest
MONI_AUTH_DISABLED=true uv run uvicorn app.main:create_app --factory --reload
```

- **Demo data:** `uv run python scripts/demo_data.py data/demo --serve` starts Moni with made-up systems on
  <http://127.0.0.1:8765> (used for the screenshots above).
- **Translations:** source texts are German, marked with `_()`; the English catalog is
  `app/locale/en/LC_MESSAGES/messages.po`. After changing texts run `uv run python scripts/i18n.py`, translate
  the entries it lists and run it again. A test fails if a text has no translation.
- **Dependencies:** add them to `pyproject.toml`, then `uv lock` and commit `uv.lock`.
- **Releases:** raise the version in `app/__init__.py` and `pyproject.toml` (and `uv lock`), add a section to
  [CHANGELOG.md](CHANGELOG.md) and merge to `main`. CI publishes the image as `:latest` and `:<version>`, and the
  release workflow creates the GitHub release `v<version>` with the changelog section as notes.
- `MONI_AUTH_DISABLED=true` turns off sign-in – local development only.
- PWA icons are generated from `app/static/icons/icon.svg`: `node scripts/make_icons.mjs` (needs Playwright).

Plan and design decisions: [docs/PLAN.md](docs/PLAN.md) · go-live checklist: [docs/DEPLOY.md](docs/DEPLOY.md)

## ☕ Support

Moni is free, without ads or tracking. If it saves you from chasing updates across your homelab, you can
buy me a coffee:

<a href="https://buymeacoffee.com/rainerzufall00">
  <img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" height="50" alt="Buy Me a Coffee">
</a>

## License

Code: [MIT License](LICENSE). The name **Moni** and the app icon are not covered – if you publish your own
build, please use a different name and icon.

---

<sub>Screenshots show demo data – all systems, addresses and CVE numbers are made up. Moni is an independent
project, not affiliated with Proxmox, Home Assistant, Synology, Dockhand, Pangolin or Pocket ID.</sub>
