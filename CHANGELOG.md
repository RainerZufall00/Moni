# Changelog

## 0.11.6 – 2027-01-01

**After updating:** nothing to do; the agent stays at v6. Nothing changes in the database or the compose
file; going back to 0.11.5 works.

**Added**
- The “no longer reporting” push now says what to do: if Proxmox reports the VM or LXC as stopped, it
  contains the start command (`qm start …`/`pct start …`), otherwise the first checks
- The host page of a silent system shows the steps to get it back, with commands to copy and the meaning of
  the most common errors

## 0.11.5 – 2026-12-24

**After updating:** install agent v6 on hosts with Proxmox packages, e.g. a Proxmox Backup Server (the
command is in the interface). Old agents keep working. Nothing changes in the database or the compose
file; going back to 0.11.4 works.

**Added**
- Agent v6: Proxmox packages on hosts with the push script are marked “no feed” instead of being matched
  against the Debian tracker
- Agent v6: “reboot required” also when a newer Proxmox kernel is installed than the running one

## 0.11.4 – 2026-12-22

**After updating:** install agent v5 on every host (the command is in the interface). Old agents keep
working, but still report “no updates” when `apt` fails. The first run may show many kernel findings
at once – they existed before, but were not recognised. Nothing changes in the database or the compose
file; going back to 0.11.3 works.

**Security**
- Allowed OIDC groups are now also checked for existing sessions
- The ntfy token stays bound to its address when it is changed through the API
- A scan only receives the credentials of the matching registry
- Key files are created with mode 0600 right away
- The API docs load Swagger UI in a fixed version with a checksum

**Fixed**
- Kernel updates on Debian/Ubuntu are matched to the CVEs of the `linux` source package
- Agent v5: reports nothing when `apt list` fails, instead of “no updates”
- An invalid timestamp from one host no longer breaks the evaluation
- Two evaluations at the same time no longer send the same push twice
- An invalid ntfy address counts as a failed push
- Several updates with the same name are all kept
- Failed scans no longer push other containers out of the queue
- Deselected GitHub repositories and containers of deleted Dockhand environments are cleaned up
- After sign-in you land on the full address you wanted to open

## 0.11.3 – 2026-12-21

**Security**
- The self-built Trivy now carries its real version (v0.77.0) in the Go build info. Before, it had a
  pseudo-version (v0.0.0-…), so the scan reported Moni with old Trivy CVEs (CVE-2026-55092,
  CVE-2026-54448, fixed in Trivy 0.71) – false positives
## 0.11.2 – 2026-12-17

**Security**
- Trivy is now built from source (release 0.77.0) with Go 1.27.5 and golang.org/x/net 0.64.0 –
  fixes CVE-2026-97044, -97047, -97048, -97049, -97050 and -97053 before an official Trivy release
  ships them
- Rebuilt image picks up the Debian security update for login.defs/passwd 1:4.17.5-0+deb13u1
  (CVE-2026-150246)
## 0.11.1 – 2026-12-12

**Security**
- Trivy 0.77.0 (fixes CVE-2026-116591 in github.com/klauspost/compress)
- New python:3.13-slim base image (fixes CVE-2026-136270 in libc-bin)

**Dashboard**
- The tiles are clickable: KEV, other instant rules and daily report filter the CVE list to exactly
  those findings; “Without fix” opens the container overview
## 0.11.0 – 2026-11-28

**Daily report: important only**
- New default “important only”: one line per system, at most 8 lines plus a short “Also: …” line
  with counts. Important means KEV, anything with an instant push, vulnerabilities from a CVSS
  threshold (default 7.0), affected DSM versions and systems that stopped reporting
- Only sent when something important is new since the last report; if items stay open, a
  reminder after 7 days. “Send report now” always sends
- “Detailed” keeps the previous full report (Settings → Daily report → Scope)
- Dashboard tile shows the number of systems with important updates

## 0.10.0 – 2026-11-25

**Security**
- Trivy runs in its own `moni-scanner` container – no credentials, no data directory, no published
  port; the separate Trivy server is gone (update your compose, see README)
- Hardened image: base images pinned by digest (updates via Dependabot), Python dependencies
  installed from `uv.lock` with hash checking, pip/setuptools removed, Debian security updates
  applied at build time (e.g. libzstd1, zlib); weekly rebuild on Mondays
- Ingest guard, credentials bound to their address, push script verified by checksum
- Notification state of deleted systems is removed – a reused database ID no longer inherits
  “sent” and gets reported again

**New**
- English user interface, language selectable (German/English)
- Ubuntu hosts: fixed CVEs from Canonical's data via OSV.dev
- GitHub repositories: check the dependencies of your own apps (e.g. iOS, Swift Package Manager)
- Proxmox: list VMs and LXCs, flag guests that aren't monitored and assign them
- Debian/Ubuntu hosts: status of unattended-upgrades (agent v2, `moni-agent update`)
- Mark containers as “own image”: report every fixable vulnerability in the running image
- Private registries for Trivy
- Synology advisories are checked against the installed DSM/package version
- Pushes: message content, ntfy ID and “send again”; a finding on the dashboard links to its push

**Fixed**
- Containers missing from a single Dockhand poll (e.g. during a redeploy) are only removed after
  7 days – reachability and “own image” survive a restart
- Resolved CVEs disappear faster (containers after an image change, hosts after an apt run)
- Locally built images are detected correctly; image scans no longer fail as “private image”
- Dashboard tile counts every instant-push rule
- Home Assistant: GitHub/OSV hiccups are retried
