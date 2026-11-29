# Security policy

## Supported versions

Only the latest release (the `latest` image on `ghcr.io/rainerzufall00/moni`) receives fixes. The
image is rebuilt every week to pick up security updates of the base image and Trivy.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private reporting
instead: **Security → Report a vulnerability** in this repository.

Helpful details: affected version or image digest, how to reproduce, and what an attacker could
achieve. You will get an answer as soon as possible; fixes are released as a new image and noted
in the [changelog](CHANGELOG.md).

## Scope and design notes

Moni is meant to run inside your own network behind an identity provider (OIDC):

- It only reads from your systems – Proxmox, Home Assistant, Synology, Dockhand and GitHub are
  queried with GET requests; Debian/Ubuntu hosts push their package lists with a per-host token.
- Credentials entered in the UI are stored encrypted (Fernet); the key lives in the data volume
  and is part of backups – protect them accordingly.
- Image scans run in a separate `moni-scanner` container without credentials, data directory or
  published port; registry tokens are passed per scan only.
- Containers run read-only, as an unprivileged user, without capabilities after startup.

Reports about these boundaries – for example a way to make Moni write to a connected system, to
read stored credentials, or to bypass the login – are especially welcome.
