#!/bin/sh
# Startet Moni (bzw. den Scanner) als UID 10001. Gehört das Datenverzeichnis noch root (z. B.
# ein vorhandenes Volume oder ein Bind-Mount), wird es zuerst übernommen. Braucht dafür
# CHOWN/SETUID/SETGID (siehe compose: cap_add); danach laufen keine Rechte mehr.
# MONI_DATA_DIR: beim Scanner /cache (Trivy-Datenbank).
set -eu
DATA="${MONI_DATA_DIR:-/data}"
APP_UID=10001

if [ "$(id -u)" = "0" ]; then
    # setpriv übernimmt HOME=/root, das UID 10001 nicht lesen darf (Trivy bricht sonst mit
    # „lstat /root/.trivy/modules: permission denied“ ab) – /tmp ist ein beschreibbares tmpfs
    export HOME=/tmp
    if [ "$(stat -c %u "$DATA")" != "$APP_UID" ]; then
        if chown "$APP_UID:$APP_UID" "$DATA" 2>/dev/null; then
            echo "moni: $DATA an UID $APP_UID übergeben" >&2
        fi
    fi
    if setpriv --reuid="$APP_UID" --regid="$APP_UID" --clear-groups true 2>/dev/null; then
        exec setpriv --reuid="$APP_UID" --regid="$APP_UID" --clear-groups "$@"
    fi
    echo "moni: Wechsel zu UID $APP_UID nicht möglich (cap_add SETUID/SETGID fehlt) – läuft als root" >&2
fi
exec "$@"
