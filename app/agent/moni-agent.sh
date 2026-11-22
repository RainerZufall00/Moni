#!/bin/sh
# moni-agent – meldet ausstehende Updates dieses Debian-Hosts an Moni.
# Nur lesend und nur ausgehend; außer curl keine Zusatzsoftware.
# Konfiguration: /etc/moni-agent.conf (MONI_URL, MONI_TOKEN, MONI_APT_UPDATE)
#
#   moni-agent            einmal melden (läuft sonst über moni-agent.timer)
#   moni-agent uninstall  Agent, Timer und Konfiguration entfernen
set -eu

AGENT_VERSION=1
CONF=/etc/moni-agent.conf

if [ "${1:-}" = "uninstall" ]; then
    systemctl disable --now moni-agent.timer 2>/dev/null || true
    rm -f /etc/systemd/system/moni-agent.service /etc/systemd/system/moni-agent.timer "$CONF"
    systemctl daemon-reload 2>/dev/null || true
    rm -f /usr/local/sbin/moni-agent
    echo "moni-agent entfernt."
    exit 0
fi

[ -r "$CONF" ] || { echo "moni-agent: $CONF fehlt" >&2; exit 1; }
# shellcheck disable=SC1090
. "$CONF"
: "${MONI_URL:?MONI_URL fehlt in $CONF}"
: "${MONI_TOKEN:?MONI_TOKEN fehlt in $CONF}"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
umask 077

# Paketlisten aktualisieren (Standard). Mit MONI_APT_UPDATE=0 abschaltbar,
# z. B. wenn apt-daily.timer das ohnehin erledigt.
if [ "${MONI_APT_UPDATE:-1}" = "1" ]; then
    apt-get -qq -o DPkg::Lock::Timeout=300 update >/dev/null 2>"$tmp/apt-err" \
        || echo "moni-agent: apt-get update fehlgeschlagen: $(head -c 300 "$tmp/apt-err")" >&2
fi

LC_ALL=C apt list --upgradable 2>/dev/null >"$tmp/upgradable" || true

# Quellpaket zu jedem Binärpaket (für den Abgleich mit dem Debian Security Tracker)
names=$(sed -n 's#^\([^/ ]*\)/.*#\1#p' "$tmp/upgradable" | sort -u)
: >"$tmp/dpkg"
if [ -n "$names" ]; then
    # shellcheck disable=SC2086
    dpkg-query -W -f='${binary:Package}\t${source:Package}\t${Version}\n' $names >"$tmp/dpkg" 2>/dev/null || true
fi

reboot=0
: >"$tmp/reboot-pkgs"
if [ -f /var/run/reboot-required ]; then
    reboot=1
    [ -r /var/run/reboot-required.pkgs ] && cp /var/run/reboot-required.pkgs "$tmp/reboot-pkgs"
fi
: >"$tmp/debian_version"
[ -r /etc/debian_version ] && cp /etc/debian_version "$tmp/debian_version"
cp /etc/os-release "$tmp/os-release"

# Token über eine Header-Datei übergeben, damit er nicht in der Prozessliste steht
printf 'Authorization: Bearer %s\n' "$MONI_TOKEN" >"$tmp/headers"

curl -fsS --max-time 60 --retry 3 --retry-delay 10 \
    -H "@$tmp/headers" \
    -F "agent_version=$AGENT_VERSION" \
    -F "hostname=$(hostname -f 2>/dev/null || hostname)" \
    -F "kernel=$(uname -r)" \
    -F "reboot_required=$reboot" \
    -F "os_release=<$tmp/os-release" \
    -F "debian_version=<$tmp/debian_version" \
    -F "reboot_pkgs=<$tmp/reboot-pkgs" \
    -F "upgradable=<$tmp/upgradable" \
    -F "dpkg=<$tmp/dpkg" \
    "${MONI_URL%/}/api/v1/ingest" >"$tmp/response"
echo "moni-agent: gemeldet – $(cat "$tmp/response")"
