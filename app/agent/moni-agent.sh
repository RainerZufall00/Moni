#!/bin/sh
# moni-agent – meldet ausstehende Updates dieses Debian-Hosts an Moni.
# Nur lesend und nur ausgehend; außer curl keine Zusatzsoftware.
# Konfiguration: /etc/moni-agent.conf (MONI_URL, MONI_TOKEN, MONI_APT_UPDATE)
#
#   moni-agent            einmal melden (läuft sonst über moni-agent.timer)
#   moni-agent update <sha256>  neueste Version von Moni holen (Konfiguration bleibt);
#                         die Prüfsumme steht in der Moni-Oberfläche beim Host
#   moni-agent uninstall  Agent, Timer, apt-Hook und Konfiguration entfernen
#
# Nach jedem apt-/dpkg-Lauf (auch unattended-upgrades) meldet sich der Agent über einen
# apt-Hook zwei Minuten später von selbst, damit eingespielte Updates in Moni gleich als
# erledigt erscheinen. Abschalten: MONI_APT_HOOK=0 in /etc/moni-agent.conf.
set -eu

AGENT_VERSION=6
CONF=/etc/moni-agent.conf
APT_HOOK=/etc/apt/apt.conf.d/99moni-agent

if [ "${1:-}" = "uninstall" ]; then
    systemctl disable --now moni-agent.timer 2>/dev/null || true
    rm -f /etc/systemd/system/moni-agent.service /etc/systemd/system/moni-agent.timer "$CONF" "$APT_HOOK"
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

# apt-Hook anlegen (einmalig). Klappt nur bei Aufruf von Hand bzw. bei Installation und
# Update – der Timer-Dienst läuft mit ProtectSystem=full und darf /etc nicht ändern.
if [ "${MONI_APT_HOOK:-1}" = "1" ] && [ ! -e "$APT_HOOK" ] && [ -w /etc/apt/apt.conf.d ] \
        && command -v systemd-run >/dev/null 2>&1; then
    printf '%s\n' \
        '// moni-agent: nach apt-/dpkg-Läufen den neuen Stand an Moni melden (2 min später, im Hintergrund)' \
        'DPkg::Post-Invoke { "if [ -x /usr/local/sbin/moni-agent ] && command -v systemd-run >/dev/null 2>&1; then systemd-run --quiet --no-block --unit=moni-agent-after-apt --on-active=120 --timer-property=RemainAfterElapse=no /bin/systemctl start --no-block moni-agent.service >/dev/null 2>&1 || true; fi"; };' \
        >"$APT_HOOK"
    chmod 0644 "$APT_HOOK"
elif [ "${MONI_APT_HOOK:-1}" = "0" ] && [ -w /etc/apt/apt.conf.d ]; then
    rm -f "$APT_HOOK"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
umask 077

if [ "${1:-}" = "update" ]; then
    # Nur von Hand aufgerufen: Moni kann den Agent nie von sich aus austauschen. Das neue Script
    # läuft als root – deshalb Pflicht: die Prüfsumme aus der Moni-Oberfläche (HTTPS). So kann
    # niemand im Netz dazwischen (z. B. bei http://) ein anderes Script unterschieben.
    expected="${2:-}"
    printf '%s' "$expected" | grep -Eq '^[0-9a-f]{64}$' \
        || { echo "moni-agent: Aufruf: moni-agent update <sha256> (Prüfsumme aus der Moni-Oberfläche)" >&2; exit 1; }
    curl -fsS --max-time 60 "${MONI_URL%/}/agent/moni-agent.sh" >"$tmp/new"
    actual=$(sha256sum "$tmp/new" | cut -d ' ' -f 1)
    [ "$actual" = "$expected" ] \
        || { echo "moni-agent: Prüfsumme stimmt nicht – Script NICHT installiert (erwartet $expected, erhalten $actual)" >&2; exit 1; }
    head -n 2 "$tmp/new" | grep -q "moni-agent" || { echo "moni-agent: unerwartete Antwort von $MONI_URL" >&2; exit 1; }
    sh -n "$tmp/new" || { echo "moni-agent: heruntergeladenes Script fehlerhaft" >&2; exit 1; }
    install -m 0755 "$tmp/new" /usr/local/sbin/moni-agent
    echo "moni-agent aktualisiert: $(sed -n 's/^AGENT_VERSION=//p' /usr/local/sbin/moni-agent | head -n1)"
    exec /usr/local/sbin/moni-agent
fi

# Paketlisten aktualisieren (Standard). Mit MONI_APT_UPDATE=0 abschaltbar,
# z. B. wenn apt-daily.timer das ohnehin erledigt.
if [ "${MONI_APT_UPDATE:-1}" = "1" ]; then
    apt-get -qq -o DPkg::Lock::Timeout=300 update >/dev/null 2>"$tmp/apt-err" \
        || echo "moni-agent: apt-get update fehlgeschlagen: $(head -c 300 "$tmp/apt-err")" >&2
fi

# Ohne verlässliche Liste nichts melden: Eine leere hieße in Moni „alles aktuell“
LC_ALL=C apt list --upgradable 2>"$tmp/apt-err" >"$tmp/upgradable" \
    || { echo "moni-agent: apt list fehlgeschlagen, nichts gemeldet: $(tail -c 300 "$tmp/apt-err")" >&2; exit 1; }

# Quellpaket zu jedem Binärpaket (für den Abgleich mit dem Debian Security Tracker)
names=$(sed -n 's#^\([^/ ]*\)/.*#\1#p' "$tmp/upgradable" | sort -u)
: >"$tmp/dpkg"
if [ -n "$names" ]; then
    # shellcheck disable=SC2086
    dpkg-query -W -f='${binary:Package}\t${source:Package}\t${Version}\n' $names >"$tmp/dpkg" 2>/dev/null || true
fi

# Herkunft der neuen Versionen: „apt list“ nennt bei Proxmox-Paketen nur „stable“ wie bei Debian,
# die Simulation (ändert nichts) dagegen „Proxmox“. Schlägt sie fehl, fehlt nur diese Angabe.
LC_ALL=C apt-get -s dist-upgrade 2>/dev/null | grep '^Inst ' >"$tmp/simulation" || true

# Installierte Proxmox-Kernel: Ohne unattended-upgrades legt niemand reboot-required an, Moni
# vergleicht deshalb mit dem laufenden Kernel. In Containern läuft der Kernel des Hosts.
: >"$tmp/kernels"
if ! systemd-detect-virt --container --quiet 2>/dev/null; then
    dpkg-query -W -f='${db:Status-Status} ${Package}\n' 'proxmox-kernel-*' 'pve-kernel-*' 2>/dev/null \
        | sed -n 's/^installed //p' >"$tmp/kernels" || true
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

# Automatische Sicherheitsupdates (unattended-upgrades): installiert, eingeschaltet, letzter Lauf
if dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q "install ok installed"; then
    uu_enabled=$(apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null \
        | sed -n 's/^APT::Periodic::Unattended-Upgrade "\(.*\)";$/\1/p' | tail -n 1)
    uu_timer=$(systemctl is-enabled apt-daily-upgrade.timer 2>/dev/null || true)
    uu_last=""
    for f in /var/lib/apt/periodic/unattended-upgrades-stamp /var/log/unattended-upgrades/unattended-upgrades.log; do
        if [ -e "$f" ]; then uu_last=$(stat -c %Y "$f"); break; fi
    done
    unattended="installed=1 enabled=${uu_enabled:-0} timer=${uu_timer:-unknown} last=${uu_last}"
else
    unattended="installed=0"
fi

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
    -F "unattended=$unattended" \
    -F "simulation=<$tmp/simulation" \
    -F "kernels=<$tmp/kernels" \
    "${MONI_URL%/}/api/v1/ingest" >"$tmp/response"
echo "moni-agent: gemeldet – $(cat "$tmp/response")"
