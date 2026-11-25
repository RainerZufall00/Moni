#!/bin/sh
# Installiert moni-agent mit systemd-Timer. Den fertigen Befehl (Download, Prüfsumme, Start als
# root) zeigt Moni beim Anlegen des Hosts an. Von Hand:
#   MONI_URL=https://moni.example.org MONI_TOKEN=mn_... sh install.sh
# MONI_URL: Adresse, über die dieser Host Moni erreicht (Pflicht)
# Optional: MONI_INTERVAL (Stunden, Standard __INTERVAL__), MONI_APT_UPDATE=0
set -eu

MONI_URL="${MONI_URL:-}"
MONI_INTERVAL="${MONI_INTERVAL:-__INTERVAL__}"
MONI_APT_UPDATE="${MONI_APT_UPDATE:-1}"

fail() { echo "Fehler: $*" >&2; exit 1; }

[ "$(id -u)" = "0" ] || fail "bitte als root ausführen (sudo)"
[ -n "$MONI_URL" ] || fail "MONI_URL fehlt (Adresse, unter der dieser Host Moni erreicht)"
[ -n "${MONI_TOKEN:-}" ] || fail "MONI_TOKEN fehlt"
case "$MONI_TOKEN" in mn_*) ;; *) fail "MONI_TOKEN sieht nicht wie ein Moni-Token aus" ;; esac
case "$MONI_TOKEN" in *[!A-Za-z0-9_-]*) fail "MONI_TOKEN enthält ungültige Zeichen" ;; esac
case "$MONI_URL" in http://*|https://*) ;; *) fail "MONI_URL muss mit http:// oder https:// beginnen" ;; esac
case "$MONI_URL" in *[!A-Za-z0-9.:/_-]*) fail "MONI_URL enthält ungültige Zeichen" ;; esac
case "$MONI_INTERVAL" in ''|*[!0-9]*) fail "MONI_INTERVAL muss eine Zahl (Stunden) sein" ;; esac
[ -r /etc/debian_version ] || fail "kein Debian-System"
command -v curl >/dev/null 2>&1 || fail "curl fehlt (apt-get install curl)"
command -v systemctl >/dev/null 2>&1 || fail "systemd fehlt"

echo "Installiere moni-agent (Meldung an $MONI_URL alle ${MONI_INTERVAL} h) …"
case "$MONI_URL" in http://*) echo "Hinweis: $MONI_URL ist unverschlüsselt – Token und Paketliste gehen im Klartext übers Netz (nur im LAN oder durch einen Tunnel nutzen)." >&2 ;; esac

install -d -m 0755 /usr/local/sbin
cat >/usr/local/sbin/moni-agent <<'MONI_AGENT_EOF'
__AGENT__
MONI_AGENT_EOF
chmod 0755 /usr/local/sbin/moni-agent

umask 077
cat >/etc/moni-agent.conf <<EOF
# moni-agent – Zugangsdaten für Moni (nur root lesbar)
MONI_URL='$MONI_URL'
MONI_TOKEN='$MONI_TOKEN'
MONI_APT_UPDATE='$MONI_APT_UPDATE'
EOF
chmod 0600 /etc/moni-agent.conf
umask 022

cat >/etc/systemd/system/moni-agent.service <<'EOF'
[Unit]
Description=Ausstehende Updates an Moni melden
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/moni-agent
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=full
EOF

cat >/etc/systemd/system/moni-agent.timer <<EOF
[Unit]
Description=Ausstehende Updates alle ${MONI_INTERVAL} h an Moni melden

[Timer]
OnBootSec=5min
OnUnitActiveSec=${MONI_INTERVAL}h
RandomizedDelaySec=10min
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now moni-agent.timer >/dev/null
echo "Erste Meldung …"
if /usr/local/sbin/moni-agent; then
    echo "Fertig. Timer: systemctl list-timers moni-agent.timer"
else
    echo "Erste Meldung fehlgeschlagen – Adresse und Token prüfen: /etc/moni-agent.conf" >&2
    exit 1
fi
