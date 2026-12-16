#!/bin/sh
# SPDX-License-Identifier: MIT
# Remove the PortGate agent from this host.
# Usage: sh uninstall.sh            (as root, or prefix sh with sudo / doas)
#        sh uninstall.sh --user     (removes an AI proxy installed in $HOME/.portgate without root)
#
# Removes the heartbeat and malware cron entries, the AI proxy and malware services,
# /opt/portgate (or $HOME/.portgate) and PortGate log files.
# Files the malware scanner quarantined are kept in /opt/portgate-quarantine-kept
# so nothing you moved aside is deleted by surprise.
set -eu

USER_MODE=0
if [ "${1:-}" = "--user" ]; then
  USER_MODE=1
elif [ $# -gt 0 ]; then
  echo "Usage: sh uninstall.sh [--user]" >&2
  exit 1
fi

SERVICE_NAME=portgate-ai-proxy.service
MALWARE_SERVICE=portgate-malware.service

if [ "$USER_MODE" -eq 1 ]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl --user disable --now "$SERVICE_NAME" >/dev/null 2>&1 || true
    rm -f "${HOME:?}/.config/systemd/user/$SERVICE_NAME"
    systemctl --user daemon-reload >/dev/null 2>&1 || true
  fi
  rm -rf "${HOME:?}/.portgate"
  echo "Removed the user-level AI proxy from $HOME/.portgate."
  echo "Point your OpenAI and Anthropic base URLs back at the provider if your app used the proxy."
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root, or prefix sh with sudo / doas. Use --user for an AI proxy installed without root." >&2
  exit 1
fi

strip_crontab() {
  file=$1
  [ -f "$file" ] || return 0
  tmp=$(mktemp)
  grep -v 'portgate-server-heartbeat' "$file" \
    | grep -v 'portgate-malware-scan' \
    | grep -v 'agent.py --mode server --config' \
    | grep -v 'agent.py --mode malware --config' > "$tmp" || true
  cat "$tmp" > "$file"
  rm -f "$tmp"
}

# Scheduled heartbeats and scans
rm -f /etc/cron.d/portgate /etc/cron.d/portgate-malware
strip_crontab /etc/crontabs/root
if command -v crontab >/dev/null 2>&1; then
  tmp=$(mktemp)
  if crontab -u root -l > "$tmp" 2>/dev/null; then
    strip_crontab "$tmp"
    crontab -u root "$tmp" || true
  fi
  rm -f "$tmp"
fi

# Services (systemd and OpenRC)
if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now "$SERVICE_NAME" "$MALWARE_SERVICE" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/$SERVICE_NAME" "/etc/systemd/system/$MALWARE_SERVICE"
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
if command -v rc-service >/dev/null 2>&1; then
  for svc in portgate-ai-proxy portgate-malware; do
    rc-service "$svc" stop >/dev/null 2>&1 || true
    rc-update del "$svc" default >/dev/null 2>&1 || true
    rm -f "/etc/init.d/$svc"
  done
fi

# Keep quarantined files, remove everything else
if [ -d /opt/portgate/quarantine ] && [ -n "$(ls -A /opt/portgate/quarantine 2>/dev/null)" ]; then
  mkdir -p /opt/portgate-quarantine-kept
  mv /opt/portgate/quarantine/* /opt/portgate-quarantine-kept/ 2>/dev/null || true
  echo "Quarantined files were moved to /opt/portgate-quarantine-kept. Review and delete them yourself."
fi
rm -rf /opt/portgate
rm -f /var/log/portgate-heartbeat.log /var/log/portgate-malware.log

echo "PortGate was removed from this host."
echo "Delete the server in the dashboard to stop its offline alert and free the slot."
