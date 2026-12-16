#!/bin/sh
# SPDX-License-Identifier: MIT
# Install the PortGate agent and enable the requested mode.
# Usage: sh install.sh --token <TOKEN> --mode <server|ai-proxy|malware|all> [--url <ORIGIN>] [--upstream <MODEL_API_URL>]
# Run as root, or prefix sh with sudo / doas.
# --mode ai-proxy can install into $HOME/.portgate with no root.
set -eu

# Detect the privilege tool before doing any work. The choice of whether to
# use it waits until --mode is known, because ai-proxy can run unprivileged.
if [ "$(id -u)" -eq 0 ]; then
  PRIV_MODE=root
elif command -v sudo >/dev/null 2>&1; then
  PRIV_MODE=sudo
elif command -v doas >/dev/null 2>&1; then
  PRIV_MODE=doas
else
  PRIV_MODE=none
fi

usage() {
  echo "Usage: sh install.sh --token <TOKEN> --mode <server|ai-proxy|malware|all> [--url <ORIGIN>] [--upstream <MODEL_API_URL>]" >&2
  echo "Run as root, or prefix sh with sudo / doas." >&2
  exit 1
}

TOKEN=""
MODE=""
URL_ARG=""
UPSTREAM_ARG=""

while [ $# -gt 0 ]; do
  case "$1" in
    --token)
      if [ $# -lt 2 ] || [ -z "$2" ]; then
        usage
      fi
      TOKEN=$2
      shift 2
      ;;
    --mode)
      if [ $# -lt 2 ] || [ -z "$2" ]; then
        usage
      fi
      MODE=$2
      shift 2
      ;;
    --url)
      if [ $# -lt 2 ] || [ -z "$2" ]; then
        usage
      fi
      URL_ARG=$2
      shift 2
      ;;
    --upstream)
      if [ $# -lt 2 ] || [ -z "$2" ]; then
        usage
      fi
      case "$2" in
        http://*|https://*) ;;
        *) echo "--upstream must start with http:// or https://" >&2; exit 1 ;;
      esac
      UPSTREAM_ARG=$2
      shift 2
      ;;
    *)
      usage
      ;;
  esac
done

if [ -z "$TOKEN" ] || [ -z "$MODE" ]; then
  usage
fi

case "$MODE" in
  server|ai-proxy|malware|all) ;;
  *)
    usage
    ;;
esac

ELEVATE=""
UNPRIVILEGED=0

if [ "$PRIV_MODE" = "root" ]; then
  ELEVATE=""
elif [ "$MODE" = "ai-proxy" ]; then
  UNPRIVILEGED=1
elif [ "$PRIV_MODE" = "sudo" ]; then
  ELEVATE=sudo
elif [ "$PRIV_MODE" = "doas" ]; then
  ELEVATE=doas
else
  echo "Run as root or install sudo/doas" >&2
  exit 1
fi

priv() {
  if [ -n "$ELEVATE" ]; then
    "$ELEVATE" "$@"
  else
    "$@"
  fi
}

if [ "$UNPRIVILEGED" -eq 1 ]; then
  if [ -z "${HOME:-}" ]; then
    echo "HOME is not set, so the AI proxy cannot be installed without root." >&2
    exit 1
  fi
  INSTALL_DIR=$HOME/.portgate
  echo "Installing the AI proxy into $INSTALL_DIR. No root privileges are required."
else
  INSTALL_DIR=/opt/portgate
  if [ -n "$ELEVATE" ]; then
    echo "Using $ELEVATE for privileged steps."
  fi
fi

CONFIG="$INSTALL_DIR/config.json"
AGENT="$INSTALL_DIR/agent.py"
CRON_FILE=/etc/cron.d/portgate
CRON_MARK=portgate-server-heartbeat
MALWARE_CRON_FILE=/etc/cron.d/portgate-malware
MALWARE_MARK=portgate-malware-scan
MALWARE_SERVICE=portgate-malware.service
MALWARE_UNIT=/etc/systemd/system/$MALWARE_SERVICE
MALWARE_OPENRC=portgate-malware
MALWARE_OPENRC_FILE=/etc/init.d/$MALWARE_OPENRC
SERVICE_NAME=portgate-ai-proxy.service
SERVICE_FILE=/etc/systemd/system/$SERVICE_NAME
OPENRC_NAME=portgate-ai-proxy
OPENRC_FILE=/etc/init.d/$OPENRC_NAME
USER_UNIT_DIR=${HOME:-}/.config/systemd/user
USER_SERVICE_FILE=$USER_UNIT_DIR/$SERVICE_NAME

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required and was not found on PATH." >&2
  exit 1
fi

PYTHON=$(command -v python3)
SOURCE_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
if [ -n "$URL_ARG" ]; then
  API_HINT=$URL_ARG
else
  API_HINT=${PORTGATE_URL:-}
fi

priv mkdir -p "$INSTALL_DIR"
priv chmod 700 "$INSTALL_DIR"

if [ -f "$SOURCE_DIR/agent.py" ]; then
  priv cp "$SOURCE_DIR/agent.py" "$AGENT"
elif [ -n "$API_HINT" ]; then
  priv "$PYTHON" - "${API_HINT%/}" "$AGENT" <<'PY'
import sys
import urllib.request

# Send our own User-Agent: CDNs such as Cloudflare block Python's default one.
request = urllib.request.Request(
    sys.argv[1].rstrip("/") + "/downloads/agent.py",
    headers={"User-Agent": "portgate-installer"},
)
with urllib.request.urlopen(request, timeout=60) as response, open(sys.argv[2], "wb") as out:
    out.write(response.read())
PY
else
  echo "agent.py was not found next to install.sh." >&2
  echo "Place both files in the same directory, or pass --url / set PORTGATE_URL to the PortGate origin." >&2
  exit 1
fi

priv chmod 755 "$AGENT"
priv "$PYTHON" -m py_compile "$AGENT"
priv rm -rf "$INSTALL_DIR/__pycache__"

priv "$PYTHON" - "$CONFIG" "$TOKEN" "$API_HINT" "$MODE" "$UPSTREAM_ARG" <<'PY'
import json
import os
import sys

config_path, token, api_hint, mode = sys.argv[1], sys.argv[2], sys.argv[3].strip().rstrip("/"), sys.argv[4]
upstream = sys.argv[5].strip().rstrip("/") if len(sys.argv) > 5 else ""
config = {}
if os.path.exists(config_path):
    with open(config_path, encoding="utf-8") as handle:
        loaded = json.load(handle)
    if isinstance(loaded, dict):
        config = loaded

proxy = config.get("ai_proxy")
if not isinstance(proxy, dict):
    proxy = {}
for key in ("listen_host", "listen_port", "certfile", "keyfile", "database"):
    proxy.pop(key, None)
if upstream:
    proxy["upstream"] = upstream
proxy.setdefault("upstream", "http://127.0.0.1:11434")
proxy.setdefault("fallback_upstream", "")
proxy.setdefault("fallback_model", "")
proxy.setdefault("daily_request_cap", 1000)
proxy.setdefault("daily_token_cap", 100000)
proxy.setdefault("telemetry_interval_seconds", 60)
proxy.setdefault("timeout_seconds", 30)
proxy.setdefault("state_db", os.path.join(os.path.dirname(config_path), "proxy_state.db"))
config["ai_proxy"] = proxy
malware = config.get("malware")
if not isinstance(malware, dict):
    malware = {}
malware.setdefault("state_db", os.path.join(os.path.dirname(config_path), "malware_state.db"))
malware.setdefault("web_roots", [])
config["malware"] = malware
previous_token = str(config.get("api_token") or "").strip()
if mode == "malware":
    config["malware_token"] = token
elif mode == "all":
    config["api_token"] = token
    config["malware_token"] = token
else:
    if previous_token and previous_token != token and not str(config.get("malware_token") or "").strip():
        config["malware_token"] = previous_token
    config["api_token"] = token

current_url = str(config.get("api_url") or "").strip()
if api_hint:
    config["api_url"] = api_hint
elif not current_url or "example.com" in current_url:
    config["api_url"] = current_url or "https://portgate.example.com"

with open(config_path, "w", encoding="utf-8") as handle:
    json.dump(config, handle, indent=2)
    handle.write("\n")
PY
priv chmod 600 "$CONFIG"

if [ "$MODE" = "malware" ] || [ "$MODE" = "all" ]; then
  priv mkdir -p /opt/portgate/quarantine
  priv chmod 700 /opt/portgate/quarantine
fi

strip_marked_lines() {
  dest=$1
  tmp=/tmp/portgate-strip.$$
  if ! priv cat "$dest" > "$tmp" 2>/dev/null; then
    rm -f "$tmp"
    return 0
  fi
  if grep -q "$CRON_MARK" "$tmp" || grep -q 'agent.py --mode server --config' "$tmp"; then
    grep -v "$CRON_MARK" "$tmp" | grep -v 'agent.py --mode server --config' > "$tmp.clean" || : > "$tmp.clean"
    priv tee "$dest" >/dev/null < "$tmp.clean" || true
  fi
  rm -f "$tmp" "$tmp.clean"
}

alpine_cron() {
  [ -f /etc/alpine-release ]
}

write_root_crontab() {
  schedule=$1
  mark=$2
  job=$3
  needle=$4
  priv mkdir -p /etc/crontabs || return 1
  tmp=/tmp/portgate-crontabs.$$
  if priv cat /etc/crontabs/root > "$tmp" 2>/dev/null; then
    grep -F -v "$mark" "$tmp" | grep -F -v "$needle" > "$tmp.clean" || : > "$tmp.clean"
  else
    : > "$tmp.clean"
  fi
  echo "# $mark" >> "$tmp.clean"
  echo "$schedule $job" >> "$tmp.clean"
  priv tee /etc/crontabs/root >/dev/null < "$tmp.clean" || return 1
  priv chmod 600 /etc/crontabs/root || return 1
  rm -f "$tmp" "$tmp.clean"
}

start_alpine_crond() {
  if ! alpine_cron; then
    return 0
  fi
  if [ -x /etc/init.d/crond ]; then
    priv rc-update add crond default >/dev/null 2>&1 || true
    priv rc-service crond restart >/dev/null 2>&1 || priv rc-service crond start >/dev/null 2>&1 || true
  fi
  if priv pidof crond >/dev/null 2>&1; then
    priv kill -HUP "$(priv pidof crond)" >/dev/null 2>&1 || true
    return 0
  fi
  if [ -x /usr/sbin/crond ]; then
    priv /usr/sbin/crond -b -c /etc/crontabs -l 8 || return 1
  elif command -v crond >/dev/null 2>&1; then
    priv crond -b -c /etc/crontabs -l 8 || return 1
  else
    echo "crond is not installed, so the schedule cannot run." >&2
    return 1
  fi
}

install_cron() {
  heartbeat="$PYTHON $AGENT --mode server --config $CONFIG"
  if alpine_cron; then
    write_root_crontab "*/5 * * * *" "$CRON_MARK" "$heartbeat >>/var/log/portgate-heartbeat.log 2>&1" "agent.py --mode server --config" || return 1
    priv rm -f "$CRON_FILE"
    start_alpine_crond || return 1
    echo "Server heartbeat scheduled every 5 minutes via /etc/crontabs/root"
    echo "Heartbeat log: /var/log/portgate-heartbeat.log"
    return 0
  fi
  if [ -d /etc/cron.d ]; then
    priv tee "$CRON_FILE" >/dev/null <<EOF || return 1
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
# $CRON_MARK
*/5 * * * * root $heartbeat
EOF
    priv chmod 644 "$CRON_FILE" || return 1
    echo "Server heartbeat scheduled every 5 minutes via $CRON_FILE"
    return 0
  fi

  if [ -d /etc/crontabs ] || command -v crond >/dev/null 2>&1; then
    priv mkdir -p /etc/crontabs || return 1
    tmp=/tmp/portgate-crontabs.$$
    if priv cat /etc/crontabs/root > "$tmp" 2>/dev/null; then
      grep -v "$CRON_MARK" "$tmp" | grep -v 'agent.py --mode server --config' > "$tmp.clean" || : > "$tmp.clean"
    else
      : > "$tmp.clean"
    fi
    echo "# $CRON_MARK" >> "$tmp.clean"
    echo "*/5 * * * * $heartbeat" >> "$tmp.clean"
    priv tee /etc/crontabs/root >/dev/null < "$tmp.clean" || return 1
    priv chmod 600 /etc/crontabs/root || return 1
    rm -f "$tmp" "$tmp.clean"
    echo "Server heartbeat scheduled every 5 minutes via /etc/crontabs/root"
    return 0
  fi

  if command -v crontab >/dev/null 2>&1; then
    tmp=/tmp/portgate-crontab.$$
    if priv crontab -u root -l > "$tmp" 2>/dev/null; then
      grep -v "$CRON_MARK" "$tmp" | grep -v 'agent.py --mode server --config' > "$tmp.clean" || : > "$tmp.clean"
    else
      : > "$tmp.clean"
    fi
    echo "# $CRON_MARK" >> "$tmp.clean"
    echo "*/5 * * * * $heartbeat" >> "$tmp.clean"
    priv crontab -u root "$tmp.clean" || return 1
    rm -f "$tmp" "$tmp.clean"
    echo "Server heartbeat scheduled every 5 minutes via root crontab"
    return 0
  fi

  echo "No cron directory is present. Run heartbeats with:" >&2
  echo "  $PYTHON $AGENT --mode server --config $CONFIG" >&2
  return 1
}

remove_cron() {
  if [ "$UNPRIVILEGED" -eq 1 ]; then
    return 0
  fi
  if [ -f "$CRON_FILE" ]; then
    priv rm -f "$CRON_FILE"
    echo "Removed $CRON_FILE"
  fi
  if [ -d /etc/crontabs ]; then
    strip_marked_lines /etc/crontabs/root
  fi
  if command -v crontab >/dev/null 2>&1; then
    tmp=/tmp/portgate-crontab.$$
    if priv crontab -u root -l > "$tmp" 2>/dev/null && grep -q "$CRON_MARK" "$tmp"; then
      grep -v "$CRON_MARK" "$tmp" | grep -v 'agent.py --mode server --config' > "$tmp.clean" || : > "$tmp.clean"
      priv crontab -u root "$tmp.clean" || true
    fi
    rm -f "$tmp" "$tmp.clean"
  fi
}

install_systemd() {
  unit=$1
  priv tee "$unit" >/dev/null <<EOF || return 1
[Unit]
Description=PortGate local LLM guardrail proxy
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart="$PYTHON" "$AGENT" --mode ai-proxy --config "$CONFIG"
Restart=on-failure
RestartSec=3
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
  priv chmod 644 "$unit" || return 1
  priv systemctl daemon-reload || return 1
  priv systemctl enable --now "$SERVICE_NAME" || return 1
  echo "AI proxy service enabled on 127.0.0.1:8787 ($SERVICE_NAME)"
}

install_openrc() {
  priv tee "$OPENRC_FILE" >/dev/null <<EOF || return 1
#!/sbin/openrc-run

name="$OPENRC_NAME"
description="PortGate local LLM guardrail proxy"
command="$PYTHON"
command_args="$AGENT --mode ai-proxy --config $CONFIG"
command_background=true
pidfile="/run/portgate-ai-proxy.pid"
output_log="/var/log/portgate-ai-proxy.log"
error_log="/var/log/portgate-ai-proxy.log"

depend() {
    need net
}
EOF
  priv chmod 755 "$OPENRC_FILE" || return 1
  priv rc-update add "$OPENRC_NAME" default || return 1
  priv rc-service "$OPENRC_NAME" restart || priv rc-service "$OPENRC_NAME" start || return 1
  echo "AI proxy OpenRC service enabled on 127.0.0.1:8787 ($OPENRC_NAME)"
}

install_user_service() {
  if ! command -v systemctl >/dev/null 2>&1; then
    echo "No user service manager is available. Start the AI proxy with:" >&2
    echo "  $PYTHON $AGENT --mode ai-proxy --config $CONFIG" >&2
    return 1
  fi
  mkdir -p "$USER_UNIT_DIR"
  cat > "$USER_SERVICE_FILE" <<EOF
[Unit]
Description=PortGate local LLM guardrail proxy
After=network-online.target

[Service]
Type=simple
ExecStart="$PYTHON" "$AGENT" --mode ai-proxy --config "$CONFIG"
Restart=on-failure
RestartSec=3
NoNewPrivileges=true

[Install]
WantedBy=default.target
EOF
  if systemctl --user daemon-reload && systemctl --user enable --now "$SERVICE_NAME"; then
    echo "AI proxy user service enabled on 127.0.0.1:8787 ($USER_SERVICE_FILE)"
    return 0
  fi
  echo "systemd --user could not start the proxy. Start it with:" >&2
  echo "  $PYTHON $AGENT --mode ai-proxy --config $CONFIG" >&2
  return 1
}

install_service() {
  if [ "$UNPRIVILEGED" -eq 1 ]; then
    install_user_service
    return $?
  fi
  if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
    install_systemd "$SERVICE_FILE"
    return $?
  fi
  if command -v rc-update >/dev/null 2>&1 && [ -d /etc/init.d ]; then
    install_openrc
    return $?
  fi
  echo "Neither systemd nor OpenRC is available. Start the AI proxy with:" >&2
  echo "  $PYTHON $AGENT --mode ai-proxy --config $CONFIG" >&2
  return 1
}

remove_service() {
  if [ "$UNPRIVILEGED" -eq 1 ]; then
    if command -v systemctl >/dev/null 2>&1; then
      systemctl --user disable --now "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
    if [ -f "$USER_SERVICE_FILE" ]; then
      rm -f "$USER_SERVICE_FILE"
      if command -v systemctl >/dev/null 2>&1; then
        systemctl --user daemon-reload >/dev/null 2>&1 || true
      fi
    fi
    return 0
  fi

  if command -v systemctl >/dev/null 2>&1; then
    priv systemctl disable --now "$SERVICE_NAME" >/dev/null 2>&1 || true
  fi
  if [ -f "$SERVICE_FILE" ]; then
    priv rm -f "$SERVICE_FILE"
    if command -v systemctl >/dev/null 2>&1; then
      priv systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    echo "Removed $SERVICE_FILE"
  fi
  if command -v rc-service >/dev/null 2>&1; then
    priv rc-service "$OPENRC_NAME" stop >/dev/null 2>&1 || true
    priv rc-update del "$OPENRC_NAME" default >/dev/null 2>&1 || true
  fi
  if [ -f "$OPENRC_FILE" ]; then
    priv rm -f "$OPENRC_FILE"
    echo "Removed $OPENRC_FILE"
  fi
}

install_malware_cron() {
  priv rm -f "$INSTALL_DIR/malware.watch"
  scan="$PYTHON $AGENT --mode malware --config $CONFIG"
  if alpine_cron; then
    write_root_crontab "*/15 * * * *" "$MALWARE_MARK" "$scan >>/var/log/portgate-malware.log 2>&1" "agent.py --mode malware --config" || return 1
    priv rm -f "$MALWARE_CRON_FILE"
    start_alpine_crond
    echo "Malware scan scheduled every 15 minutes via /etc/crontabs/root"
    return 0
  fi
  if [ -d /etc/cron.d ]; then
    priv tee "$MALWARE_CRON_FILE" >/dev/null <<EOF || return 1
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
# $MALWARE_MARK
*/15 * * * * root $PYTHON $AGENT --mode malware --config $CONFIG
EOF
    priv chmod 644 "$MALWARE_CRON_FILE" || return 1
    echo "Malware scan scheduled every 15 minutes via $MALWARE_CRON_FILE"
    return 0
  fi
  if [ -d /etc/crontabs ] || command -v crond >/dev/null 2>&1; then
    priv mkdir -p /etc/crontabs || return 1
    tmp=/tmp/portgate-malware-cron.$$
    if priv cat /etc/crontabs/root > "$tmp" 2>/dev/null; then
      grep -v "$MALWARE_MARK" "$tmp" | grep -v 'agent.py --mode malware --config' > "$tmp.clean" || : > "$tmp.clean"
    else
      : > "$tmp.clean"
    fi
    echo "# $MALWARE_MARK" >> "$tmp.clean"
    echo "*/15 * * * * $PYTHON $AGENT --mode malware --config $CONFIG" >> "$tmp.clean"
    priv tee /etc/crontabs/root >/dev/null < "$tmp.clean" || return 1
    priv chmod 600 /etc/crontabs/root || return 1
    rm -f "$tmp" "$tmp.clean"
    echo "Malware scan scheduled every 15 minutes via /etc/crontabs/root"
    return 0
  fi
  echo "No cron directory is present. Run malware scans with:" >&2
  echo "  $PYTHON $AGENT --mode malware --config $CONFIG" >&2
  return 1
}

install_malware_service() {
  priv touch "$INSTALL_DIR/malware.watch"
  priv chmod 644 "$INSTALL_DIR/malware.watch"
  if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
    priv tee "$MALWARE_UNIT" >/dev/null <<EOF || return 1
[Unit]
Description=PortGate malware and backdoor scanner
After=network-online.target

[Service]
Type=simple
Environment=PORTGATE_MALWARE_WATCH=1
ExecStart="$PYTHON" "$AGENT" --mode malware --config "$CONFIG"
Restart=on-failure
RestartSec=3
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
    priv chmod 644 "$MALWARE_UNIT" || return 1
    priv systemctl daemon-reload || return 1
    priv systemctl enable --now "$MALWARE_SERVICE" || return 1
    echo "Malware watcher enabled ($MALWARE_SERVICE): /proc every minute, web roots every 15 minutes"
    return 0
  fi
  if command -v rc-update >/dev/null 2>&1 && [ -d /etc/init.d ]; then
    priv tee "$MALWARE_OPENRC_FILE" >/dev/null <<EOF || return 1
#!/sbin/openrc-run

name="$MALWARE_OPENRC"
description="PortGate malware and backdoor scanner"
command="$PYTHON"
command_args="$AGENT --mode malware --config $CONFIG"
command_background=true
pidfile="/run/portgate-malware.pid"
export PORTGATE_MALWARE_WATCH=1

depend() {
    need net
}
EOF
    priv chmod 755 "$MALWARE_OPENRC_FILE" || return 1
    priv rc-update add "$MALWARE_OPENRC" default || return 1
    priv rc-service "$MALWARE_OPENRC" restart || priv rc-service "$MALWARE_OPENRC" start || return 1
    echo "Malware OpenRC watcher enabled ($MALWARE_OPENRC)"
    return 0
  fi
  install_malware_cron
}

remove_malware() {
  priv rm -f "$INSTALL_DIR/malware.watch"
  if command -v systemctl >/dev/null 2>&1; then
    priv systemctl disable --now "$MALWARE_SERVICE" >/dev/null 2>&1 || true
  fi
  if [ -f "$MALWARE_UNIT" ]; then
    priv rm -f "$MALWARE_UNIT"
    if command -v systemctl >/dev/null 2>&1; then
      priv systemctl daemon-reload >/dev/null 2>&1 || true
    fi
  fi
  if command -v rc-service >/dev/null 2>&1; then
    priv rc-service "$MALWARE_OPENRC" stop >/dev/null 2>&1 || true
    priv rc-update del "$MALWARE_OPENRC" default >/dev/null 2>&1 || true
  fi
  if [ -f "$MALWARE_OPENRC_FILE" ]; then
    priv rm -f "$MALWARE_OPENRC_FILE"
  fi
  if [ -f "$MALWARE_CRON_FILE" ]; then
    priv rm -f "$MALWARE_CRON_FILE"
  fi
  if [ -d /etc/crontabs ]; then
    tmp=/tmp/portgate-malware-strip.$$
    if priv cat /etc/crontabs/root > "$tmp" 2>/dev/null && grep -q "$MALWARE_MARK" "$tmp"; then
      grep -v "$MALWARE_MARK" "$tmp" | grep -v 'agent.py --mode malware --config' > "$tmp.clean" || : > "$tmp.clean"
      priv tee /etc/crontabs/root >/dev/null < "$tmp.clean" || true
    fi
    rm -f "$tmp" "$tmp.clean"
  fi
}

echo "Installed $AGENT"
echo "Config: $CONFIG"

set +e
status=0
case "$MODE" in
  server)
    install_cron
    status=$?
    echo "Existing malware scanner and AI proxy on this host are left running."
    ;;
  ai-proxy)
    install_service
    status=$?
    echo "Existing server heartbeat and malware scanner on this host are left running."
    ;;
  malware)
    install_malware_service
    status=$?
    echo "Existing server heartbeat and AI proxy on this host are left running."
    ;;
  all)
    install_cron
    cron_status=$?
    install_service
    service_status=$?
    install_malware_service
    malware_status=$?
    if [ "$cron_status" -ne 0 ] || [ "$service_status" -ne 0 ] || [ "$malware_status" -ne 0 ]; then
      status=1
    fi
    ;;
esac
set -e

if [ "$MODE" = "server" ] || [ "$MODE" = "all" ]; then
  echo "Sending the first heartbeat now."
  if ! priv "$PYTHON" "$AGENT" --mode server --config "$CONFIG"; then
    echo "The first heartbeat did not post. The 5-minute schedule will retry." >&2
    status=1
  fi
fi
if [ "$MODE" = "ai-proxy" ] || [ "$MODE" = "all" ]; then
  echo "The AI proxy listens on 127.0.0.1:8787. Edit ai_proxy.upstream and ai_proxy.fallback_upstream in $CONFIG if needed."
fi
if [ "$MODE" = "malware" ] || [ "$MODE" = "all" ]; then
  echo "Malware scans watch /proc and rescan changed web files. Quarantine vault: /opt/portgate/quarantine"
fi
exit "$status"
