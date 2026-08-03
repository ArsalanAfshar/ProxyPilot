#!/bin/sh
# Supervises the official mtproto-proxy binary and the admin dashboard.
# Keeps the original template's env vars (SECRET, WORKERS, TAG) working,
# while making the sponsor TAG persistent and hot-reloadable from the
# dashboard, without needing a redeploy or manual Railway variable edits.
#
# Contract with dashboard.py (do not change paths without updating both):
#   /data/secret               proxy secret (lowercase hex), persisted
#   /data/tag                  sponsor tag, persisted (may be absent)
#   /data/.restart_proxy       flag file: dashboard touches it to request
#                               a proxy-only restart (dashboard stays up)
#   /data/.proxy_started_at    unix timestamp of the last (re)start,
#                               used by the dashboard as "last restart time"
#   /data/.last_config_refresh unix timestamp of last Telegram config pull
set -eu

DATA_DIR="/data"
TAG_FILE="$DATA_DIR/tag"
RESTART_FLAG="$DATA_DIR/.restart_proxy"
LAST_REFRESH_FILE="$DATA_DIR/.last_config_refresh"
STATS_PORT=2398
PROXY_PORT=443

mkdir -p "$DATA_DIR" 2>/dev/null || true
log() { echo "[entrypoint] $*"; }

if [ ! -w "$DATA_DIR" ]; then
  log "WARNING: $DATA_DIR is not writable. Attach a Railway Volume mounted"
  log "at /data for persistent secret/tag/settings storage. Continuing with"
  log "in-container ephemeral storage (data resets on redeploy)."
fi

# ---------- Proxy secret (persisted in the volume, same as the original template) ----------
if [ -n "${SECRET:-}" ]; then
  echo "$SECRET" | tr '[:upper:]' '[:lower:]' > "$DATA_DIR/secret"
  log "Using SECRET from environment variable."
elif [ -s "$DATA_DIR/secret" ]; then
  log "Using SECRET persisted in the volume."
else
  head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$DATA_DIR/secret"
  log "Generated a new random SECRET and saved it to the volume."
fi
SECRET_VALUE="$(cat "$DATA_DIR/secret")"

# ---------- Telegram proxy config/secret ----------
if [ ! -s "$DATA_DIR/proxy-secret" ]; then
  curl -sf https://core.telegram.org/getProxySecret -o "$DATA_DIR/proxy-secret" || log "WARNING: could not download proxy-secret"
fi
if curl -sf https://core.telegram.org/getProxyConfig -o "$DATA_DIR/proxy-multi.conf.new"; then
  mv "$DATA_DIR/proxy-multi.conf.new" "$DATA_DIR/proxy-multi.conf"
  date +%s > "$LAST_REFRESH_FILE"
else
  log "WARNING: could not refresh proxy-multi.conf, using cached copy if available"
fi

# ---------- Sponsor TAG: migrate legacy env var into persistent storage once ----------
if [ ! -f "$TAG_FILE" ] && [ -n "${TAG:-}" ]; then
  echo "$TAG" | tr '[:upper:]' '[:lower:]' > "$TAG_FILE"
  log "Imported initial TAG from environment variable into persistent storage (/data/tag)."
fi

WORKERS="${WORKERS:-4}"

build_proxy_args() {
  ARGS="-u nobody -p $STATS_PORT -H $PROXY_PORT -S $SECRET_VALUE --aes-pwd $DATA_DIR/proxy-secret $DATA_DIR/proxy-multi.conf -M $WORKERS"
  if [ -s "$TAG_FILE" ]; then
    ARGS="$ARGS -P $(cat "$TAG_FILE")"
  fi
  echo "$ARGS"
}

MTPROXY_PID=""
start_proxy() {
  ARGS="$(build_proxy_args)"
  if [ -s "$TAG_FILE" ]; then TAG_STATE="configured"; else TAG_STATE="none"; fi
  log "Starting mtproto-proxy (workers=$WORKERS, sponsor-tag=$TAG_STATE)"
  # shellcheck disable=SC2086
  /usr/local/bin/mtproto-proxy $ARGS &
  MTPROXY_PID=$!
  date +%s > "$DATA_DIR/.proxy_started_at"
}

restart_proxy() {
  if [ -n "$MTPROXY_PID" ] && kill -0 "$MTPROXY_PID" 2>/dev/null; then
    log "Restarting mtproto-proxy to apply sponsor tag change (dashboard stays online)..."
    kill "$MTPROXY_PID" 2>/dev/null || true
    wait "$MTPROXY_PID" 2>/dev/null || true
  fi
  start_proxy
}

DASHBOARD_PID=""
start_dashboard() {
  log "Starting admin dashboard on port ${PORT:-8080}..."
  python3 /app/dashboard.py &
  DASHBOARD_PID=$!
}

terminate() {
  log "Shutting down..."
  [ -n "$MTPROXY_PID" ] && kill "$MTPROXY_PID" 2>/dev/null || true
  [ -n "$DASHBOARD_PID" ] && kill "$DASHBOARD_PID" 2>/dev/null || true
  exit 0
}
trap terminate TERM INT

rm -f "$RESTART_FLAG"
start_proxy
start_dashboard

while true; do
  sleep 2

  if [ -f "$RESTART_FLAG" ]; then
    rm -f "$RESTART_FLAG"
    restart_proxy
  fi

  if ! kill -0 "$MTPROXY_PID" 2>/dev/null; then
    log "mtproto-proxy exited unexpectedly, restarting..."
    start_proxy
  fi

  if ! kill -0 "$DASHBOARD_PID" 2>/dev/null; then
    log "dashboard exited unexpectedly, restarting..."
    start_dashboard
  fi

  NOW="$(date +%s)"
  LAST="$(cat "$LAST_REFRESH_FILE" 2>/dev/null || echo 0)"
  if [ "$((NOW - LAST))" -gt 86400 ]; then
    log "Refreshing Telegram proxy config (daily refresh)..."
    if curl -sf https://core.telegram.org/getProxyConfig -o "$DATA_DIR/proxy-multi.conf.new"; then
      mv "$DATA_DIR/proxy-multi.conf.new" "$DATA_DIR/proxy-multi.conf"
      date +%s > "$LAST_REFRESH_FILE"
      restart_proxy
    fi
  fi
done
