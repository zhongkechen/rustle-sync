#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Exercise the actual application with disposable state and separate ports.
set -euo pipefail
[[ $# -eq 1 && -d "$1" ]] || { echo "Usage: smoke-app.sh APP_PATH" >&2; exit 1; }
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rustle-sync-smoke.XXXXXX")"
SMOKE_PID=""
cleanup() {
    if [[ -n "$SMOKE_PID" ]]; then
        kill -TERM "$SMOKE_PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$SMOKE_PID" 2>/dev/null || break
            sleep 0.1
        done
        kill -KILL "$SMOKE_PID" 2>/dev/null || true
        wait "$SMOKE_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT
echo "Smoke-testing bundled Rustle Sync.app startup, self-signed HTTPS readiness, and SIGTERM shutdown..."
SMOKE_APP="$WORK_DIR/smoke-app/Rustle Sync.app"
mkdir -p "$WORK_DIR/smoke-app" "$WORK_DIR/smoke-storage" "$WORK_DIR/smoke-logs"
ditto "$1" "$SMOKE_APP"
OPENSSL_BIN="${OPENSSL_DIR:-/opt/homebrew/opt/openssl@3}/bin/openssl"
if [[ ! -x "$OPENSSL_BIN" ]]; then
    OPENSSL_BIN="$(command -v openssl)"
fi
"$OPENSSL_BIN" req -x509 -newkey rsa:2048 -nodes \
    -keyout "$WORK_DIR/smoke-storage/key.pem" \
    -out "$WORK_DIR/smoke-storage/cert.pem" \
    -days 1 -subj "/CN=127.0.0.1" \
    -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1
read -r SMOKE_PEER_PORT SMOKE_HTTP_PORT <<<"$(python3 -c '
import socket
socks = []
for _ in range(2):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    socks.append(s)
print(socks[0].getsockname()[1], socks[1].getsockname()[1])
for s in socks:
    s.close()
')"
cat > "$WORK_DIR/smoke-storage/config.json" <<EOF
{
  "listening_address": "127.0.0.1",
  "listening_port": $SMOKE_PEER_PORT,
  "lan_discovery": false,
  "enable_dht": false,
  "use_upnp": false,
  "webui": {
    "listen": "127.0.0.1:$SMOKE_HTTP_PORT",
    "force_https": true,
    "ssl_certificate": "$WORK_DIR/smoke-storage/cert.pem",
    "ssl_private_key": "$WORK_DIR/smoke-storage/key.pem"
  }
}
EOF
SMOKE_READY="$WORK_DIR/smoke-ready"
RUSTLE_SYNC_APP_STORAGE_DIR="$WORK_DIR/smoke-storage" \
RUSTLE_SYNC_APP_LOG_DIR="$WORK_DIR/smoke-logs" \
RUSTLE_SYNC_APP_READY_FILE="$SMOKE_READY" \
RUSTLE_SYNC_APP_NO_BROWSER=1 \
RUSTLE_SYNC_APP_NO_UI_ALERTS=1 \
RUSTLE_SYNC_APP_ALLOW_MULTI=1 \
    "$SMOKE_APP/Contents/MacOS/RustleSync" &
SMOKE_PID=$!
SMOKE_OK=0
for _ in $(seq 1 100); do
    if [[ -f "$SMOKE_READY" ]]; then
        SMOKE_OK=1
        break
    fi
    if ! kill -0 "$SMOKE_PID" 2>/dev/null; then
        break
    fi
    sleep 0.15
done
if [[ "$SMOKE_OK" -ne 1 ]]; then
    echo "Error: Bundled Rustle Sync.app did not become ready over self-signed HTTPS." >&2
    cat "$WORK_DIR/smoke-logs/daemon.log" >&2 || true
    exit 1
fi
curl --noproxy '*' --fail --silent --show-error --max-time 5 \
    --cacert "$WORK_DIR/smoke-storage/cert.pem" "https://127.0.0.1:$SMOKE_HTTP_PORT/gui/" > "$WORK_DIR/gui.html"
grep -Fq '<title>Rustle Sync</title>' "$WORK_DIR/gui.html"
kill -TERM "$SMOKE_PID"
for _ in $(seq 1 100); do
    kill -0 "$SMOKE_PID" 2>/dev/null || break
    sleep 0.1
done
if kill -0 "$SMOKE_PID" 2>/dev/null; then
    echo "Error: menu bar app did not stop after SIGTERM." >&2
    exit 1
fi
wait "$SMOKE_PID"
SMOKE_PID=""
if curl --noproxy '*' --silent --connect-timeout 1 --max-time 2 \
    --cacert "$WORK_DIR/smoke-storage/cert.pem" "https://127.0.0.1:$SMOKE_HTTP_PORT/gui/" >/dev/null; then
    echo "Error: app-managed daemon still responds after app exit." >&2
    exit 1
fi
test -f "$WORK_DIR/smoke-logs/daemon.log"
