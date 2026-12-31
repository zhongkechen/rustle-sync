#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Build a standalone macOS Apple Silicon (M-series / arm64-only) DMG for Rustle Sync.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUTPUT_DIR="$REPO_ROOT/dist"
VERSION_OVERRIDE=""
SKIP_BUILD=0

usage() {
    cat <<'EOF'
Usage: build-dmg.sh [--output-dir DIR] [--version VERSION] [--skip-build]

Builds Rustle Sync.app and packages a compressed Apple Silicon (arm64-only) DMG.
Requires macOS on Apple Silicon (M-series) with Rust, Xcode Command Line Tools,
and OpenSSL static libraries (for example via Homebrew openssl@3).
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --output-dir)
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --version)
            VERSION_OVERRIDE="$2"
            shift 2
            ;;
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "Error: build-dmg.sh must run on macOS." >&2
    exit 1
fi

if [[ "$(uname -m)" != "arm64" ]]; then
    echo "Error: Rustle Sync macOS DMG builds support Apple Silicon (M-series / arm64) only." >&2
    exit 1
fi

CARGO_TOML="$REPO_ROOT/rust/Cargo.toml"
PACKAGE_VERSION="${VERSION_OVERRIDE:-$(sed -nE 's/^version = "([^"]+)"/\1/p' "$CARGO_TOML" | head -n 1)}"
if [[ -z "$PACKAGE_VERSION" ]]; then
    echo "Error: Could not determine package version from $CARGO_TOML." >&2
    exit 1
fi
SHORT_VERSION="${PACKAGE_VERSION%%-*}"
TARGET_TRIPLE="aarch64-apple-darwin"
RUST_BIN="$REPO_ROOT/rust/target/$TARGET_TRIPLE/release/rustle-sync"

if [[ "$SKIP_BUILD" -eq 0 ]]; then
    if [[ -z "${OPENSSL_DIR:-}" ]]; then
        if command -v brew >/dev/null 2>&1 && brew --prefix openssl@3 >/dev/null 2>&1; then
            export OPENSSL_DIR="$(brew --prefix openssl@3)"
        elif [[ -d /opt/homebrew/opt/openssl@3 ]]; then
            export OPENSSL_DIR="/opt/homebrew/opt/openssl@3"
        else
            echo "Error: OpenSSL 3 not found. Install it with 'brew install openssl@3' or set OPENSSL_DIR." >&2
            exit 1
        fi
    fi
    if [[ ! -f "$OPENSSL_DIR/lib/libssl.a" || ! -f "$OPENSSL_DIR/lib/libcrypto.a" ]]; then
        echo "Error: Static OpenSSL libraries not found under $OPENSSL_DIR/lib." >&2
        exit 1
    fi
    export OPENSSL_STATIC=1
    export MACOSX_DEPLOYMENT_TARGET="11.0"
    if command -v rustup >/dev/null 2>&1; then
        rustup target add "$TARGET_TRIPLE" >/dev/null 2>&1 || true
    fi

    echo "Building native $TARGET_TRIPLE binary (version $PACKAGE_VERSION)..."
    cargo build --release --locked --target "$TARGET_TRIPLE" --manifest-path "$CARGO_TOML"
fi

if [[ ! -x "$RUST_BIN" ]]; then
    echo "Error: Built binary not found at $RUST_BIN." >&2
    exit 1
fi

verify_arm64_only() {
    local binary="$1"
    local archs
    archs="$(lipo -archs "$binary")"
    if [[ "$archs" != "arm64" ]]; then
        echo "Error: Expected arm64-only binary for $binary, got: $archs" >&2
        exit 1
    fi
}

verify_system_dylibs_only() {
    local binary="$1"
    local non_system
    non_system="$(otool -L "$binary" | tail -n +2 | awk '{print $1}' | grep -Ev '^(/usr/lib/|/System/Library/)' || true)"
    if [[ -n "$non_system" ]]; then
        echo "Error: $binary links against non-system dynamic libraries:" >&2
        echo "$non_system" >&2
        exit 1
    fi
}

verify_arm64_only "$RUST_BIN"
verify_system_dylibs_only "$RUST_BIN"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rustle-sync-dmg.XXXXXX")"
MOUNT_DIR=""
SMOKE_PID=""
cleanup() {
    if [[ -n "$SMOKE_PID" ]]; then
        kill -TERM "$SMOKE_PID" 2>/dev/null || true
        wait "$SMOKE_PID" || true
    fi
    if [[ -n "$MOUNT_DIR" && -d "$MOUNT_DIR" ]]; then
        hdiutil detach "$MOUNT_DIR" -force >/dev/null 2>&1 || true
    fi
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

APP_DIR="$WORK_DIR/stage/Rustle Sync.app"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

echo "Checking Apple Silicon launcher management status, requests, and lifecycle..."
swiftc -D LAUNCH_CONFIG_CHECK -target arm64-apple-macos11.0 -framework Cocoa -framework Security \
    "$SCRIPT_DIR/RustleSyncApp.swift" -o "$WORK_DIR/launcher-config-check"
"$WORK_DIR/launcher-config-check"

echo "Compiling Apple Silicon menu bar launcher..."
swiftc -O -target arm64-apple-macos11.0 -framework Cocoa -framework Security \
    "$SCRIPT_DIR/RustleSyncApp.swift" \
    -o "$APP_DIR/Contents/MacOS/RustleSync"
verify_arm64_only "$APP_DIR/Contents/MacOS/RustleSync"
verify_system_dylibs_only "$APP_DIR/Contents/MacOS/RustleSync"

cp "$RUST_BIN" "$APP_DIR/Contents/MacOS/rustle-sync"
chmod 0755 "$APP_DIR/Contents/MacOS/rustle-sync" "$APP_DIR/Contents/MacOS/RustleSync"
cp "$REPO_ROOT/LICENSE" "$APP_DIR/Contents/Resources/LICENSE"

echo "Generating application icon..."
ICON_PNG="$WORK_DIR/AppIcon-1024.png"
ICONSET_DIR="$WORK_DIR/AppIcon.iconset"
mkdir -p "$ICONSET_DIR"
swift "$SCRIPT_DIR/make-icon.swift" "$ICON_PNG"
for size in 16 32 128 256 512; do
    sips -z "$size" "$size" "$ICON_PNG" --out "$ICONSET_DIR/icon_${size}x${size}.png" >/dev/null
    double=$((size * 2))
    sips -z "$double" "$double" "$ICON_PNG" --out "$ICONSET_DIR/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET_DIR" -o "$APP_DIR/Contents/Resources/AppIcon.icns"

sed -e "s/__VERSION__/$PACKAGE_VERSION/g" \
    -e "s/__SHORT_VERSION__/$SHORT_VERSION/g" \
    "$SCRIPT_DIR/Info.plist.template" > "$APP_DIR/Contents/Info.plist"
plutil -lint "$APP_DIR/Contents/Info.plist"

SIGNING_IDENTITY="${APPLE_SIGNING_IDENTITY:--}"
echo "Signing Rustle Sync.app with identity '$SIGNING_IDENTITY'..."
codesign --force --deep --sign "$SIGNING_IDENTITY" "$APP_DIR"
codesign --verify --deep --strict --verbose=2 "$APP_DIR"

ln -s /Applications "$WORK_DIR/stage/Applications"
cat > "$WORK_DIR/stage/README.txt" <<EOF
Rustle Sync $PACKAGE_VERSION (macOS Apple Silicon / M-series only)

Installation:
  1. Drag "Rustle Sync.app" into "Applications".
  2. Open "Rustle Sync" from Applications. It runs in the menu bar and opens
     the Web UI at http://127.0.0.1:8888/gui/.
  3. Data is stored in ~/Library/Application Support/Rustle Sync and logs in
     ~/Library/Logs/Rustle Sync/daemon.log.

Command-line usage:
  /Applications/Rustle Sync.app/Contents/MacOS/rustle-sync --help

System requirements:
  - Apple Silicon Mac (M1, M2, M3, M4 or newer, arm64 only)
  - macOS 11.0 or newer
EOF

mkdir -p "$OUTPUT_DIR"
DMG_NAME="rustle-sync-${PACKAGE_VERSION}-macos-arm64.dmg"
DMG_PATH="$OUTPUT_DIR/$DMG_NAME"
rm -f "$DMG_PATH" "$DMG_PATH.sha256"

echo "Creating compressed DMG at $DMG_PATH..."
hdiutil create \
    -volname "Rustle Sync" \
    -srcfolder "$WORK_DIR/stage" \
    -ov \
    -format UDZO \
    "$DMG_PATH"

(
    cd "$OUTPUT_DIR"
    shasum -a 256 "$DMG_NAME" > "$DMG_NAME.sha256"
)

echo "Verifying DMG contents..."
MOUNT_DIR="$WORK_DIR/mount"
mkdir -p "$MOUNT_DIR"
hdiutil attach "$DMG_PATH" -mountpoint "$MOUNT_DIR" -nobrowse -readonly >/dev/null
test -d "$MOUNT_DIR/Rustle Sync.app"
test "$(readlink "$MOUNT_DIR/Applications")" = "/Applications"
verify_arm64_only "$MOUNT_DIR/Rustle Sync.app/Contents/MacOS/rustle-sync"
verify_arm64_only "$MOUNT_DIR/Rustle Sync.app/Contents/MacOS/RustleSync"
"$MOUNT_DIR/Rustle Sync.app/Contents/MacOS/rustle-sync" --help >/dev/null

echo "Smoke-testing bundled Rustle Sync.app startup, self-signed HTTPS readiness, and SIGTERM shutdown..."
SMOKE_APP="$WORK_DIR/smoke-app/Rustle Sync.app"
mkdir -p "$WORK_DIR/smoke-app" "$WORK_DIR/smoke-storage" "$WORK_DIR/smoke-logs"
cp -R "$MOUNT_DIR/Rustle Sync.app" "$SMOKE_APP"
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
SMOKE_STATUS="$WORK_DIR/smoke-status"
launch_smoke_app() {
    rm -f "$SMOKE_READY" "$SMOKE_STATUS"
    RUSTLE_SYNC_APP_STORAGE_DIR="$WORK_DIR/smoke-storage" \
    RUSTLE_SYNC_APP_LOG_DIR="$WORK_DIR/smoke-logs" \
    RUSTLE_SYNC_APP_READY_FILE="$SMOKE_READY" \
    RUSTLE_SYNC_APP_STATUS_FILE="$SMOKE_STATUS" \
    RUSTLE_SYNC_APP_NO_BROWSER=1 \
    RUSTLE_SYNC_APP_NO_UI_ALERTS=1 \
    RUSTLE_SYNC_APP_ALLOW_MULTI=1 \
        "$SMOKE_APP/Contents/MacOS/RustleSync" &
    SMOKE_PID=$!
    for _ in $(seq 1 100); do
        if [[ -f "$SMOKE_READY" ]]; then
            return 0
        fi
        if ! kill -0 "$SMOKE_PID" 2>/dev/null; then
            break
        fi
        sleep 0.15
    done
    echo "Error: Bundled Rustle Sync.app did not become ready over self-signed HTTPS." >&2
    cat "$WORK_DIR/smoke-logs/daemon.log" >&2 || true
    return 1
}
stop_smoke_app() {
    kill -TERM "$SMOKE_PID"
    wait "$SMOKE_PID"
    SMOKE_PID=""
    # The app cancels the menu timer and management session before exiting.
    test "$(cat "$SMOKE_STATUS")" = "Stopped"
}
wait_for_smoke_status() {
    local expected="$1"
    for _ in $(seq 1 100); do
        if [[ -f "$SMOKE_STATUS" && "$(cat "$SMOKE_STATUS")" == "$expected" ]]; then
            return 0
        fi
        if ! kill -0 "$SMOKE_PID" 2>/dev/null; then
            break
        fi
        sleep 0.15
    done
    echo "Error: expected menu status '$expected', got '$(cat "$SMOKE_STATUS" 2>/dev/null || true)'." >&2
    return 1
}

launch_smoke_app
echo "Checking live menu status, pause/resume and rescan over the same pinned loopback HTTPS endpoint..."
mkdir -p "$WORK_DIR/smoke-share"
share_json="$(python3 -c 'import json, sys; print(json.dumps({"path": sys.argv[1], "version": 4, "searchlan": False, "searchdht": False, "usetracker": False, "relay": False}))' "$WORK_DIR/smoke-share")"
curl --fail --silent --show-error --noproxy '*' --max-time 5 \
    --cacert "$WORK_DIR/smoke-storage/cert.pem" -H 'Content-Type: application/json' \
    --data "$share_json" "https://127.0.0.1:$SMOKE_HTTP_PORT/api/v2/folders" >/dev/null
"$WORK_DIR/launcher-config-check" --live-menu-check "$WORK_DIR/smoke-storage/config.json" "$SMOKE_STATUS"
stop_smoke_app

# Authentication must not be bypassed or mistaken for a dead daemon.
echo "Checking authenticated daemon startup and unavailable native controls..."
python3 - "$WORK_DIR/smoke-storage/config.json" <<'PYTHON_AUTH'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
config = json.loads(path.read_text())
config["webui"].update({"login": "smoke", "password": "disposable-test-password"})
path.write_text(json.dumps(config))
PYTHON_AUTH
launch_smoke_app
wait_for_smoke_status "Authentication required"
stop_smoke_app
test -f "$WORK_DIR/smoke-logs/daemon.log"

hdiutil detach "$MOUNT_DIR" >/dev/null
MOUNT_DIR=""

echo "Created and verified $DMG_PATH"
cat "$DMG_PATH.sha256"
