#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Verify disk image integrity and app code seals, including ad-hoc signatures.
# Apple Developer ID and notarization are optional for the project tap.
set -euo pipefail
export LC_ALL=C

if [[ "$(uname -s)" != Darwin || "$(uname -m)" != arm64 || $# -ne 2 ]]; then
    echo "Usage on Apple Silicon macOS: verify_dmg.sh DMG VERSION" >&2
    exit 1
fi
dmg="$1"
version="$2"
[[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
[[ "$(basename "$dmg")" == "rustle-sync-${version}-macos-arm64.dmg" ]]
# The release builder signs the app, not necessarily the DMG container.
# The caller separately checks the published SHA-256 before mounting.
hdiutil verify "$dmg"

mount="$(mktemp -d)"
cleanup() {
    if [[ "${mounted:-0}" == 1 ]]; then
        hdiutil detach "$mount" >&2 || return
    fi
    rmdir "$mount"
}
trap cleanup EXIT
hdiutil attach "$dmg" -readonly -nobrowse -mountpoint "$mount"
mounted=1
app="$mount/Rustle Sync.app"
plist="$app/Contents/Info.plist"
[[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$plist")" == io.github.zhongkechen.rustle-sync ]]
actual_version="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$plist")"
if [[ "$actual_version" != "$version" ]]; then
    echo "Bundle version mismatch: expected $version, got $actual_version" >&2
    exit 1
fi
[[ "$(/usr/libexec/PlistBuddy -c 'Print :LSMinimumSystemVersion' "$plist")" == 11.0 ]]
[[ "$(lipo -archs "$app/Contents/MacOS/RustleSync")" == arm64 ]]
[[ "$(lipo -archs "$app/Contents/MacOS/rustle-sync")" == arm64 ]]
if ! codesign --verify --deep --strict --verbose=2 "$app"; then
    echo "App code signature verification failed" >&2
    exit 1
fi
codesign --verify --strict --verbose=2 "$app/Contents/MacOS/RustleSync"
codesign --verify --strict --verbose=2 "$app/Contents/MacOS/rustle-sync"
# Exercise the verified downloaded executable before Homebrew adds quarantine.
actual_cli_version="$("$app/Contents/MacOS/rustle-sync" --version)"
if [[ "$actual_cli_version" != "rustle-sync $version" ]]; then
    echo "CLI version mismatch: expected rustle-sync $version, got $actual_cli_version" >&2
    exit 1
fi
