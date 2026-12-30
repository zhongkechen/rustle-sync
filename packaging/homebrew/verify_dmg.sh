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
if ! [[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
    echo "Invalid version: $version" >&2
    exit 1
fi
if [[ "$(basename "$dmg")" != "rustle-sync-${version}-macos-arm64.dmg" ]]; then
    echo "Unexpected DMG filename: $(basename "$dmg")" >&2
    exit 1
fi
# The release builder signs the app, not necessarily the DMG container.
# The caller separately checks the published SHA-256 before mounting.
hdiutil verify "$dmg"

mount="$(mktemp -d)"
cleanup() {
    if [[ "${mounted:-0}" == 1 ]]; then
        local detached=0 attempt
        for attempt in 1 2 3 4 5; do
            if hdiutil detach "$mount" >&2; then
                detached=1
                break
            fi
            sleep 1
        done
        if [[ "$detached" == 0 ]]; then
            hdiutil detach "$mount" -force >&2 || return
        fi
    fi
    rmdir "$mount"
}
trap cleanup EXIT
hdiutil attach "$dmg" -readonly -nobrowse -mountpoint "$mount"
mounted=1
app="$mount/Rustle Sync.app"
plist="$app/Contents/Info.plist"
bundle_id="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$plist")"
if [[ "$bundle_id" != io.github.zhongkechen.rustle-sync ]]; then
    echo "Unexpected CFBundleIdentifier: $bundle_id" >&2
    exit 1
fi
bundle_version="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$plist")"
if [[ "$bundle_version" != "$version" ]]; then
    echo "Unexpected CFBundleShortVersionString: $bundle_version (expected $version)" >&2
    exit 1
fi
min_macos="$(/usr/libexec/PlistBuddy -c 'Print :LSMinimumSystemVersion' "$plist")"
if [[ "$min_macos" != 11.0 ]]; then
    echo "Unexpected LSMinimumSystemVersion: $min_macos" >&2
    exit 1
fi
if [[ "$(lipo -archs "$app/Contents/MacOS/RustleSync")" != arm64 ]]; then
    echo "RustleSync is not arm64" >&2
    exit 1
fi
if [[ "$(lipo -archs "$app/Contents/MacOS/rustle-sync")" != arm64 ]]; then
    echo "rustle-sync is not arm64" >&2
    exit 1
fi
if ! codesign --verify --deep --strict --verbose=2 "$app"; then
    echo "App code signature verification failed" >&2
    exit 1
fi
codesign --verify --strict --verbose=2 "$app/Contents/MacOS/RustleSync"
codesign --verify --strict --verbose=2 "$app/Contents/MacOS/rustle-sync"
# Exercise the verified downloaded executable before Homebrew adds quarantine.
cli_version="$("$app/Contents/MacOS/rustle-sync" --version)"
if [[ "$cli_version" != "rustle-sync $version" ]]; then
    echo "Unexpected CLI version output: $cli_version (expected rustle-sync $version)" >&2
    exit 1
fi
