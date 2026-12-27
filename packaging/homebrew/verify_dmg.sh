#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Only verified, notarized stable macOS artifacts may be used in the tap.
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
codesign --verify --strict --verbose=2 "$dmg"
xcrun stapler validate "$dmg"
spctl --assess --type open --context context:primary-signature --verbose=4 "$dmg"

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
[[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$plist")" == "$version" ]]
[[ "$(/usr/libexec/PlistBuddy -c 'Print :LSMinimumSystemVersion' "$plist")" == 11.0 ]]
[[ "$(lipo -archs "$app/Contents/MacOS/RustleSync")" == arm64 ]]
[[ "$(lipo -archs "$app/Contents/MacOS/rustle-sync")" == arm64 ]]
codesign --verify --deep --strict --verbose=2 "$app"
signature="$(codesign -dv --verbose=4 "$app" 2>&1)"
grep -q '^Authority=Developer ID Application:' <<<"$signature"
assessment="$(spctl --assess --type execute --verbose=4 "$app" 2>&1)"
echo "$assessment"
grep -q 'source=Notarized Developer ID' <<<"$assessment"
