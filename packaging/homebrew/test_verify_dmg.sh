#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Real Apple Silicon disk images and code signatures; no developer credentials.
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
version=0.6.0
stage="$root/stage"
app="$stage/Rustle Sync.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>io.github.zhongkechen.rustle-sync</string>
<key>CFBundleExecutable</key><string>RustleSync</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>0.6.0</string>
<key>CFBundleVersion</key><string>0.6.0</string>
<key>LSMinimumSystemVersion</key><string>11.0</string>
</dict></plist>
PLIST
printf '#include <stdio.h>\nint main(void) { puts("rustle-sync 0.6.0"); return 0; }\n' > "$root/main.c"
clang -arch arm64 -mmacosx-version-min=11.0 "$root/main.c" -o "$app/Contents/MacOS/RustleSync"
cp "$app/Contents/MacOS/RustleSync" "$app/Contents/MacOS/rustle-sync"
printf 'original resource\n' > "$app/Contents/Resources/test.txt"
codesign --force --sign - "$app/Contents/MacOS/rustle-sync"
codesign --force --sign - "$app"
dmg="$root/rustle-sync-$version-macos-arm64.dmg"
make_dmg() {
    hdiutil create -ov -srcfolder "$stage" -format UDZO "$dmg"
}
make_dmg
# The image is unsigned, the app is ad-hoc signed. This failed with the old gate.
bash "$script_dir/verify_dmg.sh" "$dmg" "$version"
# A valid DMG with a damaged app seal must still be refused.
printf 'tampered resource\n' > "$app/Contents/Resources/test.txt"
make_dmg
if bash "$script_dir/verify_dmg.sh" "$dmg" "$version"; then
    echo "Accepted a tampered app" >&2
    exit 1
fi
# A correctly signed bundle with the wrong version must also be refused.
/usr/libexec/PlistBuddy -c 'Set :CFBundleShortVersionString 0.6.1' "$app/Contents/Info.plist"
codesign --force --sign - "$app"
make_dmg
if bash "$script_dir/verify_dmg.sh" "$dmg" "$version"; then
    echo "Accepted the wrong app version" >&2
    exit 1
fi
