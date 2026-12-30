#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Real Apple Silicon disk images and code signatures; no developer credentials.
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
version=0.6.0

# Never mutate/re-sign or overwrite a previous fixture. In particular, generate
# the bundle version before signing, independent of the embedded CLI version.
make_fixture() {
    local name="$1" bundle_version="$2" cli_version="$3"
    local fixture="$root/$name" stage="$root/$name/stage"
    local app="$stage/Rustle Sync.app"
    mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
    cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>io.github.zhongkechen.rustle-sync</string>
<key>CFBundleExecutable</key><string>RustleSync</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$bundle_version</string>
<key>CFBundleVersion</key><string>$bundle_version</string>
<key>LSMinimumSystemVersion</key><string>11.0</string>
</dict></plist>
PLIST
    printf '#include <stdio.h>\nint main(void) { puts("rustle-sync %s"); return 0; }\n' "$cli_version" > "$fixture/main.c"
    clang -arch arm64 -mmacosx-version-min=11.0 "$fixture/main.c" -o "$app/Contents/MacOS/RustleSync"
    cp "$app/Contents/MacOS/RustleSync" "$app/Contents/MacOS/rustle-sync"
    printf 'original resource\n' > "$app/Contents/Resources/test.txt"
    codesign --force --sign - "$app/Contents/MacOS/rustle-sync"
    codesign --force --sign - "$app"
    [[ "$(plutil -extract CFBundleShortVersionString raw -o - "$app/Contents/Info.plist")" == "$bundle_version" ]]
    if [[ "$name" == tampered ]]; then
        printf 'tampered resource\n' > "$app/Contents/Resources/test.txt"
    fi
    hdiutil create -srcfolder "$stage" -format UDZO "$fixture/rustle-sync-$version-macos-arm64.dmg"
}

# Inspect the exact mounted image independently of the verifier, using plutil
# rather than PlistBuddy. The test must not pass if its negative fixture is
# accidentally malformed or contains the wrong version.
assert_fixture() (
    set -euo pipefail
    local_dmg="$1"
    expected_bundle="$2"
    expected_cli="$3"
    mount="$(mktemp -d)"
    mounted=0
    trap 'if [[ "$mounted" == 1 ]]; then detached=0; for _ in 1 2 3 4 5; do if hdiutil detach "$mount" >&2; then detached=1; break; fi; sleep 1; done; if [[ "$detached" == 0 ]]; then hdiutil detach "$mount" -force >&2; fi; fi; rmdir "$mount"' EXIT
    hdiutil attach "$local_dmg" -readonly -nobrowse -mountpoint "$mount"
    mounted=1
    app="$mount/Rustle Sync.app"
    actual_bundle="$(plutil -extract CFBundleShortVersionString raw -o - "$app/Contents/Info.plist")"
    actual_cli="$("$app/Contents/MacOS/rustle-sync" --version)"
    printf 'Fixture %s: mounted bundle=%s, CLI=%s\n' "$local_dmg" "$actual_bundle" "$actual_cli"
    [[ "$actual_bundle" == "$expected_bundle" ]]
    [[ "$actual_cli" == "rustle-sync $expected_cli" ]]
    # Verify the seal for the version-negative fixtures independently to ensure
    # a rejection cannot be attributed to an invalid code signature.
    if [[ "$expected_bundle" != "$version" || "$expected_cli" != "$version" ]]; then
        codesign --verify --deep --strict "$app"
    fi
)

expect_rejection() {
    local dmg="$1" expected="$2" log="$root/rejection.log"
    if bash "$script_dir/verify_dmg.sh" "$dmg" "$version" > "$log" 2>&1; then
        cat "$log"
        echo "Accepted invalid fixture: $dmg" >&2
        exit 1
    fi
    cat "$log"
    grep -Fq "$expected" "$log"
}

make_fixture valid "$version" "$version"
dmg="$root/valid/rustle-sync-$version-macos-arm64.dmg"
assert_fixture "$dmg" "$version" "$version"
bash "$script_dir/verify_dmg.sh" "$dmg" "$version"

make_fixture tampered "$version" "$version"
dmg="$root/tampered/rustle-sync-$version-macos-arm64.dmg"
expect_rejection "$dmg" "App code signature verification failed"

make_fixture wrong-bundle 0.6.1 "$version"
dmg="$root/wrong-bundle/rustle-sync-$version-macos-arm64.dmg"
assert_fixture "$dmg" 0.6.1 "$version"
expect_rejection "$dmg" "Unexpected CFBundleShortVersionString: 0.6.1 (expected 0.6.0)"

make_fixture wrong-cli "$version" 0.6.1
dmg="$root/wrong-cli/rustle-sync-$version-macos-arm64.dmg"
assert_fixture "$dmg" "$version" 0.6.1
expect_rejection "$dmg" "Unexpected CLI version output: rustle-sync 0.6.1 (expected rustle-sync 0.6.0)"
