#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Run in a clean Ubuntu 22.04 minimal container; no curl, compiler or libssl needed.
set -euo pipefail
export LC_ALL=C
[[ $# == 2 ]] || { echo "Usage: smoke-tarball.sh TAR.GZ VERSION" >&2; exit 2; }
archive="$(realpath "$1")"
version="$2"
case "$(uname -m)" in x86_64|aarch64) arch="$(uname -m)" ;; *) exit 1 ;; esac
name="rustle-sync-$version-linux-$arch"
[[ "$(basename "$archive")" == "$name.tar.gz" ]]
(cd "$(dirname "$archive")"; sha256sum -c "$name.tar.gz.sha256")
for tool in rustc cargo gcc clang cc; do
    if command -v "$tool" >/dev/null; then echo "Unexpected build tool: $tool" >&2; exit 1; fi
done
if dpkg-query -W -f='${db:Status-Status}' libssl3 2>/dev/null | grep -qx installed; then
    echo "Smoke image must not have libssl3" >&2; exit 1
fi
work="$(mktemp -d)"
daemon="" hub=""
cleanup() {
    for pid in "$daemon" "$hub"; do
        if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    done
    rm -rf "$work"
}
trap cleanup EXIT
tar -xzf "$archive" -C "$work"
binary="$work/$name/rustle-sync"
[[ "$("$binary" --version)" == "rustle-sync $version" ]]
"$binary" --help >/dev/null
links="$(ldd "$binary")"
printf '%s\n' "$links"
if grep -Eq 'lib(ssl|crypto|sqlite3)\.so|not found' <<< "$links"; then
    echo "Unexpected runtime dependency." >&2; exit 1
fi
cd "$work"
export HOME="$work/home"
mkdir "$HOME"
"$binary" serve --storage "$work/state" --listen 127.0.0.1:36481 --http 127.0.0.1:8888 > daemon.log 2>&1 &
daemon=$!
"$binary" hub --no-tracker --no-relay --conf 127.0.0.1:8080 > hub.log 2>&1 &
hub=$!
http_check() {
    local port="$1" path="$2" expected="$3"
    for ((attempt=0; attempt<30; attempt++)); do
        if timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/"$1"; printf "GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n" "$2" >&3; cat <&3' _ "$port" "$path" >response 2>/dev/null &&
            grep -qE '^HTTP/1\.[01] 200 ' response && grep -qi "$expected" response; then
            return 0
        fi
        sleep 1
    done
    echo "Smoke check failed: $path" >&2
    cat daemon.log hub.log >&2
    return 1
}
http_check 8888 /gui/ '<html'
http_check 8888 /api/v2/client 'application/json'
test -s "$work/state/rustle-sync.sqlite3"
http_check 8080 /link '<html'
kill -0 "$daemon" "$hub"
echo "Verified $name standalone runtime."
