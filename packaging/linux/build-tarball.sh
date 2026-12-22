#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
export LC_ALL=C
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
out="$root/dist"
if [[ ${1:-} == --output-dir && $# == 2 ]]; then
    out="$2"
elif [[ $# != 0 ]]; then
    echo "Usage: build-tarball.sh [--output-dir DIR]" >&2
    exit 2
fi
case "$(uname -s):$(uname -m)" in
    Linux:x86_64) arch=x86_64; machine='Advanced Micro Devices X86-64' ;;
    Linux:aarch64) arch=aarch64; machine=AArch64 ;;
    *) echo "A native Linux x86_64 or aarch64 build host is required." >&2; exit 1 ;;
esac
[[ "$(getconf GNU_LIBC_VERSION)" == "glibc 2.35" ]] || {
    echo "Build against the Ubuntu 22.04 (glibc 2.35) baseline." >&2
    exit 1
}
version="$(sed -nE 's/^version = "([^"]+)"/\1/p' "$root/rust/Cargo.toml")"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]] || exit 1
triple="$arch-unknown-linux-gnu"
target_dir="${CARGO_TARGET_DIR:-$root/rust/target}"
target_dir="$(realpath -m "$target_dir")"
# libssl-dev uses a multiarch library directory on Ubuntu. Supply both paths
# explicitly: openssl-sys otherwise returns early via pkg-config, which can
# select shared libraries before OPENSSL_STATIC is considered.
export OPENSSL_LIB_DIR="/usr/lib/$arch-linux-gnu" OPENSSL_INCLUDE_DIR=/usr/include
export OPENSSL_STATIC=1 OPENSSL_NO_VENDOR=1
if [[ ! -f "$OPENSSL_LIB_DIR/libssl.a" || ! -f "$OPENSSL_LIB_DIR/libcrypto.a" || ! -f "$OPENSSL_INCLUDE_DIR/openssl/ssl.h" ]]; then
    echo "The native libssl-dev static archives and headers are required." >&2
    exit 1
fi
cargo build --release --locked --target "$triple" --target-dir "$target_dir" \
    --manifest-path "$root/rust/Cargo.toml" --bin rustle-sync
bin="$target_dir/$triple/release/rustle-sync"
name="rustle-sync-$version-linux-$arch"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/$name"
install -m 0755 "$bin" "$work/$name/rustle-sync"
binary="$work/$name/rustle-sync"
strip --strip-unneeded "$binary"
file "$binary"
readelf -h "$binary" | grep -F "Machine:" | grep -F "$machine"
needed="$(readelf -d "$binary")"
links="$(ldd "$binary")"
printf '%s\n' "$needed" "$links"
if grep -Eq 'lib(ssl|crypto|sqlite3)\.so|not found' <<< "$needed"$'\n'"$links"; then
    echo "OpenSSL/SQLite must be bundled, and all dynamic libraries resolved." >&2
    exit 1
fi
# Reject a newer glibc symbol requirement, even if the runner label was correct.
glibc="$(readelf --version-info "$binary" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | cut -d_ -f2 | sort -Vu | tail -1)"
[[ -n "$glibc" && "$(printf '%s\n' "$glibc" 2.35 | sort -V | tail -1)" == 2.35 ]] || {
    echo "Unexpected glibc requirement: $glibc" >&2
    exit 1
}
[[ "$("$binary" --version)" == "rustle-sync $version" ]]
install -m 0644 "$root/LICENSE" "$work/$name/LICENSE"
install -m 0644 "$root/packaging/linux/README.md" "$work/$name/README.md"
install -m 0644 "$root/packaging/linux/rustle-sync.service" "$work/$name/rustle-sync.service"
# Preserve the distribution's OpenSSL license notice when statically linking its libssl-dev.
install -m 0644 /usr/share/doc/libssl-dev/copyright "$work/$name/OPENSSL-LICENSE"
install -m 0644 /usr/share/common-licenses/Apache-2.0 "$work/$name/APACHE-2.0"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
archive="$name.tar.gz"
tar --format=ustar --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner \
    -C "$work" -cf - "$name" | gzip -n > "$out/$archive"
(cd "$out"; sha256sum "$archive" > "$archive.sha256"; sha256sum -c "$archive.sha256")
tar -tzf "$out/$archive"
