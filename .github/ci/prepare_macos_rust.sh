#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Prepare a Rust stable toolchain even when a self-hosted Mac has Homebrew
# cargo but no rustup proxies. Do not change the runner user's default channel.
set -euo pipefail

# The preceding macOS environment step exposes Homebrew. Also honor a
# custom Cargo home instead of falling through to the standalone cargo.
cargo_home_bin="${CARGO_HOME:-$HOME/.cargo}/bin"
if [[ -d "$cargo_home_bin" ]]; then
  export PATH="$cargo_home_bin:$PATH"
  printf '%s\n' "$cargo_home_bin" >> "$GITHUB_PATH"
fi

if ! command -v rustup >/dev/null 2>&1; then
  if ! brew_bin="$(command -v brew)"; then
    echo "::error::Install rustup or Homebrew for the self-hosted runner user." >&2
    exit 1
  fi
  # Homebrew rustup is keg-only when the standalone rust formula is present.
  # Use its explicit bin directory; never unlink or replace existing Cargo.
  prefix="$("$brew_bin" --prefix rustup 2>/dev/null || true)"
  if [[ -z "$prefix" || ! -x "$prefix/bin/rustup" ]]; then
    "$brew_bin" install rustup
    prefix="$("$brew_bin" --prefix rustup)"
  fi
  export PATH="$prefix/bin:$PATH"
  printf '%s\n' "$prefix/bin" >> "$GITHUB_PATH"
fi

if ! stable_cargo="$(rustup which --toolchain stable cargo 2>/dev/null)" ||
   [[ ! -x "$stable_cargo" ]] ||
   ! stable_fmt="$(rustup which --toolchain stable rustfmt 2>/dev/null)" ||
   [[ ! -x "$stable_fmt" ]]; then
  rustup toolchain install stable --profile minimal --component rustfmt
fi

rustup run stable cargo --version
rustup run stable cargo fmt --version
rust_version="$(rustup run stable rustc -vV)"
printf '%s\n' "$rust_version"
if [[ "$(uname -s)" == Darwin ]] && ! grep -qx 'host: aarch64-apple-darwin' <<< "$rust_version"; then
  echo "::error::Native aarch64-apple-darwin Rust stable toolchain required." >&2
  exit 1
fi

# Expose the actual stable toolchain, not the Homebrew standalone Cargo.
# This also covers packaging scripts that invoke bare cargo/rustc.
cargo_bin="$(rustup which --toolchain stable cargo)"
printf '%s\n' "$(dirname "$cargo_bin")" >> "$GITHUB_PATH"
printf 'RUSTUP_TOOLCHAIN=stable\n' >> "$GITHUB_ENV"
