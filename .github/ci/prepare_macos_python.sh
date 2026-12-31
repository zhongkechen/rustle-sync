#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# The hosted Python install assumes /Users/runner/hostedtoolcache. On a
# self-hosted Mac use an existing Python 3.13 or Homebrew, without sudo.
set -euo pipefail

case "${RUNNER_ENVIRONMENT:?Missing runner environment}" in
  github-hosted)
    python_bin="$(command -v python)"
    ;;
  self-hosted)
    # launchd services may not inherit an interactive Homebrew/rustup PATH.
    for dir in /opt/homebrew/bin /opt/homebrew/sbin "$HOME/.cargo/bin"; do
      if [[ -d "$dir" ]]; then
        export PATH="$dir:$PATH"
        printf '%s\n' "$dir" >> "$GITHUB_PATH"
      fi
    done
    if python_bin="$(command -v python3.13)"; then
      :
    elif brew_bin="$(command -v brew)"; then
      prefix="$("$brew_bin" --prefix python@3.13 2>/dev/null || true)"
      python_bin="$prefix/bin/python3.13"
      if [[ -z "$prefix" || ! -x "$python_bin" ]]; then
        "$brew_bin" install python@3.13
        prefix="$("$brew_bin" --prefix python@3.13)"
        python_bin="$prefix/bin/python3.13"
      fi
    else
      echo "::error::Install Python 3.13 or Homebrew for the self-hosted runner user." >&2
      exit 1
    fi
    ;;
  *)
    echo "::error::Unknown runner environment." >&2
    exit 1
    ;;
esac

# Never silently run compatibility tests under an unrequested Python version.
"$python_bin" -c 'import platform, sys
if sys.version_info[:2] != (3, 13):
    raise SystemExit("Python 3.13 required, found " + sys.version)
if sys.platform == "darwin" and platform.machine() != "arm64":
    raise SystemExit("Native arm64 Python required on macOS")'
venv="${RUNNER_TEMP:?Missing runner temporary directory}/rustle-test"
"$python_bin" -m venv "$venv"
"$venv/bin/python" --version
"$venv/bin/python" -m pip --version
printf '%s/bin\n' "$venv" >> "$GITHUB_PATH"
