# Homebrew packaging templates

This directory holds draft Homebrew definitions for distributing Rustle Sync
through a dedicated tap repository (tracking issues #93 and #94):

- `Casks/rustle-sync.rb`: Apple Silicon (`arm64`-only) desktop app Cask bundling
  `Rustle Sync.app` and exposing the `rustle-sync` CLI binary.
- `Formula/rustle-sync.rb`: Source-build CLI Formula with a `brew services`
  definition (`launchd` on macOS, foreground daemon service elsewhere).

## Updating for a release

1. Update `version` in both files to match `rust/Cargo.toml`.
2. Replace the Cask `sha256` with the digest from
   `rustle-sync-<version>-macos-arm64.dmg.sha256` on the GitHub Release.
3. Replace the Formula `sha256` with the SHA-256 of the tagged source tarball:
   ```sh
   curl -fsSL https://github.com/zhongkechen/rustle-sync/archive/refs/tags/v<version>.tar.gz | shasum -a 256
   ```
4. Copy the files into your `homebrew-tap` repository and verify with:
   ```sh
   brew audit --cask rustle-sync
   brew audit --formula rustle-sync
   ```
