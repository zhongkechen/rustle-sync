# Homebrew distribution (maintainer guide)

English | [简体中文](README.zh-CN.md)

The [project tap](https://github.com/zhongkechen/homebrew-tap) exists.
Installation requires a reviewed tap update with both package definitions
(#93 and #94). Only a **published stable**
`vX.Y.Z` release is eligible; alpha, beta and RC builds remain available via
the direct channels in the [README](../../README.md#installation). The project
tap accepts the existing ad-hoc signed app; Developer ID signing and Apple
notarization (#85) are optional, not prerequisites for either package.
This is not the official Homebrew cask tap. Do not disable Gatekeeper, remove
quarantine attributes automatically, or use an unchecked DMG. An ad-hoc
signature provides integrity, not proof of developer identity.

The two `.rb.in` files are templates, **not installable Homebrew definitions**.
The prepared tap includes:

- `Casks/rustle-sync.rb`: Apple Silicon app, macOS 11.0 or later. Quits the
  app on upgrade/uninstall. It does not add a CLI symlink or remove user
  state, so the formula can coexist.
- `Formula/rustle-sync-cli.rb`: source-built Rust CLI for Apple Silicon macOS
  and Linux. Installs `rustle-sync`; builds with Cargo's locked dependencies
  and the brewed OpenSSL. The service is opt-in and uses an independent volume.

## Prepare and propose an update

After attaching the final DMG and checksum for a stable version,
the [Release workflow](../../.github/workflows/release.yml) prepares and
verifies a tap update artifact, then proposes a tap update PR automatically
once both platform checks pass. It refuses missing or incomplete assets,
prereleases, incorrect SHA-256 checksums, source/tag/lock mismatches, missing
bundled resources, invalid app code signatures or failed tests.
The source SHA-256 is computed independently from the versioned GitHub tag
archive, not reused from the DMG. The source archive must remain unchanged for
the pinned tag. It checks the DMG image integrity, app code seals (ad-hoc or
Developer ID), bundle identifier, version, architecture, minimum OS and
bundled CLI version on a macOS runner, and runs style and online audits plus
formula build/test on macOS and Linux. The cask audit excludes only the
official tap's Gatekeeper signing audit (`--except=signing`); app code signature
verification remains mandatory.

Stable releases use an isolated self-hosted Apple Silicon Mac with Homebrew
and GitHub CLI for macOS verification; Linux verification and tap PR proposal
use GitHub-hosted Ubuntu runners. The release Mac must have no
Rustle Sync installation, service files, configuration, data or existing
`rustle-ci/packaging` tap. The job reserves the prefix before installing
anything from the tap and removes its fixture afterward. After interruption
or cleanup failure, inspect the installation and `$(brew --prefix)/var/.rustle-sync-release`
lock before reusing that Mac.

The workflow checks that the formula
starts with fresh state and a default configuration. It uses an authenticated
loopback endpoint and a temporary share with discovery disabled. With a
per-user launchd or systemd manager it checks for unwanted service registration,
starts the service, requires a new PID on restart and checks that stop removes
the registration and closes the listener. Without a user manager the job warns
and runs the installed daemon directly. In that case `brew services` still
needs manual verification.

Both paths uninstall and rebuild the formula and verify the linked CLI version,
peer identity, edited configuration, share registration and file contents.
On macOS the cask stays installed during this check. The job verifies the app
signature, bundle version and both executables on install and reinstall, then
checks the standalone CLI after each removal. It leaves Gatekeeper settings
intact and never launches quarantined code.

No tap content is changed during the macOS or Linux verification jobs.

Configure the `homebrew-tap` environment in this repository (optionally with a
required reviewer for maintainer approval before opening the tap PR). Keep the
fine-grained `HOMEBREW_TAP_TOKEN` secret restricted to this one tap, with
contents and pull-request write permissions. Only the Ubuntu `homebrew-propose`
job in [Release](../../.github/workflows/release.yml) uses it, after both
platform verification jobs succeed.

When `homebrew-propose` runs for a published stable release, it opens a
version-named branch PR on the existing tap, refusing downgrades, unrecognized
versions and changes to already pinned version files. It never creates the
tap, replaces an existing branch by force or merges any PR. If a transient
error interrupted a run, re-run failed jobs in the Release workflow; if a
branch was already pushed but PR creation failed, inspect it before retrying.
Without the tap credential, or if post-tag template fixes are needed without
cutting a new release, download the verified artifact or run the local checks
below and submit the two definitions as a conventional tap PR.

For local validation of downloaded files, with a new output directory:

```sh
python3 packaging/homebrew/prepare_tap.py --tag vX.Y.Z \
  --release-json /path/to/downloads/release.json \
  --downloads /path/to/downloads --output /path/to/new-output
bash packaging/homebrew/verify_dmg.sh /path/to/downloads/rustle-sync-X.Y.Z-macos-arm64.dmg X.Y.Z
python3 -m unittest discover -s packaging/homebrew -p 'test_*.py'
```

The first command requires the GitHub release JSON from
`gh api repos/zhongkechen/rustle-sync/releases/tags/vX.Y.Z`, the exact DMG and
its published checksum, and the canonical tag source archive named
`vX.Y.Z.tar.gz`. The Python checks alone do not establish trust in the DMG;
the second command requires Apple Silicon macOS. Replace the example version
with an actual published stable release.

## Remaining acceptance on real platforms

Once the tap contains an eligible stable release, test
using a fresh account and disposable state, with ordinary macOS security
protections enabled:

- Verify `brew style` and `brew audit --cask --online --except=signing`; install
  the cask using its fully qualified name on Apple Silicon, launch the menu
  bar app, and verify the bundled daemon and Web UI. Reject unsupported
  architectures. If Gatekeeper blocks first launch, confirm the source and
  published checksum, then use the per-app **Open Anyway** option in Privacy
  & Security only if you trust the release. Never disable Gatekeeper globally.
  See [Apple's guidance](https://support.apple.com/en-us/102445).
- Verify `brew audit --formula --online` and `brew test` on Linux and Apple
  Silicon macOS. Confirm installation alone does not start the service.
  Exercise start, stop and restart with launchd/systemd, respectively.
- Use two eligible releases to check upgrades, recorded identity and
  disposable synced-file retention. Quit the app, turn off Launch at Login
  before permanent uninstall, stop the independent service, uninstall and
  reinstall both packages. Verify that the app-managed daemon is stopped,
  identity and synced files persist, and either package remains usable after
  the other is removed. Do not run these tests against real user volumes.
- [Homebrew's project tap guide](https://docs.brew.sh/How-to-Create-and-Maintain-a-Tap)
  and [formula](https://docs.brew.sh/Formula-Cookbook) /
  [cask](https://docs.brew.sh/Cask-Cookbook) rules are the references for
  maintaining the separately reviewed tap.

These platform and release-lifecycle checks remain required before declaring
#93 and #94 complete. Do not point a stable package at the current prerelease.
