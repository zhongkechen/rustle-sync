# Local development and testing

English | [简体中文](development.zh-CN.md)

## Set up a checkout

From the repository root, create a virtual environment and install the Python CLI in editable mode. Run the last command when testing Rust.

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -e ./python
cargo build --locked --manifest-path rust/Cargo.toml
```

Maintain shared packaging inputs under [`resources/`](../resources/): Web UI files in [`assets/`](../resources/assets/) and the canonical SQLite schema in [`sql/`](../resources/sql/). Python and Rust link to these inputs from their source trees and bundle them in their distributions. Container builds copy the inputs directly from this directory. For development on Windows, clone with Git symlink support enabled.

| Area | Source |
| --- | --- |
| Manifests, downloads, and resuming transfers | [manifest.py](../python/rustle_sync/manifest.py), [download.py](../python/rustle_sync/download.py), [resume.py](../python/rustle_sync/resume.py) |
| Publishing, writing files, and local filtering | [publish.py](../python/rustle_sync/publish.py), [filesystem.py](../python/rustle_sync/filesystem.py), [ignore.py](../python/rustle_sync/ignore.py) |
| Daemon, management API, and web interface | [daemon.py](../python/rustle_sync/daemon.py), [http_api.py](../python/rustle_sync/http_api.py), [webui.py](../python/rustle_sync/webui.py) |
| Local state and indexes | [store.py](../python/rustle_sync/store.py), [index.py](../python/rustle_sync/index.py), [sqlite_store.rs](../rust/src/daemon/sqlite_store.rs) |

## Run implementation tests

Run the Python and Rust suites from the repository root.

```sh
python3 -m unittest discover -s python/tests -v
cargo test --locked --manifest-path rust/Cargo.toml
```

The Python tests don't require a third-party sync client. Check the results for platform-specific tests that were skipped.

The [ADR 0005 grant-cutoff vectors](../resources/vectors/adr0005-cutoff.json) check both implementations against the same authenticated-history inputs. A match admits historical evidence only; missing or over-budget history defers the decision. These component tests do not exercise credentials, authorization on a live connection, or file installation. The [ACL history vectors](../resources/vectors/adr0005-acl.json) check that signed revision gaps defer, replays do not roll back, and forks require an explicit resolution. This tests classification of authenticated inputs, not signature verification or applying ACL changes. The [invitation vectors](../resources/vectors/adr0005-invitation.json) check decisions after authentication, including first reservation, bound retries and terminal denial. They do not prove atomic persistence or network authentication. The future advanced-to-advanced-pq transition stays within storage v1; neither it nor importing stopped Resilio data is exercised by these vectors.

## End-to-end tests

Run commands from the repository root on Linux with Python 3.10 or later.
The [profile runner](../e2e/run.py) uses the Python standard library. Install
the CLIs under test first. The dashboard and link workflows also need
Chromium and Node.js.

| Goal | Entry point |
| --- | --- |
| Run a single installed CLI against itself | [Unittest discovery](#discover-tests) |
| Compare builds or implementations over the network | [Profile runner](#select-a-profile) |
| Drive a client with a different management API | [External adapters](#external-adapters) |
| Check two daemons taking turns on one volume | [Local storage checks](#verify-local-storage) |

### Discover tests

The first command runs the catalog and workflow tests, including dashboard,
management, discovery, transport, file sync, recovery and links. The next
two select one case and run the harness unit tests respectively.

```sh
python3 -m unittest discover -s e2e -v
python3 -m unittest discover -s e2e -k test_def_read_only_peer_creates -v
python3 -m unittest discover -s e2e/tests -v
```

The default executable is `rustle-sync` on `PATH`. Set
`RUSTLE_SYNC_E2E_COMMAND` to choose another installed CLI. Keep protocol
fixtures and Python-specific fault injection in [python/tests](../python/tests/).

### Select a profile

Profiles are cumulative coverage tiers independent of Python or client
versions. `--version` is an alias for `--profile`.

| Profile | Coverage added at this tier |
| --- | --- |
| `v2` | Standard A/B and encrypted D/E/F families. Online pairs use A/A, A/B, D/D and D/E. |
| `v3` | SHA-256 standard shares (G/G and G/H) and advanced membership |
| `rustle` or `all` (default) | Management, default shares, filesystem, offline ciphertext replicas, IPv4 LAN discovery, selective placeholders and link/Hub contracts |

List case names before filtering. The example runs the Rust target with
the Python peer installed during [setup](#set-up-a-checkout). Swap the
commands to exercise the reverse pairing. Use the same executable twice
for a smoke test, or pair different builds to check for regressions.

```sh
python3 e2e/run.py --profile all --list
py="$PWD/.venv/bin/rustle-sync"
rs="$PWD/rust/target/debug/rustle-sync"
python3 e2e/run.py --profile v2 --case def-read-only-peer-creates --target "$rs" --peer "$py"
python3 e2e/run.py --profile v3 --target "$py" --peer "$rs"
python3 e2e/run.py --profile all --target "$rs" --peer "$py"
```

Use the names printed by `--list` for repeatable `--case` shell patterns.
Quote wildcards, for example `--case 'advanced-*'`. The runner fails on
unmatched patterns, failed tests or skipped selections. `--timeout` sets
the wait per readiness or transfer check. `--quiet-time` controls how long
to watch for an unwanted transfer.

The built-in driver expects the public `serve` flags and REST endpoints
for readiness, creating and joining folders, and configuring known peers.
Use absolute paths because child processes run in temporary directories.
Command prefixes can contain multiple arguments and run without a shell.
Only run trusted clients and adapters.

### What a profile verifies

Standard cases run two real daemons over loopback with separate state,
folders and ports. Each side creates the share in turn while target and
peer identities stay fixed. Read-write tests check nested multi-piece files
by SHA-256, reverse writes, replacement, catch-up after restart and deletion.
Read-only tests check exact receipt with B, H or E keys. Advanced tests also
check that read-only members cannot publish changes.

The built-in CLI runs include daemon workflows for the selected tier.
The Rustle contracts exercise the installed CLI, HTTP API and filesystem
without importing client code. CI also runs them against the installed wheel.

- **Management** checks API key rejection and acceptance, registration,
  unlinking without local deletion, and persistence of identity, pause
  state and known peers.
- **Local files** checks `.sync/IgnoreList` and compares `.sync/Archive`
  bytes with the HTTP listing before and after restart. It restores a
  version and checks that it syncs back to the helper peer.
- **Selective sync** checks opt-in `.rsls` placeholders, recreation after
  restart, downloads, eviction without peer deletion, remote deletion,
  name collisions and cleanup.
- **Link hosting** starts a separate Hub, verifies its nested path,
  assets, landing page and fragment privacy, and checks complete URLs
  from JSON and the CLI. It joins a hosted read-only share and receives
  a one-time file over P2P after the Hub stops.

Check the actual transport used when testing discovery, relays or recovery.
Loopback coverage alone cannot establish WAN, NAT or third-party compatibility.

### External adapters

For `v2` or `v3`, replace either CLI option with
`--target-adapter "python3 /absolute/path/adapter.py"` or
`--peer-adapter /absolute/path/adapter`. External endpoints run portable
catalog cases. The full Rustle profile requires built-in endpoints for
its local contracts. Adapters must preserve wire and share semantics even
when the management APIs differ.

Each action starts a fresh process with the action name as its first
argument. Daemon state persists across calls. Every action receives
`host`, `peer_port`, `http_port`, `state_dir` and `share_dir`. For `start`,
pass the JSON object as a single additional argument. All other actions
receive JSON on stdin and return JSON on stdout unless specified below.

| Action | Extra input | Result |
| --- | --- | --- |
| `start` | — | Run in the foreground, preferably with `exec`. Bind the assigned loopback ports, use the disposable directories, disable external discovery, allow direct TCP and stop on SIGTERM. Restart with the same ports and directories. |
| `ready` | — | Exit 0 when both listeners are ready, 1 while waiting, or another nonzero status on error. |
| `create` | `share_format` (`ab`, `def` or `gh`) | Create in `share_dir`. Return `{"id":"local-folder-id","key":"read-write-key","read_key":"read-only-key"}`. Only read-only cases require `read_key`. |
| `join` | `share_format`, `key` | Join in `share_dir` with the supplied key. Return `{"id":"local-folder-id"}`. |
| `connect` | Local `id`, `peer_host`, `remote_port` | Persist the address for this share and return `{}`. |

Use disposable identities and generated keys. Pass keys and invitation
inputs only through stdin. Keep them out of arguments and logs. The runner
suppresses adapter responses, but daemon logs may contain test details.
Use `--logs /private/directory` when debugging. Keep private adapters and
their invocations outside the repository.

#### Advanced membership actions

The same adapter handles both roles in `v3`. Use synthetic invitations
over loopback without external discovery or an invitation service.
The built-in Rustle profile runs the same lifecycle. Each endpoint acts
as owner in turn. Roles stay fixed across restart so the suite can verify
read-only access and revocation after reopening.

| Action | Extra input | JSON result |
| --- | --- | --- |
| `advanced_create` | — | `{"id":"local share ID"}` |
| `advanced_invite` | `id`, `role: "read"`, `require_approval: true` | `{"invite":"opaque invitation"}` |
| `advanced_join` | `invite`, `peer_host`, `remote_port` | `{"id":"local share ID"}`. Enroll only, leaving approval to the owner. |
| `advanced_pending` | Owner share `id` | `{"requests":[{"id":"opaque request ID"}]}` |
| `advanced_state` | Member share `id` | Return an object such as `{"role":"read"}`. Valid roles are `pending`, `read`, `write` and `revoked`. A timeout or zero peers cannot establish revocation. |
| `advanced_set_member` | Owner share `id`, `member` (request or member ID), `action` (`approve`, `role`, `revoke`), plus `role` for approval or role changes | Approval returns `{"member":"opaque approved member ID"}`. Other actions may return `{}`. |

### Reuse the catalog

[profiles.py](../e2e/profiles.py) assigns a tier to each portable case in
`CATALOG`. Pass `profiles.select_cases(profile)` to
[`suites.build_suite`](../e2e/suites.py) and run the result with
`unittest.TextTestRunner`. Use `creators=("peer",)` in `select_cases`
to restrict standard creation without changing advanced ownership coverage.
Supply `open_sync` and `open_membership` as needed. Each takes a case and
returns a context manager yielding `SyncPair(target, peer)`. Supply
`run_contract(case)` for local contracts. Keep launch options, credentials,
fixtures and diagnostics in [adapters](../e2e/client_adapters.py) and
reuse the [scenario assertions](../e2e/sync_scenarios.py).

## Verify local storage

Use [ADR 0001](adr/0001-local-storage-format.md) to check the v1 draft.
The scripts below inspect the current unencrypted development layout.
Keep deployments on separate volumes until the specific Python and Rust
builds pass the [handoff checklist](#handoff-checklist) in both directions.

> **Data loss risk.** [Issue #9](https://github.com/zhongkechen/rustle-sync/issues/9)
> documents a case where reconnecting a writable share to an empty directory
> propagated deletions to another device. Use disposable data and isolate
> both the volume under test and its peer.

### Run the storage checks

Run these scripts separately from `--profile all`. Use the virtual environment
from setup so the scripts can import `rustle_sync`. The fixture test also
invokes Cargo.

```sh
py="$PWD/.venv/bin/rustle-sync"
rs="$PWD/rust/target/debug/rustle-sync"
python3 e2e/python_state_db.py
python3 e2e/state_files.py --python "$py" --rust "$rs"
python3 e2e/state_handoff.py --python "$py" --rust "$rs"
python3 e2e/state_feature_handoff.py --python "$py" --rust "$rs"
```

| Script | What it checks |
| --- | --- |
| [python_state_db.py](../e2e/python_state_db.py) | SQLite records and private key encoding across Python and Rust |
| [state_files.py](../e2e/state_files.py) | Each writer independently, with read-only SQLite checks of byte paths, tombstones, archive fingerprints and verified piece payloads |
| [state_handoff.py](../e2e/state_handoff.py) | Both round trips for standard shares, lock contention, identity, pause state, delete and recreate, archive listings and interrupted downloads |
| [state_feature_handoff.py](../e2e/state_feature_handoff.py) | Both directions for F replicas, device linking, jobs, advanced permissions and diagnostics. Repeat `--feature` to select `F`, `master`, `jobs`, `advanced` or `diagnostics`. |

### Handoff checklist

1. Record both build revisions, the OS, filesystem and share types. Check
   each writer independently before testing a handoff.
2. Start each sequence with a fresh volume. Run Python → Rust → Python
   and Rust → Python → Rust. Stop the current daemon before each switch.
   Keep the storage directory, mounted share paths and peer addresses stable.
3. Read and write at each step. Compare persisted records, API results
   and actual file contents. Keep a separate peer online when checking
   what changes propagate.

Record the result of each applicable check and any gaps in coverage.
The automated scripts cover only part of this checklist.

- [ ] The device and DHT IDs, local registrations, settings, pause state,
      known hosts and diagnostic history survive each switch.
- [ ] A second daemon refuses an occupied volume. Legacy, unknown and
      future formats are rejected without rewriting state.
- [ ] Signed entries and tombstones survive reopening. A real deletion
      and recreation propagate to the peer. Disconnecting or remounting
      a folder never publishes a spurious deletion.
- [ ] Selective downloads, exclusions and placeholder cleanup work across
      switches. Evicting a local copy leaves the peer's file intact.
- [ ] Both implementations can list and restore archived versions and
      preserve their IDs, bytes, modes and retention behavior.
- [ ] Interrupt a multi-piece transfer. Confirm verified progress while
      the sender is offline, then check reused pieces and final bytes.
- [ ] Advanced identity, owner approvals, pending requests, denials,
      role changes and revocations survive restarts. Disconnected shares
      stay disconnected.
- [ ] Linked-device identity, advertisements and removals persist.
      One-time jobs resume without duplicate delivery.
- [ ] A ciphertext-only replica can serve the original encrypted bytes
      while the owner is offline.
- [ ] After a Resilio Sync import, the other implementation can open the
      new volume first and preserve its device ID.

For each failure, record the switch direction, first divergent step,
expected and observed result, and a minimal reproduction with synthetic
data. Keep keys, complete links and real state databases out of reports.

### Local protection checks

These are acceptance requirements for the v1 draft. The current scripts
do not exercise them. Repeat both handoff sequences with synthetic data.

- [ ] Open the same protected volume from both daemons, including unattended
      startup. Inspect raw storage, journals, temporary files, caches,
      archives, backups and logs for known plaintext markers and test keys.
- [ ] Reject missing or wrong keys, swapped headers, corrupted pages,
      reordered or truncated chunks and unknown suites. Preserve the source
      and existing output. Never open a plaintext development copy as protected.
- [ ] Interrupt key rotation and snapshot commit separately.
      Verify recovery of the last complete state and reuse of verified pieces.
      Restore a backup with the offline recovery key on a fresh host.
- [ ] Reject a job with a missing field, the wrong direction or state 13.
      Verify the database, registrations and staged files remain unchanged.
      Interrupt delivery before and after the first file's receipt. Finish
      on the other daemon without duplicate files or lost local edits.
- [ ] Round-trip selections and exclusions containing UTF-8, raw byte `ff`
      and literal text `ff`. Compare path bytes and actual download choices.
- [ ] Interrupt publication of a recovery generation before and after the
      selector switch, including same-name updates, deletions and full disk.
      Recover exactly one complete generation. Include a volume with both
      F and advanced registrations and test D and E separately.
- [ ] Stop all daemons. Restore a complete ciphertext replica with a read
      key and no volume credential. With only the replica key or its volume
      credential, verify that recovery produces no plaintext.
- [ ] Replay the [ADR 0004 history](adr/0004-snapshot-replay-and-rollback-protection.md#shared-decision-vectors)
      after a handoff. An old deletion must leave a recreated file intact.
      Retain both concurrent heads until a signed merge covers them.
      Run the interrupted installation vector with a locally recreated file.
      Check the applied ID, per-path progress and published inventory.
- [ ] Restore an older volume with a newer independent checkpoint. Block live
      changes until reconciliation. Interrupt the checkpoint update and file
      installation separately, then resume with the other daemon. A historical
      export must leave the live checkpoint and files untouched.

## Publish to PyPI

Before the first upload, add a [PyPI pending Trusted Publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/) for `rustle-sync`. Use owner `zhongkechen`, repository `rustle-sync`, workflow `pypi.yml`, and environment `pypi`. If the PyPI project already exists and you manage it, add the publisher in the project's settings instead. No PyPI token is stored in GitHub. Set up the GitHub `pypi` environment and add a reviewer if your repository plan supports it.

Use **Actions → PyPI → Run workflow** to build and check packages without uploading. To publish, create a stable GitHub Release at the intended commit, with a tag matching the package version in `python/pyproject.toml` (for example, `v0.1.0`). The workflow publishes only after the full test suite and distribution checks pass. A prerelease, an ordinary push, or a manual workflow run won't upload to PyPI.

[Back to the documentation index](../README.md#more-documentation)
