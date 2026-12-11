# Black-box synchronization and compatibility

The standard share cases run **two real daemon processes** over loopback, with separate state, folders and ports. They use public APIs and the receiving filesystem. Each case runs with both creation roles while preserving the identities of the target and the peer. The read-write cases check nested multi-piece files by SHA-256, reverse-direction writes, replacement, catch-up after restart, and deletion.

The Rustle profile also tests IPv4 LAN discovery and a ciphertext replica with the owner offline. Other transports, WAN/NAT, interrupted transfer recovery, and third-party clients require their own checks. The Python component and subsystem tests under `python/tests/` use protocol fixtures and fault injection.

## Discover and run individual tests

After installing the CLI, run the suite from the repository root. To install the Python CLI locally, use `python -m pip install ./python`.

```sh
python -m unittest discover -s e2e -v
python -m unittest discover -s e2e -k test_def_read_only_peer_creates -v
```

Run the shared harness's unit tests with `python -m unittest discover -s e2e/tests -v`.

Discovery includes every catalog case and the dashboard, management, discovery, file synchronization, and link workflows. The dashboard test requires Chromium and Node.js. Set `RUSTLE_SYNC_E2E_COMMAND` to run against a specific installed executable. For the profile runner, `--version` is an alias for `--profile`.

## Select a cumulative profile

Run against two installed CLI endpoints:

```sh
python e2e/run.py --profile v2 --target rustle-sync --peer rustle-sync
python e2e/run.py --profile v3 --target rustle-sync --peer rustle-sync
python e2e/run.py --profile all --target rustle-sync --peer rustle-sync
python e2e/run.py --profile v3 --list
```

- `v2`: baseline standard and encrypted sharing (A/B and D/E/F families; online cases use A/A, A/B, D/D and D/E).
- `v3`: all of `v2` plus SHA-256 standard sharing (G/G and G/H) and the advanced membership lifecycle.
- `rustle` or `all` (default): all of `v3` plus management, default-share, filesystem, ciphertext replica, LAN discovery, placeholder, and link/Hub contracts.

The profile names describe coverage tiers, not Python versions or specific client releases. `v2` and `v3` accept external adapters; `all` uses the built-in CLI endpoints for its local contracts. `run.py` is the only CLI entry point. Each portable case has a tier in `profiles.CATALOG`. The built-in CLI runs also include the daemon workflow tests for the selected tier. External adapters run the portable catalog. The case list from the CLI includes both creation roles; a harness may supply one creation role while preserving separate target and peer identities.

## Run two implementations

Two commands can be the same binary (a release smoke check), different builds (regressions), or different implementations. Run this on Linux with Python 3.10+. The runner itself uses only the Python standard library.

```sh
python3 e2e/run.py --profile v2 --target /path/to/python-env/bin/rustle-sync \
  --peer /path/to/another/rustle-sync
```

The built-in driver assumes both commands expose the public Rustle Sync `serve` flags and REST endpoints for readiness, folder creation/join, and known peers. A different API is fine: use an external adapter for that side. Use absolute paths for command arguments, since child processes start in isolated temporary directories. A command prefix can have multiple arguments; no shell runs it. Both daemons must honor the assigned loopback addresses and treat the provided directories as disposable. Only use implementations and adapters you trust.

Use repeatable `--case` patterns to select cases from a profile. Match them against the names printed by `--list`. For the Rust target and an installed Python peer, see the [Rust test command](../rust/README.md#test-against-the-python-peer).

Read-only standard cases verify receipt of the file with a B, H or E key. The advanced membership cases additionally verify that read-only members cannot publish changes. Unsupported selected operations fail rather than silently skip.

## Adapter contract

Use `--target-adapter "python3 /absolute/path/adapter.py"` or `--peer-adapter /absolute/path/adapter` in place of that side's regular CLI option. The same protocol applies to both sides. Run a new control process per action; daemon state survives across calls.

| Action | Inputs | Result |
| --- | --- | --- |
| `start` | JSON options as one argv argument after `start` | Run the daemon in the foreground, preferably via `exec`. Bind the assigned ports, use the given state and share directories, disable external discovery and allow direct loopback TCP. Must shut down on SIGTERM. The runner uses the same directories and ports after a restart. |
| `ready` | JSON on stdin | Exit 0 when the local control and peer listeners are ready, 1 if not ready yet, another nonzero status on error. |
| `create` | JSON on stdin plus `share_format` | JSON on stdout: `{"id":"local-folder-id","key":"read-write-key","read_key":"read-only-key"}`. Create the requested format in `share_dir`; `read_key` is required only when the read-only scenario is selected. |
| `join` | JSON on stdin plus `share_format` and `key` | JSON on stdout: `{"id":"local-folder-id"}`. Join with the given read-write or read-only key in `share_dir`. |
| `connect` | JSON on stdin plus local `id`, `peer_host`, `remote_port` | Return `{}` on stdout after persisting the peer address for this share. |

Every action receives `host`, `peer_port`, `http_port`, `state_dir`, and `share_dir`. Services must expose the same *wire and share semantics*, not the same management interface. Tests share only generated keys over adapter stdin, not through command arguments. The runner does not print adapter response bodies. Use `--logs /private/directory` if troubleshooting; daemon logs may still contain test details. `--timeout` sets the readiness/transfer wait per check.

The reusable scenario assertions are in `sync_scenarios.py`; process adapters are in `client_adapters.py`. Keep private adapters and their invocation outside this repository.

### Advanced membership actions (`v3` and `rustle`)

Use disposable identities and shares. The same adapter command handles these actions for both roles; there is no separate advanced adapter. Use synthetic invitations and loopback only, with no external discovery or invitation service. As with keys, invitations travel only via adapter stdin, not arguments or logs.

In addition to the common fields above, these actions use:

| Action | Input | JSON result |
| --- | --- | --- |
| `advanced_create` | — | `{"id":"local share ID"}` |
| `advanced_invite` | `id`, `role:"read"`, `require_approval:true` | `{"invite":"opaque invitation"}` |
| `advanced_join` | `invite`, `peer_host`, `remote_port` | `{"id":"local share ID"}`; only enroll, never approve |
| `advanced_pending` | owner share `id` | `{"requests":[{"id":"opaque request ID"}]}` |
| `advanced_state` | member share `id` | `{"role":"pending|read|write|revoked"}`; do not report revoked based on a timeout or zero peers |
| `advanced_set_member` | owner share `id`, `member` (request or member ID), `action` (approve, role, revoke), and `role` for approve/role | `{"member":"opaque approved member ID"}` for approve; `{}` permitted otherwise |

The v3 profile runs the lifecycle with each endpoint as owner. The endpoint role designation stays the same across restart. The tests check that read-only and revoked permissions survive a restart.

## Rustle profile: management HTTP and local files

This suite checks the target's documented CLI and REST surface: API-key rejection and acceptance, folder registration and unlinking without deleting local data, and persistence of identity, pause status, and known peer addresses. The local-file case exercises the text `.sync/IgnoreList` format and verifies that archived bytes under `.sync/Archive` agree with the HTTP archive listing before and after restart, then restores the archived version and checks that it syncs back to the helper peer. The selective-sync case verifies opt-in `.rsls` files, restart and recreation, actual downloads, eviction, remote deletion, no propagation to the peer, safe name collisions, and cleanup. The suite checks user-visible contracts, not private database or index formats.

The link-hosting case also starts a separate hub, checks the HTTP landing page and fragment privacy, joins a folder with a hosted read-only link, and receives a one-time file over P2P after the hub stops. It checks the complete URL from JSON and CLI, and confirms the hub serves the configured nested path without asset rewrites.

Both commands may use any implementation of these public interfaces. This contract suite does not require imports from the client and runs against the installed wheel in CI.

## Use the profile catalog from another harness

Call `profiles.select_cases(profile)` and pass its result to `suites.build_suite`. A harness can restrict standard creation to one side with `creators=("peer",)` without changing endpoint identities or advanced ownership coverage. Supply context-manager factories for the selected cases; they receive a catalog case and return a `SyncPair(target, peer)`. Launch parameters, credentials, fixture formats and diagnostics belong in the adapter. The returned suite works with `unittest.TextTestRunner`. There are no separate standard or advanced test suites.
