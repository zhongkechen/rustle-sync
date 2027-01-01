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

For a local macOS installer build on an Apple Silicon Mac, install OpenSSL 3 and run the packaging script from the repository root:

```sh
brew install openssl@3
bash packaging/macos/build-dmg.sh
```

The build writes `dist/rustle-sync-<version>-macos-arm64.dmg` and its `.sha256` checksum. For standalone Linux source builds, see [the Linux packaging guide](../packaging/linux/README.md). Development builds are not release packages; for released installations see [installation guide](installation.md).

Maintain shared packaging inputs under [`resources/`](../resources/): Web UI files in [`assets/`](../resources/assets/) and the canonical SQLite schema in [`sql/`](../resources/sql/). Python and Rust link to these inputs from their source trees and bundle them in their distributions. Container builds under [`packaging/containers/`](../packaging/containers/) copy the inputs directly from this directory. For development on Windows, clone with Git symlink support enabled.

| Area | Source |
| --- | --- |
| Manifests, downloads, and resuming transfers | [manifest.py](../python/rustle_sync/manifest.py), [download.py](../python/rustle_sync/download.py), [resume.py](../python/rustle_sync/resume.py) |
| Publishing, writing files, and local filtering | [publish.py](../python/rustle_sync/publish.py), [filesystem.py](../python/rustle_sync/filesystem.py), [ignore.py](../python/rustle_sync/ignore.py) |
| Daemon, management API, and web interface | [daemon.py](../python/rustle_sync/daemon.py), [http_api.py](../python/rustle_sync/http_api.py), [webui.py](../python/rustle_sync/webui.py) |
| Local state and indexes | [store.py](../python/rustle_sync/store.py), [index.py](../python/rustle_sync/index.py), [sqlite_store.rs](../rust/src/daemon/sqlite_store.rs) |

## Windows bootstrap (development only)

Native Windows synchronization is not yet supported. For the first packaging
step of [#110](https://github.com/zhongkechen/rustle-sync/issues/110), a Windows
x64 runner builds and installs the Python wheel in a clean environment. With
PowerShell 7 and Python 3.13 or 3.14 (x64), run from the repository root:

```powershell
./packaging/windows/test_python_wheel.ps1
```

The script stages the canonical Web UI assets, SQLite schema and TLS parameters
from `resources/` even if Git checked out symlinks as regular files. It builds
a wheel into a disposable directory, installs it outside the checkout and
verifies the executable's version, help and command discovery, configuration
inspection, exact bundled resources, and installed cryptography/SQLite authentication
and schema/reopen checks. The installed wheel also runs the portable signed
manifest/piece metadata, directory pagination, ignore, version ordering and
shared state-record tests. The latter use the real SQL record methods and
canonical schema in an in-memory database (not the native on-disk initializer),
including signed entries, selections, preserved extension fields and root-identity
record validation. POSIX ownership, native piece-cache storage, on-disk daemon
state and POSIX root observation fail explicitly when unavailable;
this does not enable Windows synchronization. Runtime operations explicitly refuse
to run before accessing state or starting network listeners. The Windows
bootstrap workflow does not replace existing Linux/macOS gates or publish a
release.

The Windows MSVC Rust **inspection bootstrap** uses the same CLI argument
definitions and startup config validator as the Unix daemon. On Windows x64,
with PowerShell 7, Python 3.13, rustup, MSVC build tools and Perl installed, execute:

```powershell
./packaging/windows/test_rust_cli.ps1
```

The script stages canonical Rust assets, SQL schema, TLS parameters and test
vectors; builds and tests with `x86_64-pc-windows-msvc` and locked dependencies;
runs the existing platform-neutral bencode, standard share-key, hash/AES and
signed manifest tests (including tamper rejection) on Windows; checks the archive
resource bytes and PE architecture; then runs the actual
release-mode executable outside the checkout. The build uses target-scoped
`-C target-feature=+crt-static` for the MSVC C runtime and verifies the ordinary
and delay-loaded PE import tables in both executable variants against an explicit
Windows OS library allowlist. Help, version, each of the five subcommands' help,
and startup configuration inspection are available. All runtime operations refuse before
opening state or keys or binding any listeners. The script also builds a
separate development-only feature variant of the actual executable using
`--features windows-native-deps-probe`. It uses the locked OpenSSL binding and
vendored source (the additional `openssl-src` crate in Cargo.lock), and the
same bundled SQLite binding used by Unix. The locked Windows OpenSSL source
version is independent of the OS OpenSSL version; it is not a release
dependency selection or a claim of TLS interoperability. Compilation uses
MSVC and Perl; the probe disables NASM to avoid an extra build prerequisite.
The executable is copied alone to a clean directory and run with a system-only
PATH, verifies native symbols belong to that executable, executes AES-GCM
(including tamper rejection), verified local TLS and canonical SQLite schema
creation/reopen, and cleans its temporary database. Both executables reject direct and delayed redistributable, OpenSSL and SQLite
DLL dependencies and run with a system-only PATH; the ZIP remains development-only.
No installation or publication occurs. This is stronger dependency evidence,
not a clean Windows installation test: runtime operation and clean-machine
acceptance remain separate. The full Windows synchronization backend, filesystem
and network operations, and native interoperability remain
future work tracked by
[#109](https://github.com/zhongkechen/rustle-sync/issues/109).

### Windows development CLI ZIP (not an installer or release)

The first packaging fixture for [#121](https://github.com/zhongkechen/rustle-sync/issues/121)
can validate a disposable development-only standalone CLI ZIP using the actual MSVC
bootstrap executable from the preceding workflow:

```powershell
./packaging/windows/test_rust_cli.ps1 -ValidateDevelopmentZip
```

PR CI runs this optional check automatically. It validates the aligned source and
executable versions, AMD64 PE32+ format, and packages the binary, MPL-2.0 license,
development notice and machine-readable member digests. It verifies the SHA-256
sidecar, exact member set and bytes, and runs the extracted executable in a fresh
directory. For identical input bytes, ZIP output is deterministic, not a promise of
bit-for-bit reproducible Rust compiler output. The standalone bootstrap does not
need the dashboard/schema/TLS files: the staged source crate independently checks
their canonical contents. The temporary archive is deleted at job cleanup; no
artifact is signed, installed, uploaded to GitHub or published, and no PATH changes.

For local development only, inspect an already built MSVC bootstrap and keep a
disposable ZIP in a new directory:

```powershell
python packaging/windows/cli_bootstrap_zip.py ./rustle-sync.exe ./development-output
```

Optional `--tag vX.Y.Z --ref refs/tags/vX.Y.Z` arguments validate the proposed tag
against source versions without creating any release. The development artifact is
always marked as such, and the script refuses actual tag workflows as well as
runtime-enabled binaries. Its SHA-256 is an integrity check, not proof of a trusted
publisher. Public release packaging still requires a verified full daemon/CLI,
tray integration and per-user installer, trusted Authenticode signing and
timestamping followed by signature and final-checksum verification, then clean
Windows VM install, sync, upgrade and uninstall tests. WinGet remains separate
until the first direct-download release behavior is verified.

## GitHub issue and PR labels

See [GitHub issue and PR labels](../CONTRIBUTING.md#github-issue-and-pr-labels).

## Test organization

- **Shared black-box tests:** The repository has one E2E suite in [`e2e/`](../e2e/) for externally observable behavior. Prefer black-box coverage for new tests. Add every black-box case to this suite and run it through the same entry point, [`e2e/run.py`](../e2e/run.py), locally and in CI. Select cases or endpoint combinations with runner options instead of creating a separate suite, script, or test entry point.
- **Implementation-specific white-box tests:** Use the existing Python or Rust suite when a check needs direct access to internal functions, state, or fault injection that the public behavior cannot exercise. Add cases to those suites, not to a new suite or entry point. A fixture or helper can support a case, but it is not a standalone test runner.

## Run implementation tests

Run the Python and Rust suites from the repository root.

```sh
python3 -m unittest discover -s python/tests -v
cargo test --locked --manifest-path rust/Cargo.toml
```

The Python tests don't require a third-party sync client. Check the results for platform-specific tests that were skipped.

ADR 0001 component tests compare the exact bencoded bytes of protected object references in Python and Rust. They cover the complete `object_refs.data` dictionary, ordered extents, the empty-file representation, and rejection of unknown or duplicate fields. The [protected SQL schema](../resources/sql/storage-v1-protected.sql) creates the table only in protected databases. SQLCipher component tests read reference rows written by the other implementation and verify that a failed reference update rolls back the owning archive change. The cross-language object test also rejects otherwise valid ciphertext when its referenced extent differs, before writing any plaintext. The fixture also reconstructs ordered multi-object records in a private destination-side temporary file and exposes no file when a referenced extent cannot be opened and authenticated. A separate component verifies every referenced extent by discarding authenticated plaintext in memory, without staging it on disk. Real cross-language fixtures reject a corrupt, missing or symlinked final extent, wrong purpose and insufficient byte budget, without modifying ciphertext. This is byte verification alone, not an authorization or object-collection decision. The protected database component can also authenticate the complete committed object-reference inventory from its read-only recovered view, with aggregate mapping, extent and byte budgets. The caller supplies trusted archive stores keyed by exact root bytes; missing mappings cannot redirect reads to arbitrary paths. Tests check a mixed volume/archival inventory, corrupt ciphertext and a missing object referenced only by committed WAL; neither reader changes the original database or sidecars. Durable object publication opens the store root without following a symlink and uses that directory descriptor for temporary creation, immutable linking, cleanup and sync. Both implementations reject symlinked store roots and object directories without writing through them. The protected preflight also resolves every `partial_stage_progress` column; both readers refuse a missing table or column before reopening the original for writes. This is a schema check, not support for protected download staging. The archive-publication component accepts an already observed archive owner and a durable, authenticated reference under a trusted root. It checks that the canonical fingerprint extent agrees, opens the database with the same key used for authenticating the referenced objects, and inserts the owner and mapping in one durable SQLCipher transaction. Real stopped Rust → Python → Rust tests inject a failure on reference insertion, reject corrupt or mismatched extents, unrelated database keys and duplicate owners, and retain existing ciphertext. The caller remains responsible for the original archive digest, lock, generation publication and any eventual collection. The daemons do not yet use this mapping or open protected volumes.

The protected database preflight also validates the ADR 0001 selection and exclusion arrays with a shared raw-path codec: lowercase hex of complete relative bytes, including invalid UTF-8 names, without a fallback to ordinary text. Shared vectors cover reserved components, path depth and malformed arrays; the stopped SQLCipher handoff reads and updates raw selections across both implementations and malformed protected paths are rejected before writing the original database. This is a protected-storage component only. The live plain-volume daemon now also stores raw-byte selections as tagged lowercase hex; see the end-to-end tests below. The protected component does not activate protected volumes or upgrade a legacy representation: future protected migration must identify the source representation explicitly, never infer it from hex-looking names, and validate the conversion transactionally.

### Windows transport bridge and listener foundation

The internal Rust uTP and Relay byte streams use a common bridge abstraction.
Unix keeps its anonymous socket pair. Windows uses a temporary listener bound
exclusively to IPv4 loopback (the socket enables `SO_EXCLUSIVEADDRUSE` before
binding) and accepts only the connection whose two kernel-reported endpoint
addresses match the still-open outgoing connection. It discards other
connections, bounds setup time, and closes the listener before returning the
pair. This does not change remote peer addresses or select TCP as the remote
transport. The Python implementation already uses the portable
`socket.socketpair()` interface; no wire change is needed.

Windows uses ordinary exclusive TCP and UDP sockets for peer and Hub listeners
in both implementations. Neither a competing ordinary bind nor WinSock
`SO_REUSEADDR` can take over an occupied listener. An explicitly requested
dual-stack IPv6 wildcard clears `IPV6_V6ONLY` before binding, and failure to
enable it is returned as an error. Explicit addresses stay in their address
family; a peer IPv4 wildcard with IPv6 enabled can try the dual-stack address
and fall back to the original IPv4 wildcard. On Windows a peer IPv6 wildcard
with IPv6 disabled requests IPv6-only TCP and UDP. Unix keeps its existing
listener options and LAN multicast/broadcast sockets retain their separate
reuse policy. A peer can use TCP and UDP on the same numeric port. An
occupied uTP UDP port falls back to an automatically allocated port in the
same family, while Tracker TCP and UDP must reserve the same actual port on
Windows before publication (no independently advertised UDP fallback).
DHT and uTP share the same actual socket when `dht_port` is omitted or equals
the actual uTP port; explicit zero and any different available port use an
independent socket. The uTP closed-window EOF probe uses the platform bridge
without consuming pending bytes.

On a port conflict, inspect the actual owning process, address family and
TCP versus UDP binding (on Windows, for example, `Get-NetTCPConnection` and
`Get-NetUDPEndpoint` with `LocalPort`; do not stop a process you do not own).
A dual-stack wildcard reserves both families; two family-specific sockets
may coexist on the same numeric port. Check startup messages and
`/sync.conf` rather than assuming the configured or requested zero port is
what was bound. Existing daemon-level failure policies differ for an
unavailable dedicated DHT port or failure of both uTP binds (Rust errors,
Python logs the unavailable listener); completing coordinated native
startup/shutdown and matching failure policy is still part of #557.

Until the full Windows backend builds and runs, the **same production Rust
modules and unit tests** can be compiled and executed on native Windows using
the temporary standalone manifest:

```powershell
cargo test --locked --manifest-path rust/platform-tests/bridge/Cargo.toml --target x86_64-pc-windows-msvc
python -m unittest discover -s python/tests -p test_socket_binding.py -v
```

The [Windows transport bridge check](../.github/workflows/windows-ci.yml)
runs these unit tests, including exclusive binding, wrong-connector rejection,
deadline, nonblocking reads, large transfer and half-close. The UDP tests use
real IPv4 and IPv6 loopback datagrams in both directions on a single wildcard
socket, check the unchanged source port through cloned handles, and test
explicit-family binding; there is no alternate listener or skipped family.
The TCP and UDP binding tests in both languages exercise same-port
cross-family conflict, family-specific coexistence, real loopback
payloads, UDP fallback/shared/dedicated port selection and release/rebind
of listeners without active connections. Rust also checks combined Tracker
allocation failure releases its TCP socket. The same standalone suite also
compiles the production Rust uTP endpoint (portable OS randomness and
mapped-address canonicalization are shared with the original Unix callers).
It launches a real Python endpoint with the project's socket binding and uTP
modules, testing Rust-to-Python and Python-to-Rust only. Each initiator uses
IPv4 and IPv6 on the same dual-stack wildcard UDP socket per endpoint, bound
to its actual TCP port; both sides assert the recognized peer port/family,
exchange exact 128 KiB+17 byte payloads in both directions and check FIN/
half-close. Python 3.13 must be available (set `RUSTLE_TEST_PYTHON` if needed).
The transport test does not run Tracker or DHT protocol discovery, TLS, the
daemon or any share synchronization. These are production module
tests, not a running Windows daemon or installed Hub; keep #557 and #116
open for actual installed-client/Hub E2E, active connection shutdown/rebind,
advertisement and failure-policy acceptance, interface/route discovery
and network changes. Once the normal Rust suite runs
on Windows, these tests can be run there directly.


### Windows connected-socket waits

Both implementations use bounded connected-socket waits and status-only
Relay ownership probes. The Windows implementation uses Winsock
`WSAPoll` rather than POSIX descriptors. Readiness includes terminal
events: the owning reader still distinguishes data, half-close and reset
with normal I/O. A Relay registration status check neither reads a record
nor changes shared socket mode/timeouts, and an inconclusive probe cannot
authorize replacing a live registration. Rust's uTP bridge additionally
uses a one-byte MSG_PEEK on its *already nonblocking*, single-reader
endpoint so pending data at a closed congestion window is not mistaken
for FIN. Standard Rust TLS handshake waits use one monotonic deadline;
incoming waits observe pause/shutdown cancellation at least every 250 ms
while idle.

The [native socket-wait checks](../.github/workflows/windows-ci.yml)
exercise the production modules on real sockets: deadline, cancellation,
unread data, abortive close, half-close, repeated connect/disconnect and
two-way 2 MiB payloads with constrained buffers and slow reads. On native
Windows run:

```powershell
cargo test --locked --manifest-path rust/platform-tests/socket-wait/Cargo.toml --target x86_64-pc-windows-msvc
python -m unittest discover -s python/tests -p test_socket_wait.py -v
```

These checks do not launch Windows daemons or Hub. Keep #558 open until
both installed backends and Hub pass the shared TCP, uTP, Tracker and
forced Relay tests, including verified actual transport, stalled peer
shutdown and resource cleanup. The protected Docker child-pipe path and
listener binding/advertised port policy are separate issues.

### Direct CLI Docker process bridge foundation

The Rust direct CLI's `--docker-network` relay now connects its Docker child
stdio through the same private byte-stream abstraction. Python also forwards
child pipes through a socket pair, rather than passing pipe handles to
`select()` (which only accepts sockets on Windows). Both retain internal
network inspection, `ubuntu:24.04`, and `--pull=never`; regular direct CLI
commands do not require Docker. Closing the bridge shuts down the socket,
terminates/reaps the direct child if necessary, and bounds forwarding-worker
cleanup. Docker-engine container removal and inherited handles of external
descendants are separate lifecycle concerns.

The native Windows bridge workflow also runs a real child-process fixture
for both production modules: binary echo over 1 MiB, stdin half-close,
early exit, cancellation with pending output, and missing executable. The Linux
CLI command-shim case validates signed listing and binary transfer against a
real peer, not an actual Docker network. Full installed Windows CLI acceptance
requires a Windows Docker CLI with a Linux container engine, locally available
relay image, internal bridge and an isolated peer (see #234/#537). Neither
the child fixture nor shim establishes Windows synchronization support.

### Same-root selective reconciliation

For ordinary A/B sessions, the two directions of availability are independent:
a response's `prev_hash` is the last validated summary observed from that
peer for the signed root, not an echo of its request. A changed local
availability is sent back even if the peer omitted its unchanged bitlist.
Only a complete, digest-checked bitlist with the correct root, record
order and piece-count bounds is cached (64 peers, up to 128 KiB each per
folder). Compact records use the low nibble as the base state (`01`
complete, `02` no pieces, `04` partial, `08` not advertised). Extra bits
`10`/`20`/`40` do not change record length. `08` is valid for empty,
directory, deleted, or unselected entries and means zero available pieces.
A hash-only reply is valid when the requester already knows that peer's
current availability digest: keep the previously verified record for that
peer. Change detection compares the reply with that same peer's cached
digest, not with the local availability digest. When both peers already
share the signed root, reconciliation exchanges availability and checks
local need; it does not download the file list merely because the two
availability digests differ. Unsupported summaries still use the signed
manifest fallback when local selected data is missing. Verbose reconcile
logs include a sanitized `reason=` code for a full pull, such as
`root_mismatch`, `no_checkpoint`, `bitlist_missing_no_cache`,
`bitlist_hash_mismatch`, or `bitlist_decode_error`.

A standard B selective reader with the same signed root can reconcile
availability without directory or file-manifest requests. With no unmet
local demand, it neither clones nor reapplies old signed history; real
piece offers still use the existing transfer path. New selections and
concurrent root changes retain the normal installation and signed metadata
checks. An unchanged notification is ignored only for a settled selective
reader whose signed root, cached peer digest and local availability still
match; changed or unknown hints wake synchronization. When a standard B reader has no selected paths, a per-folder, per-announced-root metadata
import guard prevents several authenticated sessions from concurrently
materializing changed-root manifests. A busy session closes its state
exchange and retries normally, without recording a completed reconciliation;
after the guard is acquired the prior local root is rechecked. The guard
is released after the authenticated metadata import, or on any failure.
Readers with selected paths and normal piece transfers are unaffected.
This targets repeated allocation and concurrent metadata peaks, not all
retained allocator pages. Other share types retain the existing
reconciliation path. See #517 for allocator and long-idle measurements.

## End-to-end tests

The management file list uses the raw byte path for identity and merging partial progress. In its JSON `name` and `path` fields, each invalid UTF-8 byte is represented by `\xNN` (lowercase hexadecimal); valid UTF-8 characters are unchanged. A literal backslash is not permitted in indexed names, so these displays are distinct. File IDs still hash the original byte path. The display encoding does not change wire paths. Both daemons persist selections and exclusions as lowercase hex of the full relative local path bytes in the v1 folder configuration (ADR 0001), separate from the display string. The required credential-family `format` field distinguishes new records from pre-release records whose lists held ordinary filesystem strings. After validating existing registrations, daemons upgrade unformatted lists without guessing whether a literal filename is hex. For earlier Python volumes with surrogate-escaped invalid UTF-8 selections, first start and stop the updated Python daemon before handing the volume to Rust, because old JSON may contain isolated surrogates. Do not open an upgraded volume with an older development build. The regression exercises raw-byte and valid Unicode names together, selective download, local eviction, exact stored byte paths and restart. The actual-peer regression exercises UTF-8 Unicode and literal hex-looking names; the [Resilio filename encoding contract](https://help.resilio.com/hc/en-us/articles/205450355-My-files-don-t-sync) specifies UTF-8. Independent Python daemon subprocess fixtures exercise all raw-byte names together for target-side selection, eviction and restart, plus target-to-fixture publication of the exact bytes. The protocol fixtures are reported separately from actual-peer interoperability.

**Windows filename policy foundation (development only).**

The ordinary-file namespace policy for [#111](https://github.com/zhongkechen/rustle-sync/issues/111)
accepts only UTF-8 byte components that can be represented without rewriting
their Unicode spelling in ordinary Win32 paths. It rejects device names
(including DOS device names with extensions and superscript COM/LPT digits),
alternate-stream colons, forbidden punctuation/control characters, trailing
spaces/dots and components exceeding the conservative NTFS limit of 255 UTF-16
code units (or a smaller supplied volume limit). The policy does not apply
Windows constraints to Linux or macOS and does not change wire names or
Unicode normalization. Internal metadata aliases are still protected by the
directory's observed name-equivalence rules. The shared fixture
[`windows-names.json`](../resources/test-vectors/windows-names.json) contains
valid and invalid protocol byte sequences used by both implementations.

When the Windows name policy is selected in the daemon's existing volume
behavior, an unrepresentable ordinary file is isolated before path I/O:
the signed record remains under its exact original bytes, a newer signed
version can update that record, and a signed remote deletion clears the
conflict without deleting a local alias. Scans cannot infer deletion from
the invalid name, and warnings are reconstructed from the index after
restart. The tests exercise this policy on disposable host directories,
not Windows filesystem behavior. Native Windows support still requires
handle-based directory traversal, volume/length and per-directory case
sensitivity queries, short-name and reparse-point alias checks (#112),
safe namespace separation for named streams (#114), and equivalent checks
in direct CLI, migration, and offline decryption. Do not claim NTFS or
Windows peer support from these policy tests. See Microsoft's
[Win32 naming rules](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file)
and [path limits](https://learn.microsoft.com/en-us/windows/win32/fileio/maximum-file-path-limitation).

**Windows server-path policy foundation (development only).** [#118](https://github.com/zhongkechen/rustle-sync/issues/118)
builds on the ordinary filename component policy above. The shared vectors
[`windows-server-paths.json`](../resources/test-vectors/windows-server-paths.json)
exercise drive-absolute paths (`C:\Reports`), UNC paths with both server and share
(`\\server\share\Reports`), spaces, Unicode and UTF-16 component limits. The
lexical parser permits slash separators and a trailing separator but rejects
drive-relative paths (`C:Reports`), root-relative paths, incomplete UNC paths,
device namespaces, explicit extended path prefixes, empty interior components,
dot segments and unrepresentable names. Its display helper strips an internal
canonical drive or UNC extended prefix only after confirming the result is an
ordinary representable path. Neither helper establishes physical containment,
case/short-name identity or reparse-point safety; those require native
handle-based filesystem checks (#112/#113). Do not treat these lexical tests as
native Windows/UNC tests or enable the Windows daemon based on them.

The legacy directory actions use the Windows lexical policy for explicit
Windows inputs and display paths; the server still enforces its configured
directory root. The add-share hint and reconnect prompt now request
`/api/v2/client/suggestedfolderpath` instead of concatenating paths with the
browser's separators. A missing or unsuitable default leaves the hint blank.
A creation hint avoids existing directories; an `existing: true` reconnect
hint selects only an existing ordinary child that is not another active share
or daemon storage. Hints never create directories or authorize filesystem
operations; the user can explicitly choose a different existing directory. The
real browser workflow
checks that an occupied default produces a distinct suggestion, manually
reconnects to the original directory and verifies preserved data after restart.
Native Windows access/capacity metrics, drive selection, UNC availability,
overlap discovery through junctions, all REST/CLI/configuration entry points
and real NTFS/SMB I/O remain open in #118.

Standard folder registration and preference updates use the same REST preference parser: JSON booleans for flags and an integer from 0 to 4 for `transferpriority`. The canonical discovery fields `searchlan`, `searchdht`, `usetracker`, and `relay` take precedence over their aliases `search_lan`, `use_dht`, `use_tracker`, and `use_relay_server`. An initially paused share must not scan or synchronize before it is resumed. The management regression checks invalid registration, preference precedence, persistence after restart, and exact delivery only after resume.

The signed-manifest regression runs as `--case test_large_signed_manifest_pages` in the same runner. Use a Python environment with `./python` installed for the fixture writer, even when the receiver is Rust. The fixture changes only the writer's page size (256, 512, or 513 entries) and is identified in the JSON report and CI Summary. When selecting only this case, the configured peer is not started or initialized. This result covers the target's boundary handling, not interoperability with the selected peer; `test_large_standard_share_index_from_peer` separately uses the configured peer. The 16 MiB wire record cap still applies; both receivers also bound a manifest pull to 256 MiB of canonical metadata and 2,097,152 entries. This aggregate bound may defer synchronization of extremely large indexes; it does not limit file payload sizes.

An open state channel answers file, node and availability queries from the tree advertised by its latest `get_root`. An interleaved channel can advertise a newer snapshot. The daemon regression opens both channels on one tunnel, changes the share between requests and verifies each signed tree against its own advertised root.

Selective-sync availability uses the v4 state byte `08` for content that is not advertised, including unselected, empty, or ignored entries; `02` for wanted content awaiting pieces or for deletions; and `01` for complete selected content, including directories and zero-byte files. Local encoders apply that order: not selected first, then complete, then no pieces, otherwise partial. Extra flag bits on the state byte do not change record length. Selection and eviction change the availability digest without changing the signed manifest root; a restarted node reconstructs the same state from persisted selection. A reader interpreting `08` treats it as zero available pieces, not a deleted file. The wire lifecycle regression verifies these distinctions, signature preservation, omitted bitlists for matching digests, and actual selected-file transfer and local-only eviction.

For read-only selective peers with an identical signed root, availability-only offers may be declined. A completed advertisement records only the observed root, remote availability digest, and exact local availability digest; it does not assert delivery. Unchanged polls skip the manifest while locally selected files are complete, even when the local and remote availability digests differ. A hash-only reply reuses that peer's previously observed digest. Changed signed root or missing selected local data still triggers reconciliation. After a cached advertisement, the initiator briefly keeps the tunnel open for the other peer to initiate its own pull, including when only one side knows the other address. The inactive wait is two seconds, bounded by the existing operation deadline; ordinary non-advertising idle polls do not wait. Transient peer socket and redundant known-route connection failures remain in endpoint/verbose diagnostics while another peer has successfully reconciled the same share within a bounded health window. This window covers three maximum idle polls plus the socket timeout (51 seconds), or the operation timeout while an authenticated session is active (216 seconds). Discovery alone does not establish health. Expired evidence cannot suppress a continuing outage; local filesystem and protocol errors retain their normal handling.

The CLI bulk-publish cases check the complete directory and file contents. `test_cli_bulk_publish_to_peer_daemon` sends 300 files. `test_cli_publish_payload_after_full_manifest_page` puts the only payload after a directory and 127 empty files. The Rust CLI opens a new state channel for each 128-entry offer page and checks signed snapshots before continuing. This page size is a sender choice, not a protocol limit.

Run commands from the repository root on Linux or macOS (Apple Silicon) with Python 3.13 or later. The full E2E suite requires a Python OpenSSL build with `ssl.HAS_PSK` enabled.
The [profile runner](../e2e/run.py) uses the Python standard library. Install
the CLIs under test first. The dashboard and link workflows also need
Chromium (or Google Chrome) and Node.js. The advanced-sharing and signed A/B history disk contracts use OpenSSL 3 (`brew install openssl@3` on macOS).

| Goal | Entry point |
| --- | --- |
| Run a single installed CLI against itself | [Discover and run cases](#discover-tests) |
| Select a feature and run a target/peer pairing | [Feature matrix](#select-a-profile) |
| Drive a client with a different management API | [External adapters](#external-adapters) |
| Check a feature's on-disk contract | [Local storage checks](#verify-local-storage) |

### Windows console shutdown foundation

The shared runner distinguishes graceful stop from process crashes. On Linux
and macOS it requests `SIGTERM`. On Windows it starts an owned console process
group and requests `CTRL_BREAK_EVENT`; `Popen.terminate()` and `kill()` are
forced process termination there. The management shutdown assertions still
require exit code zero, not a fallback kill. The runner reports a forced
fallback and fails a Windows graceful endpoint stop if it had to force exit.

The native **Windows shutdown primitives** job tests real, isolated child
processes under CPython 3.13/3.14 and an MSVC-compiled fixture using the Rust
console handler, with actual listener ports, graceful completion markers and
forced exits. This verifies the handlers and runner lifecycle only: full
Windows daemon execution, launcher process-tree ownership, sign-out/close
deadlines, disk metrics and synchronization recovery are not certified by
these fixtures. The ordinary E2E suite still requires Linux or macOS.

### Windows launcher ownership foundation

The initial native launcher component in [packaging/windows](../packaging/windows)
holds an exclusive handle to an instance-lock file in its own per-user state
directory, separate from daemon data. It launches only its selected executable
with explicit config, storage and IPv4 loopback management port; it never
attaches to or stops an independent daemon. A port already in use is an error.
A child must own the listener in the Windows TCP table before a custom HTTP
or HTTPS URL is exposed; this does not yet certify HTTP/TLS readiness.

The Windows CI uses a standalone disposable native executable with the daemon
console handler from the shutdown foundation to verify ownership, normal exit,
port release and instance lock release. It does not install or launch a full
Windows daemon or tray UI. Configuration parsing, private ACL provisioning,
log retention, HTTP/TLS readiness, tray controls, startup preferences, child
process trees and sign-out/crash recovery remain open work.

### Discover tests

Use the shared runner to list cases, run the full suite, or select a single
case. Listing does not require endpoints; execution requires two explicit adapters.

Run daemon E2E tests without elevated privileges. The unreadable-source test requires a real permission-denied read of a nonempty mode-000 fixture before starting the target. A privileged runner that can still read it records the missing prerequisite in the JSON report and fails the selection; it does not establish coverage. After proving absence while other files publish, the case restores permissions and verifies publication of the exact bytes.

Run E2E tests without `-O` or `PYTHONOPTIMIZE`. The runner refuses optimized test execution because Python removes some assertions; `--list` still works.

```sh
python3 e2e/run.py --list
python3 e2e/run.py --case def-read-only-peer-creates --list
```

The shared black-box runner and its adapters do not import the daemon
implementation. Directory-query, interleaved state-channel and selective
availability wire probes run in isolated Python child processes; the runner
still manages the real target daemon and observes its files and public API.
The selective availability probe also uses the configured assisting peer.
Install `./python` for these protocol fixtures even when testing the Rust target.
Fixture failures fail the selected case and are not filtered.

The offline split-index recovery cases also use an isolated Python subprocess
to generate a synthetic signed D/E/F replica and key files. They run
`decrypt` with the selected target CLI, never initialize a network peer,
and check successful recovery, key and corruption rejection, and unchanged
inputs. Select them with `--profile v2 --feature encrypted-replicas --case '*split_index*'`
and inspect the ordinary JSON report or CI Summary. They test an index format
contract, not interoperability with a running Resilio client or an actual
Resilio snapshot.

The changing-snapshot CLI fixture intentionally switches from the advertised signed root to a freshly scanned signed tree while a list is in progress, covering both a new file and a deletion tombstone. The client must reject the inconsistent snapshot with no stdout; only the read-only list readiness poll can request a fresh, fully verified listing within its existing deadline. Signature failures, partial stdout and persistent inconsistency still fail; non-polling operations and failed writes are never retried. This fixture tests the client and harness, not a third-party peer.

The existing harness unit tests are white-box tests of the runner and its
adapters, not a second black-box suite:

```sh
python3 -m unittest discover -s e2e/tests -v
```

### Select a profile

The E2E matrix has two axes: **feature** (e.g. sync, advanced sharing, archive,
recovery, metadata, devices, diagnostics) and **ordered endpoint pairing**
(`--target-adapter` under test, `--peer-adapter` assisting). A profile is a cumulative
capability filter, not an implementation or a separate test suite.
Public CI runs all four Python/Rust pairings on Linux. On macOS it runs only
Rust → Python and Python → Rust; the implementation-specific tests and DMG build
still run on macOS. Windows #120 uses the same two ordered mixed-backend E2E
directions once both native runtimes are available; same-backend Windows
E2E runs are not required. Native module tests remain independent. Tests that exercise only the target, such as invalid volume
rejection, have the same assertion regardless of peer.

The two `test_non_utf8_filename_*` cases require a Linux filesystem that
preserves arbitrary invalid UTF-8 basename bytes. They run the selected target
as sender and receiver separately, verify exact filesystem names and contents,
then verify that deleting one invalid name does not affect the other or the
literal Unicode replacement-character name. A Linux filesystem that cannot
represent the fixture fails; there is no substituted UTF-8 pass. On other host
platforms these two cases are listed and reported as `not-applicable`, never
passed. Full profile/feature runs still require every applicable case to pass.
Explicit `--case` selections containing a non-applicable case return nonzero.
The four public Linux target/peer pairings exercise real daemon transfers;
this does not establish third-party raw-filename support.

The native Windows E2E foundation checks actual kernel port leases across
independent test processes (including process failure), detects configured
IPv4/IPv6 TCP/UDP dynamic port ranges without changing the host, and discovers
Chromium, Chrome or Edge plus Node. It lists the entire shared case set
without running unsupported daemons. Once both genuinely installed x64
runtime artifacts work, run on a Windows runner using PowerShell:

```powershell
python e2e/windows_mixed_run.py --rust-exe "C:\fixture\Rustle Rust\rustle-sync.exe" --python-venv "C:\fixture\Rustle Python" --report-dir "C:\fixture\mixed-results"
```

This entry point invokes the full profile twice, with distinct target and
peer commands and separate reports, and returns failure if either direction
fails or a report is absent. It does not turn an inspection-only executable
into a passing E2E run. POSIX-specific fixture requirements still need
native Windows equivalents before #120 can be closed.

Choose the commands by role. In the CLI workflow, `--target-adapter` runs the CLI
and `--peer-adapter` runs its server. In the linked-device and ciphertext-replica
restart cases, the restarted node uses `--target-adapter`. The owner and any
additional reader use `--peer-adapter`. The LAN and TCP tracker discovery workflows
use `--peer-adapter` for the sender and `--target-adapter` for the receiver. The REST and
legacy API transfer workflow tests the sender against a `--peer-adapter` receiver.

On Linux, `test_lan_discovery_syncs_without_known_hosts` uses IPv4 broadcast
(mode 2), while `test_ipv4_multicast_lan_discovery_syncs_without_known_hosts`
uses IPv4 multicast (mode 1). The existing LAN case retains multicast on macOS.
Both tests use a fresh read-only join with an IPv4 loopback bind, one negotiated
LAN port, and no known hosts, DHT, Tracker or Relay.

Ordinary-share outbound contacts keep the normal polling cadence until
authenticated, unchanged reconciliations have remained quiet for at least six
seconds. The per-contact idle delay then grows to 6 and 12 seconds. A single
unchanged snapshot during a publication burst is not sufficient. Changed
local index/selection, configuration, a peer state notification or a non-idle
reconciliation resets the quiet period; failure backoff remains independent.
Incoming sessions keep their adaptive polling, checking local revision and
notification hints at most every 500 ms.
With no open tunnel, a remote-only change without a notification must wait
for the next bounded poll (up to 12 seconds plus scheduling/transport delay).
Recent direct-route observations remain valid across this intentional idle
interval so that direct-to-relay churn is not introduced. This route grace is
separate from the existing five-second roster recent-contact window; idle
peers can appear offline between authenticated polls. The shared idle
transport tests measure completed direct and outbound relay tunnels over 25
seconds, verify actual delivery after local/remote edits, and keep the original
relay-to-direct upgrade regression. Advanced and internal service shares
retain their normal polling policy.

Periodic Tracker, LAN and DHT refreshes of an already observed route do not
reset its failed-connection retry timer. A new or reappearing route can be
considered independently, and network changes invalidate old direct retry
state. Outbound candidates attributed to one known peer of one share are
tried without overlapping direct dial workers; independent peer IDs and
anonymous/manual routes are not globally suppressed. Relay fallback retains
its independent lease, and authentication still verifies the observed
identity. The shared Tracker regression counts real refused TCP attempts
under repeated announcements, holds two freshly advertised forwarding routes
before authentication, requires only one active dial, then releases the gate
and verifies exact file delivery from the selected peer.

Direct route outcomes and Relay outcomes are accounted independently:
a failed route waits 2, 4, 8, 16, 32, 64, 128, 256, then 300 seconds
from the end of its trial even if a Relay lease is held, deferred, fails
or succeeds. A skipped dial leaves prior direct retry and idle history
unchanged; only an actual successful direct reconciliation resets failure
history. Relay polls have their own peer-scoped lease, cooldown and
revision-sensitive idle cadence, and do not depend on an eligible direct dial.
Both consume the same bounded outbound worker capacity in Rust. A newly
discovered valid route and network reload still wake direct attempts.
The authenticated `GET /api/v2/client/session` aggregate
`outbound_contacts` counters distinguish completed direct route trials (not
individual TCP SYNs), failures, reconciliations and skips; relay starts and
eligible lease/cooldown/capacity deferrals; and newly started outbound
worker threads (Rust contact workers, Python parallel TCP peer-pool threads).
The counters contain no endpoints or peer identities and reset with existing
session counters. The shared v2 regression uses two rejected loopback routes
and an actual assisting peer over a real Relay, then discovers a valid direct
route. It counts target-side dials and verifies exact received file bytes,
without asserting the peer implementation's scheduler.

The IPv6 loopback LAN case repeats with fresh peers in both startup orders,
requires an authenticated online IPv6 TCP peer and exact file bytes, and
excludes known hosts, DHT, Tracker and Relay. Listeners bind `::1` and LAN
discovery binds `::1`, so an IPv4 announcement cannot supply the peer
address. Both backends attempt group multicast and, on explicitly selected
loopback only, unicast to `::1` even when a multicast send succeeds.
Each loopback unicast tries a fresh UDP source port so that repeated
announcements can reach different listeners sharing the discovery port.
If binding fails, it uses the existing socket. The ping still advertises
the same TCP port. A successful send does not prove group delivery,
and reused unicast sockets
may deliver to only one listener; either peer can initiate the
authenticated bidirectional session. Verbose logs report the multicast
join or send result separately from the loopback unicast fallback, without
claiming delivery or symmetric discovery. The case records the discovery
destination, IPv6 peer address, connection direction and file result as
separate observations. A control run keeps the same `::1` listeners and
share settings but binds LAN discovery to `127.0.0.1`, which disables the
IPv6 LAN socket; that control must not transfer the file or create an
authenticated peer. Python records an outgoing peer as soon as the TCP
session authenticates, matching incoming sessions and the Rust roster, so
a completed transfer is visible together with the IPv6 contact.

For outbound ordinary A/B TCP connections initiated from
a fresh LAN announcement, remote Peer ID high nibble 0–1 selects SRP and
2–15 selects TLS 1.2 DHE-PSK AES-GCM. The local ID does not select the
opening. Verify the remote tunnel ID against the announcement before
reconciliation; authentication failure does not retry TCP with SRP.
Known hosts without a LAN ID, Tracker/DHT-only contacts, other share
types, advanced certificate TLS, uTP and Relay retain their original
dispatch. `test_outbound_lan_selects_handshake_from_remote_peer_id`
uses a passive listening fixture sending only the LAN announcement;
it checks the boundary, both PSK ciphers, preserved legacy local ID,
wrong credentials and mismatched remote ID, with exact signed file
contents on the daemon-originated connection.

`test_inbound_standard_tls_psk_authenticates_share_and_transfers_file` uses an
explicit TLS-PSK protocol fixture, not the selected peer. It authenticates
with an A/B share's binary password and canonical Base32 share ID, checks
both DHE-PSK AES-GCM suites, fragmented ClientHello, unknown/wrong credentials,
paused shares and wrong-share credentials, then publishes signed file data
and verifies the read-only target's disk contents and isolation from another share.
The signing and key generation run in fixture subprocesses over private pipes;
the black-box runner never imports the implementation.
New daemon and direct-client peer IDs are 20 bytes: byte zero is `0x20`,
and the remaining 19 bytes are OS-generated randomness. Persisted, imported
and explicitly supplied 20-byte IDs are preserved even with other prefixes;
this is a generation rule, not an admission check. DHT node IDs and share
credentials are separate values and unchanged. The real reference-client LAN test remains separate. Existing SRP and advanced
certificate TLS use their original dispatch paths. The Python daemon needs
Python 3.13+ with PSK-enabled OpenSSL for direct standard TLS-PSK. A build
without `ssl.HAS_PSK` fails daemon startup before opening storage or advertising
a peer ID, with an actionable diagnostic. The native Rust daemon does not
require Python.

`test_inbound_tunnel_heartbeat_does_not_delay_first_sync` uses a separate
TLS-PSK fixture subprocess with a real signed source. The target must open
the first state channel within four seconds with zero, one or three early
heartbeats, without any fixture-initiated application channels or reconnect.
The fixture then acknowledges and serves that channel, and the test verifies
exact installed file bytes. Idle receipt yields after a complete heartbeat;
active requests retain their deadlines, the consecutive heartbeat limit and
partial compressed-frame buffering.

Assertions verify only `--target-adapter` (the implementation under test); `--peer-adapter` assists the scenario and should not be tested for correctness. Checking files written to or preserved in the peer's share directory is valid when observing the target's outbound protocol effects, but do not assert the peer's management API responses or error codes, restart the peer to test its persistence, inject local faults on the peer, or verify the peer's Web UI. When both sides of a protocol role need verification (for example, owner and member, or sender and receiver), cover each role with a case where `--target-adapter` plays that role.

Select cases only by the requested profile, features and case patterns. Endpoint commands never remove cases. Do not add a `supported_peers` list or use implementation names to hide failing pairs. A target-only case need not start the peer. If a selected case needs an operation its adapter does not provide, it fails and remains in the report.

Assign each case to the earliest baseline whose **Personal entitlement** permits all the exercised share and protocol capabilities. An operation available only with a 2.x Pro license or trial does not qualify for `v2`; this is an entitlement distinction, not a claim that the 2.x protocol lacked the operation. Local storage, management HTTP APIs, CLI commands, and Web UI assertions do not raise the tier on their own. The local contract cases require the endpoint under test to expose the specified Rustle Sync storage or management interface, regardless of profile. Endpoint selection is independent of profile. For example, A/B transport and filesystem-metadata workflows are `v2` even when they use the target’s management API. Basic G/G and G/H sharing belongs in `v2`. Workflows such as one-time links have their own capability requirements. Tier assignment alone does not establish external adapter coverage.

| Profile | Capabilities added at this tier |
| --- | --- |
| `v2` | Features available with the Resilio Sync 2.8.1 Personal/Free entitlement (e.g., standard A/B and G/H shares and encrypted D/E/F shares, transports, LAN and Tracker discovery, metadata, archive, recovery, migration, and local management/storage checks for those features). |
| `v3` | Features available with the Resilio Sync 3.1.3 Personal entitlement that are not available on the `v2` baseline. Examples include Personal-enabled advanced sharing, linked devices (M), and selective sync. Workflows combining capabilities use the earliest baseline that covers the whole workflow. Selecting `v3` also runs all `v2` cases. |
| `rustle` or `all` (default) | Rustle Sync extension behavior, including DHT peer discovery, startup refusal of unsupported protected volumes and invalid standalone transfer-job or advanced-share state, and verification of signed denial over a replacement invitation substream. `rustle` and `all` still include every case eligible under `v2` and `v3`. |

Run the [DHT discovery cases](adr/0007-dht-peer-discovery.md#verification) with `--profile rustle --feature discovery --case '*dht*'`. They use isolated BEP 5 nodes to check DHT-only file delivery and self-connection filtering. A separate case enables a local Tracker to identify a previously discovered self address. The local HTTP settings test stays in `v3` because it checks DHT preferences on the target, including a linked-device identity, without contacting a peer.

List case names before filtering. The example runs the Rust target with
the Python peer installed during [setup](#set-up-a-checkout). Swap the
commands to exercise the reverse pairing. Use the same executable twice
for a smoke test, or pair different builds to check for regressions.

```sh
python3 e2e/run.py --profile all --feature recovery --list
adapter=rustle_adapter:RustleAdapter
py="$PWD/.venv/bin/rustle-sync"
rs="$PWD/rust/target/debug/rustle-sync"
python3 e2e/run.py --profile v2 --case def-read-only-peer-creates --target-adapter "$adapter" --peer-adapter "$adapter" --target-command "$rs" --peer-command "$py"
python3 e2e/run.py --profile v3 --target-adapter "$adapter" --peer-adapter "$adapter" --target-command "$py" --peer-command "$rs"
python3 e2e/run.py --feature advanced --feature recovery --target-adapter "$adapter" --peer-adapter "$adapter" --target-command "$rs" --peer-command "$py"
```

Add `--jobs 2` to run up to two cases concurrently, as Linux and macOS CI do
inside each existing E2E job. The default is `--jobs 1` (serial). Each worker
starts a fresh Python interpreter, enters its adapter contexts once and takes
the next case when free. Workers coordinate dynamic port allocation in an explicit listener range outside
the usual ephemeral client ports and probe both TCP and UDP. Use
`--jobs 1` for adapters requiring a fixed LAN port or other exclusive resources.
The parent writes one report in `--list` order. A worker crash, missing result,
skip or failure makes the command fail.

Add `-v` or `--verbose` to trace case boundaries, node lifecycle and waits on stderr. Parallel traces include a worker name. Times are relative to each case. Every 90 seconds within a case the runner prints Python thread stacks without interrupting the test.

Use `--report-json /path/to/results.json` to record selected case names, features, elapsed times and observed outcomes. A case not reached (for example, if fixture setup fails) is marked `not-run`. The report contains neither endpoint commands nor raw diagnostics; the console log remains the source for individual assertion progress.
The **Summary** tab of each Python or Rust CI run shows this table for each E2E job, including failed or unrun cases when a report is available.

The installed CLI recovery cases (`--feature recovery --case 'test_cli_resume_*'`) forward real TCP traffic through disposable downstream budgets. They check verified cache ranges after interruption, then cap the second invocation below the whole file size. The separate `--fallback-peer` case uses two running peer daemons sharing the same signed version; each connection budget is too small to download the file independently. It requires the backup to start after the primary is cut off, with no incomplete live file. Both cases verify the final digest and retired partial state.

Use repeatable `--feature` to choose features, then use the names printed by `--list` for repeatable `--case` shell patterns.
Quote wildcards, for example `--case 'advanced-*'`. The runner fails on
unmatched patterns, failed tests or skipped selections. When supplied,
`--timeout` sets the catalog readiness or sync polling wait and sets a minimum
for workflow waits, leaving larger case-specific budgets intact.
`--quiet-time` overrides how long they observe an unwanted transfer.
With neither flag, catalog cases default to 60 and 5 seconds and
workflows keep their case-specific defaults. These switches do not change
protocol timers, socket I/O limits, subprocess limits, or the overall CI job
deadline. All browser cases use the same Chromium or Google Chrome discovery
(on macOS this includes the standard application bundles) and require Node.js.

The bundled RustleAdapter uses the public `serve` flags and REST endpoints
for readiness, creating and joining folders, and configuring known peers.
Use absolute paths because child processes run in temporary directories.
Command prefixes can contain multiple arguments and run without a shell.
Only run trusted clients and adapters.

### Directory and manifest query bounds

Both backends accept at most 1,000 paths in each `get_nodes` or `get_files`
request. Directory queries require at least one unique path, and an integral
`from` offset from 0 through 1,048,576 inclusive. A response contains at most
1,000 children across all requested paths; empty or exhausted paths consume no
child slots. Every unfinished nonempty path advances at least one child; use
its own returned `offset`, actual child count and `more` to continue.
Manifest responses contain up to 256 entries; consume `get_files_next` until
`more` is zero before starting another request. An empty manifest query
returns no entries. The Python listing client batches wider path sets into
1,000-path requests and shares one snapshot budget across all batches; the Rust
client requests the entire snapshot using one root path. These are Rustle
limits, not assumptions about third-party peer limits.

For standard-share daemon reconciliation with an existing local tree and a
different remote root, both clients walk verified `get_nodes` summaries,
reuse matching local signed subtrees and request only differing prefixes.
A changed directory's own record requires one recursive subtree query.
The reconstructed snapshot excludes local-only paths and must reproduce the
remote root before any installation. Since the Merkle digest excludes piece
availability, a digest-checked `get_have_pieces` bitlist supplies the remote
counts (including partial counts); it must agree with fetched records.
If a peer omits this summary, advertises inconsistent data, or exceeds the
128-page directory-walk budget, a new state channel uses the ordinary
full-snapshot path and verifies its root and signatures. Empty initial
syncs, advanced shares, and strict CLI snapshots still use full pulls.
No wire extension or persisted index change is required.

### Advanced-share denial interoperability

The legacy `advanced` applicant accepts the exact two-field `access/rejected`
response on the authenticated stream for its outstanding invitation. It
records `denied` and clears the invitation, preserving the result offline.
Invitation SRP proves possession of the invitation secret, not owner identity:
an unsigned refusal stops enrollment without independent proof of an owner
decision. It never grants access or changes an enrolled membership.

Rustle owners continue to send signed denials, including in the compatible
envelope. Signed replies must verify the pinned certificate and bind the
share, invitation and applicant. Incomplete or invalid proof cannot fall
back to unsigned handling. Timeouts, disconnects, expiry, missing requests
and revocation are not refusals. The exception does not apply to
`advanced-pq`, which requires both owner signatures under
[ADR 0005](adr/0005-post-quantum-advanced-sharing.md).

`v3` covers both owner directions, offline persistence and browser state.
The unsigned-owner and replacement-stream cases use explicitly reported
Python protocol fixtures, not the selected peer. Install `./python` even
for a Rust target. Signature-specific retry checks remain in `rustle`;
they do not establish post-quantum coverage. In particular,
`test_owner_redelivers_signed_denial_on_new_substream` reports `signed denial verifier`
as its peer fixture and scope in JSON and the CI Summary. A fixture-only
selection does not initialize the selected peer; mixed selections still do
for the adapter-driven cases.

### What a profile verifies

Standard cases run two real daemons over loopback with separate state,
folders and ports. Each side creates the share in turn while target and
peer identities stay fixed. Read-write tests check nested multi-piece files
by SHA-256, reverse writes, replacement, catch-up after restart and deletion.
Read-only tests with B, H or E keys exercise both roles. As owner, the target
sends files, updates and deletions to a read-only peer; this does not test
rejection of a write request. As the read-only client, the target receives
updates without propagating its local additions, replacements or deletions.
Advanced tests also check that read-only members cannot publish changes.

For direct advanced shares, run both owner directions through approval,
promotion, demotion and revocation. After restart the member must still
report revocation, retain previously received files and receive no new ones.
The Rust and Python unit tests share [synthetic invitation records](../resources/test-vectors/advanced-records.json)
in hex, without the four-byte length prefix. They cover plain and zlib
payloads, a truncated stream and trailing data.

A separate `state_notify` can arrive before the merge stream's `id`.
It grants no access. Check `peer` and `share` against the tunnel even when
an advanced `id` omits `pk`. Use the signed ACL to verify file signatures
and write grants. Standard shares require a verified writer public key.
A new reader may omit `pk` on its first request. Accept this only when the
local key matches the share. Keep the tunnel identity and manifest signature
checks in both directions.

Members advertising `tunnel_revocation=1` can receive a tunnel rejection
inside TLS. For other members the owner signals revocation during client
certificate verification. Only persist a remote rejection after verifying
the root owner's identity and receiving an explicit revocation code or
TLS `certificate_revoked` alert. A disconnect alone is inconclusive.

The same case selection includes daemon workflows and local contracts for the
selected tier. Local contracts exercise the installed CLI, HTTP API and
filesystem without importing client code. CI also runs them against the
installed wheel.

- **Management** checks API key rejection and acceptance, registration,
  unlinking without local deletion, and persistence of identity, pause
  state and known peers.
- **Local files** checks `.sync/IgnoreList` and compares `.sync/Archive`
  bytes with the HTTP listing before and after restart. It restores a
  version and checks that it syncs back to the helper peer.
- **Selective sync** checks opt-in `.rsls` placeholders, recreation after
  restart, downloads, eviction without peer deletion, remote deletion,
  local name collisions and cleanup. Transferring ordinary files with a
  remote `.rsls` name (including collisions with managed markers) belongs to
  the `rustle` profile because some peers reserve that suffix. The `v2`
  CLI case still rejects managed markers and publishes an ordinary local
  `.rsls` file under a non-reserved remote name.
- **Link hosting** starts a separate Hub, verifies its nested path,
  assets, landing page and fragment privacy, and checks complete URLs
  from JSON and the CLI. It joins a hosted read-only share and receives
  a one-time file over P2P after the Hub stops.

Check the actual transport used when testing discovery, relays or recovery.
Loopback coverage alone cannot establish WAN, NAT or third-party compatibility.

### Selecting cases

The runner includes every case in the chosen protocol profile. Use `--feature`
or `--case` for explicit diagnostics; combining them takes their intersection.
The selection does not depend on the adapters.

### Adapter classes

Select trusted adapter classes using `--target-adapter module:Class` and
`--peer-adapter module:Class`. Supply the executable paths with
`--target-command` and `--peer-command` when the adapter needs them. The bundled
`rustle_adapter:RustleAdapter` requires a Rustle Sync executable for its role.
Quote paths containing spaces; they are passed as one path, not parsed as a shell command. Modules outside this directory may be put on
`PYTHONPATH`; import only trusted code.

A peer adapter subclasses `client_adapters.PeerAdapter`. A target adapter
subclasses `TargetAdapter`, which extends the peer interface with native HTTP,
CLI, launch arguments and storage. Only the target exposes those interfaces
to scenarios. The runner wraps every assisting peer in a restricted view,
including when the same adapter class runs on both sides.

Adapters receive the role, case directory, allocated ports and their own options.
The peer provides lifecycle methods and semantic actions via
`control(action, **fields)`: share creation/joining, link creation, rescan,
publication readiness, device association, file jobs and advanced membership.
The adapter translates each action into its client's real operations. It does
not emulate the target's API, invent data, or accept an unscoped request.
Unsupported selected operations fail; they never remove cases.

| Action | Extra input | Result |
| --- | --- | --- |
| `create` | `share_format` (`ab`, `def` or `gh`) | Create in `share_dir`. Return `{"id":"local-folder-id","key":"read-write-key","read_key":"read-only-key"}`. Only read-only cases require `read_key`. |
| `join` | `share_format`, `key` | Join in `share_dir` with the supplied key. Return `{"id":"local-folder-id"}`. |
| `connect` | Local `id`, `peer_host`, `remote_port` | Persist the address for this share and return `{}`. |
| `rescan_read_only` | Local `id` | Verify the folder is registered read-only, request a rescan, and return `{}`. |
| `http` (target only) | `method`, management `path` relative to `/api/v2/`, optional `payload` | Return `{"data": ...}` or `{"http_error": <integer 400–599>}`. `TargetAdapter.http()` raises `AdapterHTTPError` with `.status` for the latter. Raw HTTP and browser cases still check the actual endpoint directly. |


Use disposable identities and generated keys. Never log keys or invitation links.
Use `--logs /private/directory` to inspect local daemon logs.

An adapter may implement `suite_context(options)` for suite-scoped resources or
`after_approval(timeout)` for member-specific lifecycle actions before the
shared role and file assertions. The ACL persistence case checks the pending
request after the owner restarts, then waits for the approved member to report
write access before creating the file. The member hook may reconnect using
existing state, so the case alone does not prove automatic reconnection.
An optional `mark_case_failed()` hook lets catalog
adapters retain local diagnostics during cleanup after a failed scenario.

#### Advanced membership actions

The same adapter handles both roles in `v3`. Use synthetic invitations
over loopback without external discovery or an invitation service.
Built-in endpoints run the same lifecycle. Each endpoint acts
as owner in turn. Roles stay fixed across restart so the suite can verify
read-only access and revocation after reopening.

| Action | Extra input | JSON result |
| --- | --- | --- |
| `advanced_create` | — | `{"id":"local share ID"}` |
| `advanced_invite` | `id`, `role: "read"`, `require_approval: true` | `{"invite":"opaque invitation"}` |
| `advanced_join` | `invite`, `peer_host`, `remote_port` | `{"id":"local share ID"}`. Enroll only, leaving approval to the owner. |
| `advanced_pending` | Owner share `id` | `{"requests":[{"id":"opaque request ID"}]}` |
| `advanced_state` | Member share `id` | Return an object such as `{"role":"read"}`. Valid roles are `pending`, `read`, `write`, `revoked`, and `denied` for a rejected pending request. A timeout or zero peers does not prove denial or revocation. |
| `advanced_set_member` | Owner share `id`, `member` (request or member ID), `action` (`approve`, `role`, `revoke`, or `deny` for a pending request), plus `role` for approval or role changes | Approval returns `{"member":"opaque approved member ID"}`. Other actions may return `{}`. |

### Reuse the catalog

[profiles.py](../e2e/profiles.py) assigns a feature and tier to each catalog scenario. Tag each CLI workflow with `@requires_version(tier, feature=...)`.
Keep test inputs and assertions in the public scenario; a driver changes
only client setup and operations. Do not fork an assertion for a client name.

Migrate any out-of-tree `--fixture-module` hooks to adapter classes. The
runner owns endpoint creation for each role, including both recovery sources.
Use `--case "*-peer-creates"` to request peer-created shares only. Owner-side
rejection remains in `v3`: it checks the owner clears the request and does not
grant access. The member-side lifecycle in `v3` covers approval, role changes,
revocation and legacy refusal. Signature-specific checks remain in `rustle`. Keep private
clients, adapter implementations, invocations and logs outside the public repository.

## Benchmark large signed-history imports

For the opt-in glibc versus jemalloc comparison using an identical Rust release
executable, distinct real peers and post-import idle measurements, see
[allocator retention benchmark](../benchmarks/allocator.md).

This opt-in benchmark creates and deletes disposable files through a real
loopback sender, then imports into an empty selective Rustle receiver with
placeholders enabled. Use release builds and the same sender and filesystem
for both runs. The default sizes are 1,000, 5,000 and 20,000 tombstones.

```sh
python3 benchmarks/measure_tombstone_import.py --sender /absolute/path/to/sender \
  --receiver /absolute/path/to/baseline --work-dir /absolute/path/on/test-disk
python3 benchmarks/measure_tombstone_import.py --sender /absolute/path/to/sender \
  --receiver /absolute/path/to/candidate --work-dir /absolute/path/on/test-disk
```

Each JSON line includes observed time to first indexed row and completed
import, Linux process peak RSS and storage writes when available, and
sampled health/file-list latency and errors. It compares signed entries
before and after a receiver restart with the sender offline, then checks
on-demand download. It does not count individual transactions or full scans;
the reported writes are process-level storage I/O, not SQLite transaction
counts. Use `--entries 32` for a smoke check, not a performance comparison.
To reproduce the tombstone-heavy workload in issue #103 more closely, pass
`--live-entries 66` in both runs. Rust imports absent tombstones and unselected
live-file metadata in transactions of at most 128 candidates, releasing the
folder index lock between batches. Placeholder reconciliation is coalesced
across the incoming update, rather than repeated for each row.


For the separate manifest-serving cursor experiment with a stopped signed history, see the [benchmark and measured results](../benchmarks/tombstone_manifest.md).

## Verify local storage

Inspect or seed internal storage only on nodes using the target implementation. Verify peers through public interfaces and observable behavior. An explicit stopped-volume handoff checks the target volume, not a separate peer’s internal storage.

Storage is an assertion within a feature, not a separate suite or a
comparison between writers. Check each target independently against the
[documented v1 contract](adr/0001-local-storage-format.md) and
[canonical SQL](../resources/sql/storage-v1.sql). The same runner checks
the result over the network or API and, where specified, reads the
stopped volume with SQLite, the filesystem and an independent decoder.
It does not call the target's storage implementation to decide if its
own output is valid.

| Feature | Examples of persisted-state assertions |
| --- | --- |
| Sync, metadata and recovery | Raw byte paths, signed tombstones, xattr fingerprints, canonical piece names/hashes, corrupt-piece negative control and resume |
| Archive and selective sync | Archived bytes and ownership stamps, retention of signed deletions and legacy files during cleanup, safe removal of owned placeholders |
| Advanced sharing, devices, jobs and diagnostics | ACL and PKCS#8 identities, linked-device records, consistent job records and service registrations, transfer staging and completion, diagnostic events |
| Migration and management | Persisted peer ID, volume locking, preservation of unknown folder fields and refusal to rewrite malformed or unsupported volumes |

The sync cases change `.sync/IgnoreList` while the daemon is running and check that remote changes and deletions leave ignored local files intact. Ordinary updates and deletions must still arrive.

The sequential complementary-source recovery case uses real signed metadata from interrupted downloads. It arranges even and odd pieces on two stopped source volumes and verifies that obsolete per-piece caches are ignored. With the publisher offline, the target must retain its first half across restart, finish from the other source alone, and report 100% after another restart.

The simultaneous complementary-source case is a **target-backed fixture**, not mixed-peer coverage: the publisher, two disposable source caches and receiver use the selected target executable. With the publisher stopped and both source routes installed together, `max_parallel_peers=2` permits two live TCP flows. Both have a byte budget smaller than their available half; before releasing either flow the receiver must have verified pieces of both parities and neither flow may have disconnected at its budget. Exact contents, the committed signature, staging cleanup and restart are checked. The sequential case remains separate.

The three replacement safety cases cap the actual downstream TCP bytes after the original has been committed. The receiver must retain its original live path while verified replacement pieces are staged. The cases exercise uninterrupted completion, abrupt receiver termination followed by restart with the publisher offline, and an independent newer local edit while the remote version is held. They check archive contents, resume traffic and the local edit's propagation to the assisting peer.

Both daemons use SQLite WAL with `synchronous=FULL` for the local state database.
The daemon keeps a connection open while it holds the exclusive volume lock,
so each durable commit does not require an immediate checkpoint.
Keep the database on a filesystem supporting SQLite local shared-memory locks;
copy the entire stopped storage volume, including any recovery sidecars, not just
the main SQLite file. Do not copy a running database file directly.

The daemon writes staged data at its final offsets in the receiving share's `.sync/<uppercase path SHA-1>.!sync` file. Hash each raw relative path component followed by a NUL, including the last component. The sparse file has no header; Rustle SQLite holds the signed metadata and durable prefix lengths. The older development-only `storage/pieces/` and `.sync/Parts/` layouts are not read. Downloads with bytes only in those old caches must fetch those bytes again; already installed files are unaffected. Final installation assembles and verifies a temporary file in the destination's own parent directory, then replaces the destination atomically.

Run `python3 e2e/run.py --feature recovery --feature metadata --target-adapter "$adapter" --peer-adapter "$adapter" --target-command "$rs" --peer-command "$py"`
to combine network and applicable format checks. Restart the same target
where testing persistence; do not swap daemons for every feature.
Use disposable data only.

The invalid-volume suite also checks that daemons without ADR 0005 support accept only records explicitly tagged `advanced` at version 1, and reject untagged or unsupported advanced share state. The stopped-volume fixture compares the database and the user file before and after refusal. The suite also verifies that invalid transfer job states, directions, stage paths and missing service registrations are rejected before startup writes, with staged files unchanged.

The selective A/B history case checks an independently decoded, authorized signature for every expected live file and tombstone before comparing the same volume after restart. The implementation suites exercise rollback and extension-field preservation by injecting faults directly into disposable SQLite volumes; the E2E job case exercises normal API and restart behavior.

Stopped Resilio imports convert the per-share index to Rustle SQLite. For supported shares, `migrate` reads complete `.!sync` ranges at their final offsets and accepts only pieces matching the signed version. A stale bitmap does not prevent reuse of verified bytes; the report counts those pieces as `recovered_unmarked_pieces` within `verified_pieces`. Incomplete or unverified ranges still need downloading. Offline migration does not modify the source index or existing staged file. Once the imported share is resumed, Rustle owns its staging file and retires it after successful installation.

For migrated selective shares, hydrated regular files and entries with reported or verified staged pieces are selected; other signed unhydrated files remain indexed without a local observation or a zero-progress transfer cache (`indexed_unhydrated_files`). Existing legacy `.rsls` markers are not treated as ordinary files. The selection is an inference from the stopped index rather than a guarantee of the original client's complete selection intent: review `selective_folders_need_review` before resuming, especially `selective_pending_without_verified_pieces`, which counts selections with no reusable verified ranges. F replicas have no selective-sync mode; an incompatible source flag is counted as `ciphertext_selective_folders_unsupported` and the imported F share remains a full ciphertext replica. The shared `test_migration_preserves_encrypted_selective_state` case generates synthetic signed D/E/F stopped indexes with hydrated, partially staged, pending-without-cache, placeholder and absent files, checks both dry-run and import reports, reads the v1 SQLite state and verifies the paused daemon after restart. It is a stopped-index fixture, not evidence of interoperability with a real Resilio snapshot.

For each imported share, explicit startup `shared_folders[].use_tracker` and `use_relay_server` values override the corresponding stopped-state per-share preferences (`sett.folder_defaults.use_tracker` and `sett.folder_defaults.use_relay`). Missing values remain disabled; the import does not infer vendor defaults or import external endpoints. The destination starts paused. Invalid explicit persisted values are rejected rather than silently dropped.

### Handoff checklist

This is a manual deployment check for the exact builds you will deploy,
not a separate automated test set.

1. Record both build revisions, the OS, filesystem and share types. Check
   each writer independently before testing a handoff.
2. Start each sequence with a fresh volume. Run Python → Rust → Python
   and Rust → Python → Rust. Stop the current daemon before each switch.
   Keep the storage directory, mounted share paths and peer addresses stable.
3. Read and write at each step. Compare persisted records, API results
   and actual file contents. Keep a separate peer online when checking
   what changes propagate.

Record the result of each applicable check and any gaps in coverage.
The automated feature tests do not certify a storage handoff between arbitrary builds.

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

These are acceptance requirements for the v1 draft. The current plaintext contract tests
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

### Stable-volume upgrade verification

Follow the [ADR 0001 upgrade contract](adr/0001-local-storage-format.md#stable-volume-upgrades).
There is no preceding stable protected-volume format yet. Component tests
verify that both implementations refuse an unsupported version without
rewriting the encrypted database. This does not verify a release upgrade.

Starting with the first stable release, keep disposable representative volumes
written by both released implementations, with the exact release versions and
test credentials recorded. On each subsequent stable release, use those
fixtures for in-place upgrade, interrupted upgrade and cross-implementation
restart, and unsupported downgrade checks. Use the shared E2E runner for
daemon behavior; current-schema fixtures cannot substitute for the previous
release's output.

## Release versions and publishing

Before the first upload, add a [PyPI pending Trusted Publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/) for `rustle-sync`. Use owner `zhongkechen`, repository `rustle-sync`, workflow `release.yml`, and environment `pypi`. If the PyPI project already exists and you manage it, add the publisher in the project's settings instead. No PyPI token is stored in GitHub. Set up the GitHub `pypi` environment and add a reviewer if your repository plan supports it.

Use a canonical SemVer tag for every GitHub Release: `vX.Y.Z`, `vX.Y.Z-alpha.N`, `vX.Y.Z-beta.N` or `vX.Y.Z-rc.N`. In `rust/Cargo.toml` omit the leading `v`; in both `python/pyproject.toml` and `python/rustle_sync/__init__.py` use the matching PEP 440 version (for example, `v0.5.0-alpha.2` maps to `0.5.0-alpha.2` and `0.5.0a2`). Beta maps to `bN`, release candidate to `rcN`. Stable tags are not marked as prereleases; alpha, beta and release candidates must be.

The [Release workflow](../.github/workflows/release.yml) checks all three source versions, the tag/ref and the GitHub prerelease flag once. Its Linux and macOS jobs run the same test actions as CI on the release commit, including Rust formatting and mixed-implementation E2E tests.

| Distribution | Required release checks |
| --- | --- |
| Standalone Linux binaries | Linux Python and Rust CI, native packaging and smoke tests on x86_64 and ARM64 |
| PyPI and crates.io | Linux Python and Rust CI, plus distribution checks or the crate dry-run |
| GHCR Python and Rust images | Linux Python and Rust CI, plus native image smoke tests on amd64 and arm64 |
| macOS Apple Silicon DMG | macOS Python implementation tests and both mixed Rust/Python E2E cells (including Rust tests), plus DMG build and verification |
| Homebrew tap (stable releases only) | Offline Homebrew checks, macOS cask/formula/service verification on self-hosted Apple Silicon and Linux formula verification, followed by an automated tap update PR in the `homebrew-tap` environment |

Configure the `master` ruleset to require **Rust CI Gate**, **Python CI Gate**, **macOS CI Gate** and **Packaging CI Gate**. Add a new gate after its first successful run so PRs that do not yet report it are not left waiting, and remove the retired **Homebrew CI Gate** once **Packaging CI Gate** is active. Enforce CodeQL separately through **Require code scanning results**, with thresholds of Error for regular alerts and High or higher for security alerts.

[Packaging CI](../.github/workflows/packaging-ci.yml) handles PR checks, path-filtered `master` push checks (including publishing the rolling `master` Python and Rust GHCR images), and manual read-only dry runs for all six packaging jobs (standalone Linux archives, Python and Rust container images, PyPI builds, crates.io dry runs and offline Homebrew checks). Linux archives and container images are tested on both architectures. PRs and manual runs never publish packages or images; only the `master` push container publish jobs receive `packages: write`.

The four gates check individual results against the [full diff](../.github/ci/required.py). Selected jobs must succeed and all others must be skipped. A Python test change alone runs Python unit tests and macOS verification, skipping Linux E2E, DMG and image builds. A Homebrew formula template change selects offline tests in Packaging CI. Editing the DMG verifier also selects the native fixture in macOS CI. Mixed changes select the union. Run `python3 -m unittest discover -s .github/ci` to check selection and dependencies.

Push workflows keep their path filters. Release checks run independently of PR selection. A failed check blocks publishing only for channels that depend on it; a macOS runner delay or test failure does not block Linux distributions or package registries. A release is not rolled back if another distribution job fails after a successful publication. The release runs on the tagged source. Changes on master do not retroactively replace the workflows for an existing tag.

| Channel | Stable release | Prerelease |
| --- | --- | --- |
| PyPI | Publishes to PyPI | Publishes to PyPI (opt in with `pip install --pre rustle-sync` or an exact version) |
| crates.io | Publishes crate | Publishes prerelease crate (opt in to the prerelease version) |
| GHCR | Publishes SemVer-tagged Python and Rust images | Publishes SemVer-tagged Python and Rust images |
| GitHub Release | Attaches verified Linux binaries and Apple Silicon DMG with checksums | Attaches verified Linux binaries and Apple Silicon DMG with checksums |
| Homebrew tap | Verifies cask/formula on macOS and Linux, then proposes a tap update PR via the `homebrew-tap` environment | Skipped |

Experimental features and prerelease packages do not establish stable compatibility guarantees. Existing GHCR master image builds continue to run independently of release gates.

Before a release, verify the proposed event locally without creating a tag or uploading:

```bash
python3 packaging/check_release_version.py
python3 packaging/check_release_version.py --tag v0.6.1 --ref refs/tags/v0.6.1 --prerelease false
python3 -m unittest discover -s e2e/tests -p test_release_version.py
```

For read-only package dry-runs or downloadable Linux build artifacts, choose the intended branch in **Actions → Packaging CI → Run workflow** (builds and checks standalone Linux archives, container images without pushing, Python distributions with strict Twine checks, `cargo publish --locked --registry crates-io --dry-run` and offline Homebrew tests; never publishes). Ordinary pushes do not publish PyPI or crates.io packages; `master` pushes touching container inputs publish the rolling `master` GHCR images. Pull requests changing release workflows or version metadata also run the selected package checks without publishing, while the regular PR CI provides compatibility tests. Create a GitHub Release only when you intend to publish it. Check that the PyPI Trusted Publisher matches the publishing workflow, `release.yml`.

## macOS runner routing

The native macOS E2E job can run on an isolated Apple Silicon self-hosted runner while the independent DMG build continues on GitHub-hosted macOS in auto mode. Explicit self-hosted mode also routes owner-initiated CI DMG builds to the isolated runner; the E2E and DMG jobs may queue on the same machine. For Homebrew-only PRs, [macOS CI](../.github/workflows/macos-ci.yml) runs only the native DMG fixture test and can use the same self-hosted runner; when macOS E2E is also selected, auto mode keeps the fixture hosted to prioritize E2E, while explicit self-hosted mode queues the fixture there as well.

For published releases, macOS compatibility checks, DMG builds and stable Homebrew validation require `self-hosted`, `macOS`, `ARM64` and the optional `MACOS_RUNNER_LABEL`. These jobs queue until a matching Mac is free, regardless of the regular CI setting `MACOS_RUNNER_MODE`. Only Ubuntu jobs get write access for attaching the DMG or proposing the Homebrew tap update PR. Install GitHub CLI on the isolated Mac and keep it clean for [Homebrew validation](../packaging/homebrew/README.md).

CodeQL scans all five languages on every pull request. Actions, JavaScript/TypeScript, Python and Rust run on hosted Ubuntu. Swift uses `autobuild` and follows the macOS runner mode below for owner-initiated pushes, manual runs and scheduled scans on `master`, and for same-repository PRs opened and triggered by the owner. Other scans use GitHub-hosted `macos-15` with Xcode 26.3.

On each eligible self-hosted Mac, install Rosetta 2 and a compatible Xcode 26 at `/Applications/Xcode.app`. Swift CodeQL sets `DEVELOPER_DIR` for the job only, so other jobs can keep using newer standalone command line tools. The pinned CodeQL version cannot trace builds on macOS 27 or with SDK 27 or Swift 6.4. Check the selected SDK and Intel compatibility in the toolchain step if extraction fails.

Self-hosted CI reuses an available Rust stable toolchain with rustfmt. If rustup is missing, it uses the existing Homebrew rustup keg or installs that formula; it installs stable and rustfmt when needed. The workflow selects the toolchain explicitly without unlinking standalone Homebrew Rust or changing the user's default channel. Native arm64 is required for both tests and packaging.

The default routing mode for ordinary CI is `auto`. For automatic selection, create a fine-grained token limited to this repository with **Administration: Read-only** and save it as the repository Actions secret `MACOS_RUNNER_READ_TOKEN`. The Ubuntu selector uses it solely to list runners; it is never passed to the Mac. With no credential, an unavailable inventory, an offline/busy runner or no matching Apple Silicon runner, the selector uses `macos-15`. An idle self-hosted runner must have the default `self-hosted`, `macOS` and `ARM64` labels. Optionally set the repository variable `MACOS_RUNNER_LABEL` to an additional label such as `rustle-macos`. Set `MACOS_RUNNER_MODE=hosted` to disable self-hosted routing or `MACOS_RUNNER_MODE=self-hosted` to select the isolated Mac explicitly without an inventory credential (this mode may queue while it is unavailable). Auto selection is a snapshot, not a reservation: another workflow can claim the runner before a job starts. Re-run with hosted mode if needed; a cancelled or failed test never counts as successful.

Use only a disposable or isolated Mac/VM without personal data, persistent credentials, access to sensitive networks or signing keys; public repository workflows may be able to target registered self-hosted runners. The owner/same-repository/event checks in the selector are defense in depth, not an isolation boundary for untrusted workflow changes. GitHub [recommends using self-hosted runners only on private repositories](https://docs.github.com/en/actions/reference/security/secure-use#hardening-for-self-hosted-runners). External fork PRs take the GitHub-hosted route in the checked-in workflow. Install Xcode Command Line Tools, Homebrew with OpenSSL 3, stable Rust and rustfmt, Python 3.13 (`brew install python@3.13`), Node and Chrome or Chromium. The self-hosted E2E job uses Python 3.13 from the runner user's PATH or Homebrew, installing the Homebrew formula if missing. It adds the standard Apple Silicon Homebrew and rustup paths for launchd services and creates a job-local virtual environment. Only GitHub-hosted machines run `actions/setup-python`; do not create or change permissions on `/Users/runner` on your Mac. Ensure the runner user can write its temporary directory and uses disposable test data. Only GitHub-hosted macOS E2E and DMG jobs use the remote Rust cache action. Self-hosted jobs reuse the persistent local Cargo registry and omit remote restore/save to avoid post-job cache timeouts; compilation, tests and artifact validation remain required.

For physical cross-host interoperability, an installed DMG and minimum supported macOS acceptance, use the [manual macOS / Linux checklist](macos-linux-acceptance.md). Same-host CI does not replace those results.

For a repeatable **manual** Windows released-client acceptance matrix (not a passing report), see the [Windows interoperability checklist](windows-released-client-acceptance.md).

[Back to the documentation index](../README.md#more-documentation)
