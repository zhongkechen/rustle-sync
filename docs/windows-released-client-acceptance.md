# Windows released-client interoperability acceptance

English | [简体中文](windows-released-client-acceptance.zh-CN.md)

This is a **manual acceptance procedure, not a passed test report**.
Milestone `0.7` covers native single-host tests on existing runners, including
the Rust/Python pairings in [#120](https://github.com/zhongkechen/rustle-sync/issues/120).
Cross-OS peer tests (`linux-windows` and `macos-windows`) are deferred beyond
`0.7` in [#563](https://github.com/zhongkechen/rustle-sync/issues/563), and
multi-host or additional-infrastructure labs are tracked in
[#566](https://github.com/zhongkechen/rustle-sync/issues/566). Native Rustle
Sync synchronization on Windows is not yet supported. An executable that only
prints help/configuration and refuses `serve` is a **blocked prerequisite**,
not a successful peer.

Use an authorized, independently installed released Resilio Sync build of
a supported version and edition. Record the exact version, build and
entitlement actually tested; do not copy binaries, credentials or licensing
material into the repository. A `v2` or `v3` selection describes the
[capability baseline](development.md#end-to-end-tests), not the installed
client version, entitlement, or evidence of real participation.

## 1. Set up isolated hosts and describe the endpoints

Use two independently controlled hosts or isolated VMs on a trusted private
lab network. Test the released client on Windows with Rustle Python and
Rust targets separately:

| Rustle target | Released client | Purpose and scope |
| --- | --- | --- |
| Windows x64, local NTFS | Separate Windows host, NTFS | Windows-to-Windows acceptance, reported separately (multi-host lab tracked under [#566](https://github.com/zhongkechen/rustle-sync/issues/566)) |
| Linux, specified filesystem | Windows, NTFS | Cross-OS protocol behavior, deferred beyond `0.7` under [#563](https://github.com/zhongkechen/rustle-sync/issues/563) |
| macOS, specified APFS behavior | Windows, NTFS | Cross-OS protocol behavior and name handling, deferred beyond `0.7` under [#563](https://github.com/zhongkechen/rustle-sync/issues/563) |

Run each cell for both Rustle implementations and every supported reference
version/edition you claim. Repeat for other OS builds or filesystems separately.
Record actual artifact version, Windows build, architecture, filesystem
and edition from the locally installed clients; use an independent local
account and state volume for each daemon. Do not use production shares,
user profiles, public Wi-Fi, live volume handoff, or a public runner with
third-party licenses. For cross-host topology and Mac/Linux setup see
[the physical acceptance checklist](macos-linux-acceptance.md).

In an ordinary Windows account, make a fresh disposable directory and an
empty test share (use separate directories for the two endpoints):

```powershell
$Lab = Join-Path $env:TEMP ("rustle-interop-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $Lab | Out-Null
$Share = Join-Path $Lab "share"
New-Item -ItemType Directory -Path $Share | Out-Null
$State = Join-Path $Lab "state"
New-Item -ItemType Directory -Path $State | Out-Null
$Cli = "C:\path\to\installed\rustle-sync.exe" # replace with actual absolute path
& $Cli --version
```

On a Windows reference endpoint use its ordinary UI to create/join a
disposable share; use the released build's supported features and permissions.
On a native Rustle target, when available, start the installed executable in
the foreground with that target's own absolute paths, an unused loopback
management port and an explicit lab sync address. The following IP is
documentation-only; replace it with the actual isolated interface:

```powershell
& $Cli serve --storage $State --listen 192.0.2.10:36481 --http 127.0.0.1:19190
```

Keep management local and authenticated as appropriate. Do not expose
management to peers or disable security software. Restrict the peer port
to the lab; close it when finished. Explicitly configure the discovery
mechanism under test. Begin with known-host TCP, if supported on both sides,
and other discovery paths disabled. For LAN, Tracker, Relay or uTP tests,
repeat using only the intended mechanism when supported and record the
observed transport on the Rustle side. A connection or file appearing
through fallback is not proof of the intended path.

## 2. Run the matrix

Create fresh test keys, empty shares and new state for each case and role.
Exchange keys only through a private, authorized local channel. Verify exact
file contents using independent hashes, not a progress indicator. Keep
hashes and raw local state private and record whether the checks passed.
For example, use PowerShell to create a small synthetic Unicode file and
verify its digest at the other peer:

```powershell
$Name = "test-" + [char]0x6587 + "-" + [char]::ConvertFromUtf32(0x1F680) + ".txt"
$File = Join-Path $Share $Name
[IO.File]::WriteAllBytes($File, [Text.Encoding]::UTF8.GetBytes("synthetic test data"))
Get-FileHash -Path $File -Algorithm SHA256
```

For each matrix row use the indicated direction and record positive checks
**and** absence/non-mutation checks. Where a row is “both”, exercise both
directions using disposable data in the same role setup, or separate fresh
shares for role changes.

| Case | Exercise and evidence |
| --- | --- |
| A/B read-write | Create/update on both peers, require exact bytes on the other; delete one disposable file on each side, verify corresponding deletions and unaffected siblings. |
| A/B read-only, Rustle receiver | Reference owner publishes and deletes. Rustle receives correctly; an attempted writable change/deletion on Rustle cannot alter the owner's file. Verify after restart. |
| A/B read-only, reference receiver | Reverse roles and repeat; verify Rustle's owner state and on-disk non-publication. |
| Unicode, rename and delete | Create non-ASCII/BMP/non-BMP and composed/decomposed names where representable. Measure destination volume behavior rather than assuming case sensitivity; test case-only rename using a temporary intermediate if needed, delete individually and verify distinct unrelated names/bytes are preserved. Record an unsupported name as such, never silently normalize. |
| Interrupted transfer | Use a deterministic multi-piece file. Interrupt a transfer before completion in each direction; inspect old destination or its absence, restart and resume. Require exact final hash and durable evidence of previously verified piece reuse, not just eventual download. |
| D/E encrypted (when supported) | Exchange owner/read roles and verify authorized plaintext, read-only non-publication, names and restart. |
| F replica, Rustle receiving or released client receiving (when supported) | Run each role separately; ensure F stores ciphertext only and cannot recover plaintext with the F key. Verify authorized recovery from a consistent stopped copy on a trusted D/E node. Never place D/E credentials on the F storage machine. |
| Selective sync (when supported) | Enable selective mode, select/download and evict a file on each applicable recipient. Verify local availability and owner bytes; eviction cannot become a shared deletion. |
| Advanced shares (when supported) | Exchange owner/member roles; approve read/write, change to read-only, revoke and verify authorization after restart; denied operations must not grant access. |
| Linked devices (when supported) | Link using the proper device-group capability; verify folder list convergence, and local disconnect preserving the other endpoint's data. |
| One-time transfer (when supported) | Send a synthetic multi-file job in each direction, verify hashes, job expiry and absence of unauthorized access. |

For **every** row, also check real endpoints are running, the observed
route, exact affected and unaffected filesystem entries, Rustle index/state
and restart convergence. Use the Rustle target's own management API/UI and
[documented v1 storage contract](adr/0001-local-storage-format.md) for local
index evidence; do not assert that the released peer has Rustle's API or
formats. Stop before inspecting a consistent copy of Rustle state and
independently inspect the expected signed records/tombstones. Never alter
the databases of a running client.

## 3. Record declared outcomes without secrets

A small report helper builds the canonical 72-row matrix and validates its
structure. It does **not** launch, observe or authenticate endpoints, run
the cases or certify a result. Each record starts as `not-run`.

```powershell
python e2e/windows_interop_acceptance.py --template > windows-interop.json
# Edit the disposable report as cases are actually run.
python e2e/windows_interop_acceptance.py --check windows-interop.json
python e2e/windows_interop_acceptance.py --check windows-interop.json --scope windows-windows --require-complete
python e2e/windows_interop_acceptance.py --check windows-interop.json --scope cross-os --require-complete
```

Use PowerShell 7 for UTF-8 redirection or explicitly write the report as
UTF-8 without BOM. The first check validates only declared data. Use
`--scope windows-windows --require-complete` to evaluate the Windows-to-Windows
rows separately (24 rows, 10 required), and `--scope cross-os --require-complete`
for the deferred cross-OS rows tracked under `#563` (48 rows, 20 required).
Omitting `--scope` checks all 72 rows together. Each scoped completion check
returns nonzero until all mandatory rows in that scope are marked passed and
each optional row is either passed or genuinely unsupported by the observed
build/edition. An incomplete report is normal until the Windows runtime and
lab exist.

- For **passed**, record the actual declared endpoint category `both-real`,
  Rustle and released-client version/build, edition, OS build, architecture,
  filesystem, observed route and every named observation in that row.
  Do not set these flags until independently observed.
- Use **failed** for actual failed assertions, **blocked** for missing
  prerequisites, and **not-run** for unexecuted cases.
- Optional cases may be **unsupported** only after recording the actual
  released build and edition and checking its documented entitlement or
  availability. Required ordinary cases cannot be marked unsupported.
- Use **fixture-only** or **rustle-only** to label protocol simulations or
  Rustle-only checks. Neither counts as released-client success.
  The report helper cannot determine if a declaration is truthful.

Keep local notes private; publish only sanitized versions, case roles,
OS/filesystem, route, results and limitations. Never include binaries,
license data, device/share IDs, credentials, real share paths, complete
links, endpoint commands, raw captures, or unredacted logs. Do not commit a
report fabricated from the template. The current template contains **zero
successful native reference-client results**. Keep deferred cross-OS rows
marked `not-run` until executed under [#563](https://github.com/zhongkechen/rustle-sync/issues/563).
