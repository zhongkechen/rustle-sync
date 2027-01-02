# CLI command reference

English | [简体中文](cli-reference.zh-CN.md)

Part of the [documentation index](../README.md#more-documentation). The command shapes below are
shared between the Rust and Python 0.6.1 executables on supported Linux and
Apple Silicon macOS. Rust also exposes a
`help` subcommand at the top level and under `cli`; `--help` works in both.
See [installation](installation.md#choose-an-installation) and the
[configuration guide](configuration.md) for practical context.
An option shown under `cli` goes before the operation (for example `list`);
operation flags follow that operation. The examples are for disposable tests
and reserved documentation addresses, not real production data.

```sh
rustle-sync --version
rustle-sync serve --help
rustle-sync cli resume --help
```

## General

To install the Python CLI from a repository checkout, use Python 3.13 or
later and run from the repository root:

```sh
python3 -m pip install ./python
```

You can also invoke one-shot commands as `python3 -m rustle_sync cli ...`.

| Argument | Default | Meaning |
| --- | --- | --- |
| `-h, --help` | — | Show help for the chosen command or subcommand; exits without opening state. |
| `-V, --version` | — | Print installed executable version and exit. Specify at the top level. |

## Continuous daemon: serve

| Argument | Default | Meaning |
| --- | --- | --- |
| `--config FILE` | — | Read startup JSON/JSONC; see the [configuration guide](configuration.md). |
| `--storage DIR` | .rustle-sync | Persistent state volume, one running node per directory. Overrides JSON storage_path. |
| `--listen HOST:PORT` | 0.0.0.0:0 | Peer TCP listener, 0 auto-selects a port. Overrides JSON address and port. |
| `--http HOST:PORT, --webui.listen HOST:PORT` | 127.0.0.1:8888 | Management HTTP(S) listener, not peer listener. Remote binding requires credentials, except for the official container images. |
| `--interval SECONDS` | 600 | Periodic scan interval, 0.1–86400; overrides folder_rescan_interval. |
| `--max-parallel-peers N` | 10 | 1–16 simultaneous outgoing peers per share; overrides JSON. |
| `--link-url URL, --link-domain URL` | — | HTTP(S) share-link landing URL; link-domain is the legacy alias. A bare hostname uses HTTPS and /link. |
| `--dump-sample-config` | off | Print a commented JSONC example and exit. Doesn't start a daemon. |
| `--print-config` | off | Validate and print the config JSON, not effective settings; may contain secrets. Exits without opening state. |
| `--verbose` | off | More diagnostics. Review local logs for secrets before sharing them. |

## Discovery and Relay: hub

| Argument | Default | Meaning |
| --- | --- | --- |
| `--tracker HOST:PORT` | 0.0.0.0:3000 | Tracker listener. |
| `--relay HOST:PORT` | 0.0.0.0:3001 | Relay listener. |
| `--conf HOST:PORT` | 127.0.0.1:8080 | HTTP configuration and landing page listener; use a TLS proxy for public links. |
| `--dht HOST:PORT` | — | Opt-in UDP DHT bootstrap listener. Does not enable peer DHT settings by itself. |
| `--public-host HOST` | bind-derived | Advertised IPv4 or hostname, not a listening address; wildcard defaults to loopback. |
| `--public-host6 HOST` | — | Additional advertised IPv6, emitted as addr6. |
| `--refresh SECONDS` | 3600 | Requested sync.conf refresh in seconds. |
| `--peer-ttl SECONDS` | 600 | Tracker peer registration expiry in seconds. |
| `--no-tracker` | off | Disable the Tracker listener. |
| `--no-relay` | off | Disable the Relay listener. |
| `--no-conf` | off | Disable HTTP, including config and landing pages. |
| `--link-path PATH` | /link | Additional landing path; must be an HTTP path. |
| `--no-link` | off | Disable landing pages while retaining /sync.conf if HTTP is enabled. |
| `--verbose` | off | Increase diagnostic verbosity. |

## One-shot peer operations: cli

Use `rustle-sync cli` for one-off operations or `rustle-sync serve` for continuous sync.

| Argument | Default | Meaning |
| --- | --- | --- |
| `--peer HOST:PORT` | required | Peer synchronization address, IPv4/hostname or [IPv6]:port. |
| `--key-file FILE` | required | File containing one authorized share key; keep it outside shared files and private. |
| `--peer-id-file FILE` | — | Persist or reuse the 20-byte peer identity. Keep private and unique for this CLI identity. |
| `--docker-network NAME` | — | Use an internal Docker network for the CLI relay; ordinary external networks are refused. Requires a working Docker environment and relay image. |

Standard shares use `A/B` or `G/H`; encrypted shares use `D/E/F`. Device linking uses `M`. Publishing and deleting require a read-write key. An `F` replica stores ciphertext and cannot decrypt it. Keep your key file and persistent peer ID outside shared directories. Don't paste read-write keys into logs or issues. Try commands on test directories and independent copies first.

## Read a signed manifest: cli list

| Argument | Default | Meaning |
| --- | --- | --- |
| `--all` | off | Include directories, symlinks, xattrs and deletion tombstones. Default lists only live regular files. |

List and verify the share manifest.

Both executables emit the same tab-separated listing on stdout, without
connection diagnostics. `list` returns only live regular files, with columns
`PATH	SIZE	HAVE/PIECES` (size in bytes and counts of available/total pieces).
`list --all` returns `TYPE	STATE	PATH	SIZE	HAVE/PIECES`, with
`file`, `dir`, `symlink` or `xattr` types and `live` or `deleted` states.
Symlink rows append a tab and `-> TARGET`. Rows are sorted by the complete
logical byte path. Paths and targets use quoted UTF-8 strings: printable Unicode
remains readable, while tabs/newlines, quotes, control and directional characters,
selected invisible spaces, and invalid UTF-8 bytes (the latter as `\udcXX`) are
escaped, preserving distinct paths and one line per row. For example, a symlink row is:

```text
symlink	live	'alias'	0	0/0	-> 'note.txt'
```

## Download a snapshot: cli pull

| Argument | Default | Meaning |
| --- | --- | --- |
| `OUTPUT` | required | Local destination directory; test with disposable output first. |
| `--cache DIR` | — | Persistent verified piece cache for large-file downloads. Share only between retries of the intended operation. |
| `--delete` | off | Apply remote deletion records to local output; destructive to matching files and empty directories. Leave off unless intended. |

Download a directory snapshot and retain the piece cache for later runs.

When a peer closes a v2 file channel before sending any reply, `pull` retries
that file request once on a fresh channel in the same tunnel. A partial or
invalid reply fails verification. This retry does not replay a publication or deletion.

## Resume a single file: cli resume

| Argument | Default | Meaning |
| --- | --- | --- |
| `NAME OUTPUT CACHE` | required | Relative wire path, local output directory and persistent verified piece-cache directory; keep cache across retries. |
| `--fallback-peer HOST:PORT` | — | Repeat for additional sources serving the same signed file version. |

## Publish a file or tree: cli publish

| Argument | Default | Meaning |
| --- | --- | --- |
| `SOURCE` | required | Local file, supported symlink or directory; requires a writable share. Managed selective-sync placeholders cannot be explicitly published and are omitted from directory publication. |
| `--remote-path PATH` | source basename | Optional relative path on the share; use a test path rather than existing valuable data. |
| `--replace` | off | Explicitly permit replacement of an existing live file/path. Without it the CLI refuses such replacement. |

## Publish a deletion: cli delete

| Argument | Default | Meaning |
| --- | --- | --- |
| `PATH` | required | Relative path within the share. Sends a signed deletion to the peer; it can propagate to other nodes. |
| `--recursive` | off | Required for a nonempty directory; permits deleting the whole tree. Confirm the exact destination and backup first. |

## Import stopped state: migrate

| Argument | Default | Meaning |
| --- | --- | --- |
| `SOURCE OUTPUT` | required | Stopped original state directory containing sync.dat and new/empty output state directory. Preserve a consistent source snapshot. |
| `--config FILE` | — | Optional original startup JSON; importer reads only supported settings. |
| `--map OLD=NEW` | — | Map an absolute source share path to a copy at its new location. Repeat for different shares. |
| `--dry-run` | off | Preview validation/report without keeping new state. Inspect the report before importing. |

### Migrate a stopped client's state

Stop the original client cleanly. Keep a consistent snapshot of its state directory
and share directories, including their hidden per-share metadata directories.
The importer opens the original databases read-only and never starts a network
session. It does not use an uncheckpointed SQLite WAL. Never run both clients
against the same share directories at once.

```sh
rustle-sync migrate ./original-state ./new-state --dry-run
rustle-sync migrate ./original-state ./new-state
rustle-sync serve --storage ./new-state
```

The output's parent must exist, and the output must be new or empty. Optional
`--map /old/share=/snapshot/share` remaps a share to its snapshot location;
it can be repeated. Optional `--config ./original.json` reads supported settings
such as known hosts and transfer limits from the original startup JSON.
Both implementations preserve a valid source device ID or generate one if it is
missing or invalid, and save it before making the new state available. Use the
management interface to inspect the imported state, which starts paused, and
unpause explicitly when ready.

The importer handles compatible standard and encrypted shares, verifies signed
index records, and rehashes partial bytes before retaining any complete piece.
It does not trust availability flags without matching content. The JSON report
counts skipped folders, unverified index rows, retained pieces and rejected
pieces. Read-only shares without a verified public key import configuration
only. Selective shares require review; only verified local files and entries
with download progress are selected automatically. The new state treats legacy
`.rsls` placeholders as internal rather than publishing them as files. Advanced ACL shares, device
identity shares, extended attributes, original archive indexes, transfer jobs,
credentials and licenses are not migrated. Keep the original snapshot as a fallback.

## Recover a stopped encrypted replica: decrypt

| Argument | Default | Meaning |
| --- | --- | --- |
| `--key-file FILE` | required | File containing D or E recovery key. F key alone cannot decrypt; keep secret on a trusted recovery host. |
| `--public-key-file FILE` | — | Hex Ed25519 signing public key for E-key split-index recovery, required for that mode. Must match the share. |
| `DATABASE ENCRYPTED_FOLDER OUTPUT` | required | Local state directory, SQLite/main split database, or .sync/Recovery; local ciphertext directory; and new/empty output directory. Verify on independent copies. |

For the Windows stopped-snapshot foundation, the isolated SQLite reader accepts
ordinary absolute Unicode local-drive paths, including spaces, `#` and `%`.
It rejects UNC/device/verbatim paths, relative paths, ambiguous name components,
reparse points and non-empty or non-regular recovery sidecars. The reader uses
read-only immutable SQLite; it does not lock out concurrent writers. Only
supply a clean stopped snapshot. This is not native Windows `migrate` or
`decrypt` support: alias-aware source/output overlap, mapped paths, and
full import/decrypt acceptance remain tracked in #532.

### Offline recovery from an encrypted replica

Stop the client cleanly, then use a consistent copy of both the ciphertext folder
and its database. Run on a trusted machine: the D or E key and the exported
plaintext should never be left on an untrusted storage node.

```sh
rustle-sync decrypt --key-file ./recovery-key ./state/rustle-sync.sqlite3 ./ciphertext ./recovered
```

For a split-format replica, pass the share's main `.db`; keep its matching
`.files.db` next to it and preserve the ciphertext folder's `.sync/ID`.
The destination's parent must exist, and the destination must be new or empty.
The command reads only local state, does not modify the replica, and only
publishes the output directory after recovery succeeds. It restores live
files and directories, including empty files, and relative symlinks that stay
inside the output. It does not restore deleted versions or incomplete files.
Database-backed recovery from a Rustle Sync v1 SQLite database also restores
supported extended attributes on filesystems that support them (reporting any
skipped attributes when the destination filesystem does not); split-format
database recovery and portable `.sync/Recovery` recovery skip extended
attributes. An F key alone cannot decrypt.

Recovery verifies each split index entry's Ed25519 manifest signature. A D key supplies
the signing public key. For an E key with a split database, pass
`--public-key-file ./signing-public.hex` with the share's 32-byte Ed25519 signing public
key as 64 hexadecimal characters. It must match the E key's share identity. A v1 database
can still supply its stored public key. Unsigned split indexes cannot be restored. A valid
signature does not establish that the snapshot is complete or current.

#### Portable F recovery without daemon state

Both implementations publish committed F-replica ciphertext and signed
wire entries to `.sync/Recovery/` during a completed local scan. Before stopping
a replica, allow a full rescan after synchronization and check that
`.sync/Recovery/CURRENT` selects the intended generation. A failed publication
does not replace the previous selection. Copy the complete
`.sync/Recovery/` directory to a trusted device, preserving its location inside
the replica directory. No daemon database, local volume unlock credential or
mutable ciphertext files are needed:

```sh
rustle-sync decrypt --key-file ./recovery-key ./ciphertext/.sync/Recovery ./ciphertext ./recovered
```

A D or E key is required; the stored verification key must match that share.
The command checks signatures, signed ciphertext piece hashes, local block
digests and restored plaintext hashes. It refuses invalid selectors,
signatures, missing blocks and corrupt data without publishing partial output.
Portable recovery skips extended attributes; if you need them, retain the
Rustle Sync state database and use database-backed recovery above.
F authenticates individual signed entries, not their global inventory;
an untrusted copy may omit records or replay older signed records or
generations. Keep separate trusted backups of recovery generations.
The index is bounded to 16 MiB and the bencode node limit. An incomplete
replica or failed publication retains the previous generation, if any.
At least one signed entry is required. Immutable blocks are retained without
automatic garbage collection, so reserve disk space for history.

## Representative operation patterns

Create the directories and use real keys/addresses only on an authorized
test share. Keep key files outside the shared directory; do not put strings
containing actual keys in shell history.

```sh
# A read-only listing
rustle-sync cli --peer 192.0.2.10:36481 --key-file ./test-read-key list --all
# Download without deleting local files
rustle-sync cli --peer 192.0.2.10:36481 --key-file ./test-read-key pull ./download --cache ./pieces
# Resume a file from one or more authorized sources
rustle-sync cli --peer 192.0.2.10:36481 --key-file ./test-read-key resume nested/demo.bin ./download ./pieces --fallback-peer 192.0.2.11:36481
# Publish to a new path, without replacement
rustle-sync cli --peer 192.0.2.10:36481 --key-file ./test-write-key --peer-id-file ./peer.id publish ./demo.bin --remote-path test/demo.bin
# Preview migration; prefer the preview before writing new state
rustle-sync migrate ./stopped-state ./new-state --dry-run
# Trusted local recovery with a D/E key, using consistent stopped copies
rustle-sync decrypt --key-file ./test-recovery-key ./state ./ciphertext ./restored
```

For the Hub, test HTTP configuration and landing page explicitly in separate
terminals:

```sh
rustle-sync hub --tracker 127.0.0.1:3000 --relay 127.0.0.1:3001 --conf 127.0.0.1:8080 --link-path /shares/open
curl -fsS http://127.0.0.1:8080/sync.conf
curl -fsS http://127.0.0.1:8080/shares/open -o /dev/null
```

An HTTP config response is not proof of actual Tracker/Relay transfers. See
[Hub deployment](rustle-sync-hub.md), [installation and deployment](installation.md),
[offline recovery](#offline-recovery-from-an-encrypted-replica),
and [migration limitations](#migrate-a-stopped-clients-state).
The ordinary read-only CLI does not grant write access: only a writable key
permits publication/deletion. Do not assume imported, recovered or copied
state is globally complete or current; compare it against a trusted source.

### Text encoding

Configuration JSON/JSONC and textual key files use strict UTF-8. One leading
UTF-8 BOM is accepted; CRLF and LF line endings are accepted. UTF-16 and
malformed UTF-8 are rejected, even inside JSONC comments. Key tokens themselves
remain ASCII; the peer-ID file keeps its separate raw-byte or legacy hexadecimal format.
CLI inspection and list output are UTF-8 without a BOM, with LF line endings,
including when redirected to a file or pipe. PowerShell 7.4+ native stdout
redirection preserves these bytes; older shells may transcode output themselves.
Native Windows verification currently covers installed CLI inspection only;
synchronization, daemon startup and migration remain unsupported on Windows.
