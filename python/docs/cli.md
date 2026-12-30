# Command-line usage

English | [简体中文](cli.zh-CN.md)

The `cli`, `decrypt`, and `migrate` subcommands work identically in both the Rust and Python executables on Linux and Apple Silicon macOS. Install a released package or binary from [Quick Start](../../README.md#installation), or install the Python package from a repository checkout with Python 3.13 or later:

```sh
python3 -m pip install ./python
```

Use `rustle-sync cli` for one-off operations or `rustle-sync serve` for continuous sync. You can also run `python3 -m rustle_sync cli ...`. The CLI accepts `IPv4:port` and `[IPv6]:port`. The examples use addresses reserved for documentation. Replace them with the addresses and key files for peers you have permission to access:

```sh
rustle-sync cli --peer 192.0.2.10:36481 --key-file ./share-key list --all
rustle-sync cli --peer 192.0.2.10:36481 --key-file ./share-key pull ./download --cache ./.pieces
rustle-sync cli --peer 192.0.2.10:36481 --key-file ./share-key resume nested/demo.bin ./download ./.pieces --fallback-peer 192.0.2.11:36481
rustle-sync cli --peer 192.0.2.10:36481 --key-file ./write-key --peer-id-file ./peer.id publish ./demo.bin --remote-path nested/demo.bin
```

| Command | What it does |
| --- | --- |
| `list [--all]` | Lists and verifies the share manifest. `--all` includes entries other than regular files as well as deletion records. |
| `pull OUTPUT [--cache CACHE] [--delete]` | Downloads a directory snapshot. The piece cache can be reused on later runs. Only use `--delete` if you want remote deletion records to remove local entries. |
| `resume PATH OUTPUT CACHE [--fallback-peer HOST:PORT]` | Resumes a download for one path relative to the share. Repeat `--fallback-peer` to specify more than one alternate source. |
| `publish SOURCE [--remote-path PATH] [--replace]` | Publishes a file or directory tree. Managed selective-sync placeholders cannot be explicitly published and are omitted from directory publication. Only use `--replace` if you intend to overwrite existing entries. |
| `delete PATH [--recursive]` | Publishes a deletion record for an entry in the share. Deleting a nonempty directory requires `--recursive`. |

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

When a peer closes a v2 file channel before sending any reply, `pull` retries
that file request once on a fresh channel in the same tunnel. A partial or
invalid reply fails verification. This retry does not replay a publication or deletion.

Standard shares use `A/B` or `G/H`; encrypted shares use `D/E/F`. Device linking uses `M`. Publishing and deleting require a read-write key. An `F` replica stores ciphertext and cannot decrypt it. Keep your key file and persistent peer ID outside shared directories. Don't paste read-write keys into logs or issues. Try commands on test directories and independent copies first.


## Offline recovery from an encrypted replica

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

### Portable F recovery without daemon state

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

## Migrate a stopped client's state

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
management interface to inspect the new state and unpause explicitly when ready.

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

[Back to the documentation index](../../README.md#more-documentation)
