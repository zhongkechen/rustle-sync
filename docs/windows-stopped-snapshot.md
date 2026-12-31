# Windows stopped snapshot input preflight (development only)

English | [简体中文](windows-stopped-snapshot.zh-CN.md)

This is an isolated follow-up for [#532](https://github.com/zhongkechen/rustle-sync/issues/532),
not a supported Windows migration or offline-decrypt runtime. Use disposable
stopped snapshots.

The SQLite opener only supports ordinary absolute local-drive paths on Windows.
UNC, network-mapped drives, verbatim/device names, relative paths, dot components,
short-name spellings containing `~`, reserved names, streams, reparse points,
and trailing dot/space aliases are rejected. Spaces, Unicode, and literal
`#` and `%` are allowed; SQLite URI escaping preserves their meaning.
The main file and any required companion index must both be submitted to
the preflight, including their individual WAL and rollback-journal checks.

For the future CLI integration, validate source and mapped share directories
and the requested new/empty output before creating any stage. The new
preflight compares complete native volume-serial/FILE_ID_INFO identities for
existing entries and ancestors (including the output parent when the output
does not exist). It rejects source/output overlaps, aliased main/companion
files, duplicate case-insensitive `--map OLD=NEW` sources, and overlapping
mapped targets. The old path need not exist, but the new target must be an
existing directory. Paths must be ordinary absolute local-drive spellings.
For example, the intended mapping argument and output spelling in PowerShell
are:

```powershell
$mapping = 'D:\Old Shares\Pictures=E:\Pictures # % 雪'
$output = 'C:\Rustle import\new state'
```

The caller must verify that OLD is present in the stopped state, supply every
discovered source and database path, and invoke the preflight before creating
staging or output. These are syntax examples, **not** instructions to run a
Windows migration today. The preflight does not create directories, open
SQLite for writes, or retain path handles. It only applies to quiescent,
trusted snapshots, not adversarial concurrent path modification.

The existing native Windows snapshot probe now also tests real SQLite
main/companion files, case aliases, duplicate mapped paths, hard-linked DBs,
pending companion WAL, unchanged bytes, and immediate directory move after
the preflight/read-only openers return. Native installed-CLI dry-run/import/
decrypt, pause/selective-state/staged-piece parity and UNC support remain open.
