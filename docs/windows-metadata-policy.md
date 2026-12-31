# Windows metadata policy proposal

English | [简体中文](windows-metadata-policy.zh-CN.md)

This proposal provides the shared, inactive name/size policy for #114. It is
not a change to the existing Unix wire behavior and does not enable Windows
metadata synchronization. The mappings in this document are candidates for
Rustle Sync interoperability; correspondence with proprietary client streams
has not been established.

## Capability and safety contract

| Metadata | Initial Windows port policy |
| --- | --- |
| Ordinary file data, directories | Preserve bytes and relative wire names; verify destination-volume name/identity semantics separately (#111–#113). |
| Symlinks, junctions, other reparse points | Not automatically translated into ordinary files or published as deletes. No following a junction on an untrusted path; define safe supported link types in the filesystem port. |
| Modification and other timestamps | Preserve mtime when representable; creation/access time stays local. Use consistent precision and compare observed rounded values to avoid signing unchanged data repeatedly. |
| Read-only flag | Local access control, not a replacement for signed share permission; honor access failure and preserve local restrictive settings during replacement. |
| POSIX owner/mode bits, Windows ACL/owner/SACL | No lossy ACL conversion or privilege escalation. Keep unsupported metadata local and preserve existing local access rights on edits/replacement. |
| OS/application-managed streams (including `Zone.Identifier`) | Local only. Do not export or materialize them automatically. |
| User-owned named streams | Explicitly eligible only in the narrow namespace and size contract below and with stream rules opt-in. |

## Proposed reversible user-stream mapping

The NTFS regular file data stream and a named alternate data stream are
separate. The existing signed stream-record representation is also separate
from ordinary file paths. Never synthesize an ordinary filename containing
an ADS colon or normalize the signed wire name to force a match.

Reserve an explicit opt-in namespace of **new user-owned** streams:

- Native NTFS stream name (excluding colon and type): `rustle.user.<slug>`.
- Portable attribute name: `user.rustle.ntfs.<slug>`.
- `<slug>` is 1–96 ASCII bytes, lowercase `a-z`, digits, dots, underscores and
  hyphens, with an alphanumeric first and last byte.
- The exact native enumeration record must be `:rustle.user.<slug>:$DATA`.
  Reject the unnamed `::$DATA` stream, other types, malformed syntax, Unicode,
  mixed case, and any name outside this namespace. Do not fold or mangle
  names. A noncanonical spelling on a case-insensitive destination must be
  treated as unresolved until the native helper verifies the actual enumeration and rejects aliases.
- The existing stream payload bound is nonempty data of at most 64 KiB.
  Empty, oversized and unrepresentable metadata remain local; rejection is
  **not** evidence of a deletion.

Future activation must require the existing extended-attribute setting and
an explicit matching `.sync/StreamsList` rule for the mapped attribute, for
example `user.rustle.ntfs.app-label`. No implicit rule, no export of arbitrary
ADS, and no migration or overwriting a conflicting preexisting attribute.
Both implementations must honor the rule before reading/writing a stream and
must preserve original signed names. Older Unix clients already use ordinary
attribute names; until integrated, this proposal does not change their meaning.

## Observation contract

A stream missing from a failed/incomplete enumeration, unsupported volume,
denied open, renamed/replaced file, or size rejection is **unknown**. A future
port may sign a named-stream tombstone only after explicit positive evidence
of absence on the verified same ordinary file identity, using an API that can
distinguish missing stream from inaccessible file/volume. Do not abort unrelated
file scanning because one stream cannot be represented. Do not delete an
alias or convert a stream to an ordinary file as a fallback.

## Native helper (development only)

Both implementations now expose an inactive NTFS helper. It accepts an
ordinary drive-absolute local NTFS file, preflights reparse/offline attributes
and holds ordinary directory and file handles denying delete sharing. A
reopen can require the same exact parent and file volume/file IDs. An
enumeration uses a bounded 1 MiB handle query; owned stream values must be
nonempty and at most 64 KiB. Invalid owned values, ASCII case aliases,
sharing violations, incomplete enumeration and unsupported volumes return
errors rather than absent attributes. The read opens the named stream
without write/delete sharing and rechecks identity and size. Unowned
streams are not returned or changed. New streams use create-new semantics
rather than resolving an existing case alias.

The write and remove helpers are for **private, caller-owned staging files
only**, with no concurrent namespace writers, not live synchronized files.
They refuse hardlinked staging files, use validated named-stream handles,
flush and verify writes, and remove only the selected stream. On failure
discard the stage; these operations do not atomically replace a live file,
authorize a share root, or preserve existing destination ACLs. The caller
must still enforce the opt-in StreamsList rules and existing signed metadata
and deletion protections before publication.

The native Windows CI fixture exercises add/edit/remove, complete enumeration,
unreadable and invalid values, hardlinks, case aliases, replacement identities,
unchanged ordinary bytes and a separate local-only stream, and reads in a
fresh process with the retained identity. The Linux tests check that the
mapped xattr name works on a real disposable file. These are primitive
checks, not transfer tests. Integration still requires #111–#113, verified
share roots, storage observations, cross-language NTFS and Unix peers,
actual permission and unsupported-volume acceptance, full daemon restart/
handoff, and local access-rights preservation.
