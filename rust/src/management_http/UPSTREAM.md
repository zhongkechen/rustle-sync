# tiny_http 0.12.0 source snapshot

The HTTP parser, request/response types and connection handling in this
directory come from the registry archive of [tiny_http 0.12.0], under its
original MIT OR Apache-2.0 terms. The two upstream license files are retained.
Registry archive checksum in our previous lockfile:
`389915df6413a2e74fb181895f933386023c71110878cd0825588928e64cdc82`.

Rustle Sync configures timeouts on accepted management sockets, not on the
listener. The management admission limit is independent of application workers;
TLS runs in connection tasks with an absolute handshake deadline. Accepted
connection read/write idle limits apply after the handshake. This does not
change Hub listener limits or supply a full absolute HTTP-request deadline.

Why this snapshot: tiny_http 0.12.0 and its upstream default branch expose no
accepted-connection hook, perform TLS negotiation in the accept thread, and
cannot apply these policies using listener-only configuration. A repository
path or git dependency published with the registry version fallback would
silently use unmodified tiny_http on `cargo install`. This source ships with
the crate. The parser and response logic were kept; local changes are scoped to
namespace/build integration and optional connection policy.

[tiny_http 0.12.0]: https://crates.io/crates/tiny_http/0.12.0
