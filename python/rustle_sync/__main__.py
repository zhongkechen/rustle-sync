# SPDX-License-Identifier: MPL-2.0

"""Command-line entry point for direct standard (A/B, G/H), encrypted (D/E/F), and master (M) share operations."""

import argparse
import binascii
import logging
import os
import sys
from pathlib import Path

from . import __version__, _require_sync_platform


def _entry_kind(entry_type):
    if entry_type == 1:
        return "file"
    if entry_type == 2:
        return "dir"
    if entry_type == 3:
        return "symlink"
    if entry_type == 5:
        return "xattr"
    return f"type={entry_type}"


def _entry_state(state):
    if state == 1:
        return "live"
    if state == 2:
        return "deleted"
    return f"state={state}"


def _quoted_name(path):
    # Preserve complete UTF-8 names for existing CLI consumers, while
    # escaping bytes that cannot be decoded and characters that would
    # obscure a row boundary or reorder its display.
    name = os.fsencode(path).decode("utf-8", "surrogateescape")
    quote = '"' if "'" in name and '"' not in name else "'"
    escapes = {"\\": r"\\", "\t": r"\t", "\r": r"\r", "\n": r"\n", quote: "\\" + quote}
    parts = [quote]
    for ch in name:
        cp = ord(ch)
        if ch in escapes:
            parts.append(escapes[ch])
        elif (cp < 0x20 or 0x7f <= cp <= 0xa0 or cp in (0xad, 0x61c, 0x1680, 0x180e, 0x3000, 0xfeff)
              or 0x2000 <= cp <= 0x200f or 0x2028 <= cp <= 0x202f or 0x205f <= cp <= 0x206f
              or 0xdc80 <= cp <= 0xdcff):
            parts.append(f"\\x{cp:02x}" if cp <= 0xff else f"\\u{cp:04x}")
        else:
            parts.append(ch)
    parts.append(quote)
    return "".join(parts)


def _build_parser():
    parser = argparse.ArgumentParser(
        prog="rustle-sync",
        description="Rustle Sync CLI, persistent daemon, and self-hosted discovery/relay hub.",
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    top = parser.add_subparsers(dest="command", required=True)

    hub = top.add_parser(
        "hub",
        help="Run a self-hosted TCP Tracker, Relay, sync.conf and share-link hub",
        description="Run a self-hosted TCP Tracker, Relay, sync.conf and share-link hub",
    )
    hub.add_argument("--tracker", default="0.0.0.0:3000", help="TCP Tracker bind host:port, default 0.0.0.0:3000")
    hub.add_argument("--relay", default="0.0.0.0:3001", help="TCP Relay bind host:port, default 0.0.0.0:3001")
    hub.add_argument("--conf", default="127.0.0.1:8080", help="HTTP /sync.conf and /link bind host:port, default 127.0.0.1:8080")
    hub.add_argument("--dht", default=None, help="Optional UDP BEP-5/BEP-32 DHT bootstrap bind host:port (e.g. 0.0.0.0:6881)")
    hub.add_argument("--public-host", help="Advertised IPv4/hostname written into /sync.conf")
    hub.add_argument("--public-host6", help="Optional advertised IPv6 written into /sync.conf as addr6")
    hub.add_argument("--refresh", type=int, default=3600, help="sync.conf refresh interval in seconds")
    hub.add_argument("--peer-ttl", type=float, default=600.0, help="Tracker peer registration TTL in seconds")
    hub.add_argument("--no-tracker", action="store_true", help="Disable TCP Tracker server")
    hub.add_argument("--no-relay", action="store_true", help="Disable TCP Relay server")
    hub.add_argument("--no-conf", action="store_true", help="Disable the hub HTTP listener")
    hub.add_argument("--link-path", default="/link", help="Custom HTTP landing path, default /link")
    hub.add_argument("--no-link", action="store_true", help="Disable link landing pages but retain /sync.conf")
    hub.add_argument("--verbose", action="store_true")

    serve = top.add_parser(
        "serve",
        help="Run a persistent standard/encrypted share node",
        description="Run a persistent standard/encrypted share node",
    )
    serve.add_argument("--config", type=Path, help="Configuration JSON")
    serve.add_argument("--storage", type=Path, help="Directory for persistent node and folder state")
    serve.add_argument("--storage-protection", choices=("auto", "plain", "encrypted"), default="auto",
                       help="Local storage protection mode (default: auto)")
    serve.add_argument("--link-url", help="Full public landing URL, e.g. https://links.example.com/shares/open")
    serve.add_argument("--link-domain", help="Legacy spelling of --link-url; a bare hostname uses HTTPS and /link")
    serve.add_argument("--http", "--webui.listen", help="Management HTTP host:port, default 127.0.0.1:8888")
    serve.add_argument("--listen", help="Peer TCP host:port, default 0.0.0.0:0")
    serve.add_argument("--interval", type=float, help="Seconds between periodic folder scans (default: 600)")
    serve.add_argument("--max-parallel-peers", type=int, metavar="N",
                       help="Maximum concurrent outgoing peers per share (1-16; default: 10)")
    serve.add_argument("--dump-sample-config", action="store_true",
                       help="Print a commented sample configuration JSONC file and exit")
    serve.add_argument("--print-config", action="store_true",
                       help="Parse and validate --config (stripping JSONC comments), print standard JSON, and exit")
    serve.add_argument("--verbose", action="store_true")

    cli = top.add_parser("cli", help="Run one-shot direct share commands", description=__doc__)
    cli.add_argument("--peer", required=True, metavar="HOST:PORT", help="Target peer IPv4:port or [IPv6]:port")
    cli.add_argument("--key-file", type=Path, required=True)
    cli.add_argument("--peer-id-file", type=Path, help="Persist or reuse a 20-byte peer ID from this file")
    cli.add_argument("--docker-network", help="Optional internal Docker network")
    commands = cli.add_subparsers(dest="operation", required=True)

    ls = commands.add_parser("list", help="List entries in the signed manifest")
    ls.add_argument("--all", action="store_true", help="Include directories and deleted tombstones")

    pull = commands.add_parser("pull", help="Download a snapshot (v3 for small files, v2 for large files)")
    pull.add_argument("output", type=Path)
    pull.add_argument("--delete", action="store_true", help="Remove local files and empty dirs deleted on peer")
    pull.add_argument("--cache", type=Path, help="Optional v2 piece cache directory for large files")

    resume = commands.add_parser("resume", help="Download a file with a streaming v2 piece cache")
    resume.add_argument("name", help="Root or nested relative path in the share")
    resume.add_argument("output", type=Path)
    resume.add_argument("cache", type=Path)
    resume.add_argument(
        "--fallback-peer", action="append", default=[], metavar="HOST:PORT",
        help="Additional fallback IPv4:port or [IPv6]:port peer for multi-source resume (may be repeated)",
    )

    publish = commands.add_parser("publish", help="Publish a file or directory to the share")
    publish.add_argument("source", type=Path)
    publish.add_argument("--remote-path", help="Optional relative target path in the share")
    publish.add_argument("--replace", action="store_true", help="Allow replacing live files at the same path")

    delete = commands.add_parser("delete", help="Delete a live file or directory on the share")
    delete.add_argument("path", help="Relative path in the share to delete")
    delete.add_argument("--recursive", action="store_true", help="Recursively delete a non-empty directory")

    decrypt = top.add_parser("decrypt", help="Restore plaintext from a local encrypted replica")
    decrypt.add_argument("--key-file", required=True, type=Path, help="File containing the D or E share key")
    decrypt.add_argument("--public-key-file", type=Path,
                         help="Hex Ed25519 signing public key (required for E-key split replicas)")
    decrypt.add_argument("database", type=Path, help="Replica state directory, database (main .db for a split database), or replica .sync/Recovery directory")
    decrypt.add_argument("encrypted_folder", type=Path, help="Local ciphertext folder")
    decrypt.add_argument("output", type=Path, help="New or empty output directory")
    migrate = top.add_parser("migrate", help="Import a stopped client's compatible share state")
    migrate.add_argument("source", type=Path, help="Original state directory containing sync.dat")
    migrate.add_argument("output", type=Path, help="New or empty Rustle Sync state directory")
    migrate.add_argument("--config", type=Path, help="Optional original JSON startup configuration")
    migrate.add_argument("--map", action="append", default=[], metavar="OLD=NEW", help="Remap an absolute share path")
    migrate.add_argument("--dry-run", action="store_true", help="Validate and report without retaining output")
    return parser, {"hub": hub, "serve": serve, "cli": cli, "decrypt": decrypt, "migrate": migrate}


def _run_cli(args, cli_parser):
    from cryptography.exceptions import InvalidSignature

    from .client import Client
    from .tracker import parse_host_port
    from .startup_config import read_key_file

    try:
        address, port = parse_host_port(args.peer)
        client = Client(
            address, port, read_key_file(args.key_file),
            peer_id_file=args.peer_id_file, docker_network=args.docker_network,
        )
        if args.operation == "list":
            if args.all:
                entries = client.list_entries(include_deleted=True)
                for entry in sorted(entries, key=lambda item: os.fsencode(item.path)):
                    suffix = f"\t-> {_quoted_name(entry.link)}" if entry.link is not None else ""
                    print(
                        f"{_entry_kind(entry.entry_type)}\t{_entry_state(entry.state)}\t"
                        f"{_quoted_name(entry.path)}\t{entry.size}\t{entry.available_pieces}/{entry.pieces}{suffix}"
                    )
            else:
                for file in sorted(client.list_files(), key=lambda item: os.fsencode(item.path)):
                    print(f"{_quoted_name(file.path)}\t{file.size}\t{file.available_pieces}/{file.pieces}")
        elif args.operation == "pull":
            client.pull(args.output, delete=args.delete, cache=args.cache)
        elif args.operation == "resume":
            extra = [parse_host_port(item) for item in args.fallback_peer]
            client.resume(args.name, args.output, args.cache, extra_peers=extra)
        elif args.operation == "publish":
            result = client.publish(args.source, remote_path=args.remote_path, replace=args.replace)
            if not result:
                print("The peer already has all pieces for this path")
        elif args.operation == "delete":
            removed = client.delete(args.path, recursive=args.recursive)
            print(f"Published {removed} deletion tombstone(s)")
    except InvalidSignature:
        cli_parser.exit(1, "Manifest signature did not verify\n")
    except (EOFError, OSError, ValueError) as error:
        cli_parser.exit(1, f"{error}\n")


def main():
    # Text emitted by the CLI is UTF-8 independent of the shell codepage.
    # WindowsConsoleIO also expects UTF-8; redirected files/pipes keep the
    # same bytes. Avoid altering nonstandard embedding/test streams.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="strict", newline="\n")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="backslashreplace", newline="\n")
    parser, subparsers = _build_parser()
    args = parser.parse_args()

    if args.command == "serve":
        if args.dump_sample_config:
            from .startup_config import SAMPLE_CONFIG

            print(SAMPLE_CONFIG, end="")
            return
        if args.print_config:
            import json
            from .startup_config import read_config, validate_startup_config

            config = {}
            if args.config:
                try:
                    config = read_config(args.config)
                    validate_startup_config(config)
                except (OSError, ValueError) as error:
                    subparsers["serve"].exit(1, f"{error}\n")
            print(json.dumps(config, ensure_ascii=False))
            return

    try:
        _require_sync_platform()
    except NotImplementedError as error:
        subparsers[args.command].exit(1, f"{error}\n")

    if args.command == "serve":
        from .daemon import serve_main

        logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO)
        try:
            serve_main(args)
        except (OSError, RuntimeError, ValueError) as error:
            subparsers["serve"].exit(1, f"{error}\n")
        return

    if args.command == "hub":
        from .hub import hub_main

        logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO)
        try:
            hub_main(args)
        except (OSError, RuntimeError, ValueError) as error:
            subparsers["hub"].exit(1, f"{error}\n")
        return

    if args.command == "decrypt":
        import sqlite3
        from cryptography.exceptions import InvalidSignature
        from .decrypt import decrypt_replica
        from .portable_recovery import is_portable
        from .startup_config import read_key_file

        try:
            public = (binascii.unhexlify(read_key_file(args.public_key_file))
                      if args.public_key_file is not None else None)
            files, directories, links, skipped = decrypt_replica(
                read_key_file(args.key_file), args.database, args.encrypted_folder, args.output,
                public_key=public,
            )
        except InvalidSignature:
            subparsers["decrypt"].exit(1, "Replica manifest signature did not verify\n")
        except (EOFError, OSError, ValueError, RuntimeError, OverflowError, sqlite3.Error) as error:
            subparsers["decrypt"].exit(1, f"Could not restore replica: {error}\n")
        except (KeyError, TypeError, IndexError):
            subparsers["decrypt"].exit(1, "Could not restore replica: malformed index or piece metadata\n")
        print(f"Restored {files} file(s), {directories} directory entries, and {links} symbolic link(s).")
        if is_portable(args.database, args.encrypted_folder):
            print("Portable F recovery cannot establish inventory completeness or freshness.")
        if skipped:
            print(f"Skipped {skipped} extended attribute(s).")
        return

    if args.command == "migrate":
        import json
        import sqlite3
        from .migrate import migrate_state

        try:
            report = migrate_state(args.source, args.output, maps=args.map, configuration=args.config, dry_run=args.dry_run)
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as error:
            subparsers["migrate"].exit(1, f"Could not migrate state: {error}\n")
        except (KeyError, TypeError, IndexError, AttributeError, OverflowError):
            subparsers["migrate"].exit(1, "Could not migrate state: malformed configuration or index\n")
        print(json.dumps({"dry_run": args.dry_run, **report}, sort_keys=True))
        return

    _run_cli(args, subparsers["cli"])


if __name__ == "__main__":
    main()
