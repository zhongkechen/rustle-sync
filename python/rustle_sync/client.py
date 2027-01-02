# SPDX-License-Identifier: MPL-2.0

"""Public operations for one known peer and one standard share."""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address
import os
from pathlib import Path
import time

from .download import V3_MAX_SIZE, pull
from .encrypted import decrypt_manifest_main
from .filedata import FileSource
from .filesystem import safe_path
from .identity import generate_peer_id
from .manifest import file_entries, node_children, snapshot_entries, verify_entry
from .placeholders import read_marker
from .protocol import StandardKey, load_or_create_peer_id, open_share, transport
from .publish import delete_remote, publish, publish_directory, publish_symlink
from .resume import resume


@dataclass(frozen=True)
class RemoteFile:
    path: str
    size: int
    pieces: int
    available_pieces: int


@dataclass(frozen=True)
class RemoteEntry:
    path: str
    entry_type: int
    state: int
    size: int
    pieces: int
    available_pieces: int
    mtime: int | None = None
    perm: int | None = None
    link: str | None = None


class Client:
    """Connect to a configured peer using a standard (A/B, G/H), encrypted (D/E/F), or master (M) key."""

    def __init__(
        self, address: str | IPv4Address | IPv6Address, port: int, key: bytes, *,
        peer_id: bytes | None = None, peer_id_file: str | os.PathLike[str] | None = None,
        docker_network: str | None = None,
    ):
        parsed = ip_address(address) if isinstance(address, str) else address
        self.address = getattr(parsed, "ipv4_mapped", None) or parsed
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("Expected a TCP port from 1 to 65535")
        self.port = port
        self._key = key.strip() if isinstance(key, bytes) else key.strip().encode("ascii")
        self._material = StandardKey(self._key)
        if peer_id is not None and peer_id_file is not None:
            raise ValueError("Specify either peer_id or peer_id_file, not both")
        if peer_id_file is not None:
            peer_id = load_or_create_peer_id(peer_id_file)
        if peer_id is not None and (not isinstance(peer_id, bytes) or len(peer_id) != 20):
            raise ValueError("Expected a 20-byte peer ID")
        self.peer_id = generate_peer_id() if peer_id is None else peer_id
        self.docker_network = docker_network

    def list_files(self) -> list[RemoteFile]:
        """Read the peer's signed manifest for live regular files."""
        mat = self._material
        with transport(self.address, self.port, self.docker_network) as wire:
            tunnel, channel, verifier, tree = open_share(
                wire, self.address, self.port, self._key, peer_id=self.peer_id, verbose=False,
            )
            root = node_children(tunnel, channel, (), tree, hash_fn=mat.hash_fn, digest_size=mat.digest_size)
            files = []
            for path, entry, digest in file_entries(
                tunnel, channel, root, hash_fn=mat.hash_fn, digest_size=mat.digest_size,
            ):
                verify_entry(
                    entry, verifier, digest, hash_fn=mat.hash_fn, sign_raw=mat.sign_raw,
                    enc_key=mat.enc_key if getattr(tunnel, "full_encryption_auth", False) else None,
                )
                main = entry[b"main"]
                if mat.enc_key is not None:
                    logical = decrypt_manifest_main(main, mat.enc_key) if b"epart" in main else main
                    if logical[b"type"] != 1:
                        continue
                    display_path = tuple(logical[b"path"])
                    size = logical.get(b"size", 0)
                    pieces = logical.get(b"npieces", 0)
                else:
                    display_path = path
                    size = main[b"size"]
                    pieces = main.get(b"npieces", 0)
                files.append(RemoteFile(
                    os.fsdecode(b"/".join(display_path)), size,
                    pieces, entry.get(b"have", 0),
                ))
            tunnel.mux(4, channel)
        return sorted(files, key=lambda file: file.path)

    def list_entries(self, *, include_deleted: bool = False) -> list[RemoteEntry]:
        """Read the peer's signed manifest including files, directories, and optional tombstones."""
        mat = self._material
        with transport(self.address, self.port, self.docker_network) as wire:
            tunnel, channel, verifier, tree = open_share(
                wire, self.address, self.port, self._key, peer_id=self.peer_id, verbose=False,
            )
            root = node_children(tunnel, channel, (), tree, hash_fn=mat.hash_fn, digest_size=mat.digest_size)
            entries = []
            for path, entry, digest in snapshot_entries(
                tunnel, channel, root,
                include_dirs=True, include_deleted=include_deleted,
                include_symlinks=True, include_xattrs=True,
                hash_fn=mat.hash_fn, digest_size=mat.digest_size,
            ):
                verify_entry(
                    entry, verifier, digest, hash_fn=mat.hash_fn, sign_raw=mat.sign_raw,
                    enc_key=mat.enc_key if getattr(tunnel, "full_encryption_auth", False) else None,
                )
                main = entry[b"main"]
                if self._material.enc_key is not None:
                    logical = decrypt_manifest_main(main, self._material.enc_key) if b"epart" in main else main
                    display_path = tuple(logical[b"path"])
                else:
                    logical = main
                    display_path = path
                entries.append(RemoteEntry(
                    path=os.fsdecode(b"/".join(display_path)),
                    entry_type=logical[b"type"],
                    state=logical[b"state"],
                    size=logical.get(b"size", 0),
                    pieces=logical.get(b"npieces", 0),
                    available_pieces=entry.get(b"have", 0),
                    mtime=logical.get(b"mtime"),
                    perm=logical.get(b"perm"),
                    link=os.fsdecode(logical[b"link"]) if b"link" in logical else None,
                ))
            tunnel.mux(4, channel)
        return sorted(entries, key=lambda entry: entry.path)

    def pull(
        self, output: str | os.PathLike[str], *,
        delete: bool = False, cache: str | os.PathLike[str] | None = None,
    ) -> int:
        """Download one snapshot (v3 for small files, v2 for large files) and return verified file count."""
        with transport(self.address, self.port, self.docker_network) as wire:
            return pull(
                wire, self.address, self.port, self._key, Path(output),
                peer_id=self.peer_id, delete=delete, cache=cache,
            )

    def resume(
        self, name: str | bytes, output: str | os.PathLike[str], cache: str | os.PathLike[str], *,
        extra_peers: list[tuple[str | IPv4Address | IPv6Address, int]] | tuple[tuple[str | IPv4Address | IPv6Address, int], ...] = (),
    ) -> Path:
        """Download a root or nested file via streaming v2 using a persistent piece cache."""
        parts = safe_path(name)
        output, cache = Path(output), Path(cache)
        if not extra_peers:
            for attempt in range(2):
                try:
                    with transport(self.address, self.port, self.docker_network) as wire:
                        return resume(
                            wire, self.address, self.port, self._key, parts, output, cache,
                            None, peer_id=self.peer_id,
                        )
                except EOFError:
                    if attempt == 1:
                        raise
                    # An original peer can close the stream while retiring the previous torrent.
                    print("Peer closed the stream, reconnecting to resume", flush=True)
                    time.sleep(1)

        peers = [(self.address, self.port)]
        for raw_addr, raw_port in extra_peers:
            parsed = ip_address(raw_addr) if isinstance(raw_addr, str) else raw_addr
            addr = getattr(parsed, "ipv4_mapped", None) or parsed
            if not isinstance(raw_port, int) or not 1 <= raw_port <= 65535:
                raise ValueError("Expected a TCP port from 1 to 65535")
            peers.append((addr, raw_port))
        last_error = None
        for addr, port in peers:
            for attempt in range(2):
                try:
                    with transport(addr, port, self.docker_network) as wire:
                        result = resume(
                            wire, addr, port, self._key, parts, output, cache,
                            None, peer_id=self.peer_id, fail_on_bad_piece=False,
                        )
                    if result is not None:
                        return result
                    break
                except EOFError as error:
                    last_error = error
                    if attempt == 0:
                        # An original peer can close the stream while retiring a previous torrent.
                        print(f"Peer {addr}:{port} closed the stream ({error}); reconnecting once", flush=True)
                        time.sleep(1)
                        continue
                    print(f"Peer {addr}:{port} did not complete transfer ({error}); trying next peer", flush=True)
                except (OSError, ValueError) as error:
                    last_error = error
                    print(f"Peer {addr}:{port} did not complete transfer ({error}); trying next peer", flush=True)
                    break
        if last_error is not None:
            raise last_error
        raise ValueError("Configured peers lack some pieces; verified progress was saved in the cache")

    def publish(
        self, source: str | os.PathLike[str], *,
        remote_path: str | bytes | None = None, replace: bool = False,
    ) -> bool | int:
        """Publish a file (including empty, nested, or large) or a whole local directory."""
        if self._material.signer is None:
            raise ValueError("Publishing requires a read/write A, D, G, or M share key")
        source = Path(source)
        if source.is_symlink():
            parts = safe_path(os.fsencode(source.name) if remote_path is None else remote_path)
            target = os.readlink(os.fsencode(source))
            with transport(self.address, self.port, self.docker_network) as wire:
                return publish_symlink(
                    wire, self.address, self.port, self._key, parts, target,
                    replace=replace, peer_id=self.peer_id,
                )
        if source.is_dir():
            return publish_directory(
                lambda: transport(self.address, self.port, self.docker_network),
                self.address, self.port, self._key, source,
                remote_path=remote_path, replace=replace, peer_id=self.peer_id,
            )
        if not source.is_file():
            raise ValueError("Expected a regular source file or directory")
        if read_marker(source.parent.resolve(), (os.fsencode(source.name),)) is not None:
            raise ValueError("Download the file before publishing its placeholder")
        parts = safe_path(os.fsencode(source.name) if remote_path is None else remote_path)
        st = source.stat()
        perm = st.st_mode & 0o777
        mtime = int(st.st_mtime)
        if st.st_size == 0:
            with transport(self.address, self.port, self.docker_network) as wire:
                return publish(
                    wire, self.address, self.port, self._key, parts, b"",
                    replace=replace, peer_id=self.peer_id, perm=perm, mtime=mtime,
                )
        with source.open("rb") as file:
            disk = FileSource(file)
            data = disk.read_at(0, disk.size) if disk.size <= V3_MAX_SIZE else disk
            with transport(self.address, self.port, self.docker_network) as wire:
                return publish(
                    wire, self.address, self.port, self._key, parts, data,
                    replace=replace, peer_id=self.peer_id, perm=perm, mtime=mtime,
                )

    def delete(self, remote_path: str | bytes, *, recursive: bool = False) -> int:
        """Publish signed deletion tombstones for a live remote file or directory."""
        if self._material.signer is None:
            raise ValueError("Deleting requires a read/write A, D, G, or M share key")
        parts = safe_path(remote_path)
        with transport(self.address, self.port, self.docker_network) as wire:
            return delete_remote(
                wire, self.address, self.port, self._key, parts,
                recursive=recursive, peer_id=self.peer_id,
            )
