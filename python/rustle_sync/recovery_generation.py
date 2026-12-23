# SPDX-License-Identifier: MPL-2.0
"""Read the selected offline v5 recovery index without trusting its content."""

from contextlib import ExitStack, contextmanager
from hashlib import sha256
from pathlib import Path
from secrets import token_hex
import os
import re
import stat
from tempfile import TemporaryFile
from typing import Sequence

from .encrypted_objects import MAX_PIECE, _TAG_SIZE, ObjectKind, open_piece
from .filesystem import MAX_PATH_DEPTH, safe_name
from .ignore import internal_name


def _generation(selector: bytes) -> str:
    if re.fullmatch(rb"[0-9a-f]{64}\n", selector) is None:
        raise ValueError("Invalid recovery selector")
    return selector[:-1].decode("ascii")


def selected_index(share_root: Path, max_index_bytes: int) -> tuple[str, bytes]:
    """Return opaque index bytes; this does not authenticate or restore a snapshot.

    Read the selector once from a stopped replica. Never inspect other
    generations when the selected one is missing or invalid.
    """
    if not 0 <= max_index_bytes < (1 << 63) - 1:
        raise ValueError("Invalid recovery index limit")
    with _recovery_directory(share_root) as (recovery, directory, _, _):
        with _regular_file("CURRENT", recovery) as selector:
            generation = _generation(_read_bounded(selector, 65))
        with _regular_file("index", directory(generation, recovery)) as index:
            return generation, _read_bounded(index, max_index_bytes)


def prepare_recovery_layout(share_root: Path) -> None:
    """Create and sync the empty recovery directories under an existing root.

    Caller holds the share lock and has identified a replica. Do not follow
    symlinks, select a generation or modify existing files. Retrying after an
    interruption is safe; a partial directory tree has no recovery authority.
    """
    with ExitStack() as stack:
        def open_directory(name, parent=None):
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            stack.callback(os.close, fd)
            return fd

        root = open_directory(share_root)
        parents = [root]
        for name in (".sync", "Recovery", "blocks"):
            parent = parents[-1]
            try:
                os.mkdir(name, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
            parents.append(open_directory(name, parent))
        for fd in reversed(parents):
            os.fsync(fd)


@contextmanager
def _recovery_directory(share_root: Path):
    with ExitStack() as stack:
        def directory(name, parent=None):
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            stack.callback(os.close, fd)
            return fd

        root = directory(share_root)
        metadata = directory(".sync", root)
        yield directory("Recovery", metadata), directory, metadata, root


@contextmanager
def _regular_file(name, parent):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Recovery entry is not a regular file")
        yield stream


def _read_bounded(stream, maximum):
    data = bytearray()
    while block := stream.read(min(65536, maximum + 1 - len(data))):
        data.extend(block)
        if len(data) > maximum:
            raise ValueError("Recovery entry exceeds its size limit")
    return bytes(data)


def verify_ciphertext_block(share_root: Path, length: int, digest: bytes) -> None:
    """Verify a block against a reference authenticated by the caller.

    A local match proves only ciphertext length and digest. It does not
    authenticate an index, decrypt or install data, or establish that a
    generation is complete. Future consumers must reverify on use.
    """
    _validate_reference(length, digest)
    with _recovery_directory(share_root) as (recovery, directory, _, _):
        with _regular_file(digest.hex(), directory("blocks", recovery)) as stream:
            _verify_ciphertext_stream(stream, length, digest)


def _validate_reference(length, digest):
    if type(length) is not int or not 0 <= length < 1 << 63:
        raise ValueError("Invalid recovery object length")
    if not isinstance(digest, bytes) or len(digest) != 32:
        raise ValueError("Invalid recovery object digest")

def _verify_ciphertext_stream(stream, length, digest, sink=None):
    actual = sha256()
    remaining = length
    while remaining:
        chunk = stream.read(min(65536, remaining))
        if not chunk:
            raise ValueError("Recovery block length mismatch")
        actual.update(chunk)
        if sink is not None:
            sink.write(chunk)
        remaining -= len(chunk)
    if stream.read(1):
        raise ValueError("Recovery block length mismatch")
    if actual.digest() != digest:
        raise ValueError("Recovery block digest mismatch")


def stage_ciphertext_block(share_root: Path, source, length: int, digest: bytes) -> None:
    """Stream and publish one authenticated reference without replacing a block.

    The caller holds the share lock and supplies a bounded ciphertext stream.
    This does not change CURRENT or establish completeness or freshness.
    """
    _validate_reference(length, digest)
    with _recovery_directory(share_root) as (recovery, directory, _, _):
        blocks = directory("blocks", recovery)
        _stage_immutable_file(blocks, digest.hex(), ".block-", source, length, digest)


def _stage_immutable_file(parent, name, prefix, source, length, digest, before_publish=None):
    temporary = prefix + token_hex(16)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, "wb") as sink:
            _verify_ciphertext_stream(source, length, digest, sink)
            sink.flush()
            os.fsync(sink.fileno())
        if before_publish is not None:
            before_publish()
        try:
            os.link(temporary, name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        except FileExistsError:
            with _regular_file(name, parent) as existing:
                _verify_ciphertext_stream(existing, length, digest)
                os.fsync(existing.fileno())
    finally:
        os.unlink(temporary, dir_fd=parent)
    os.fsync(parent)


def stage_recovery_index(share_root: Path, generation: bytes, expected_current: bytes | None,
                         source, length: int, digest: bytes) -> None:
    """Stage caller-authenticated opaque index bytes without selecting them.

    Hold the share lock; a selected generation must never be repaired here.
    A failed staging operation may leave an unselected directory but not an
    index with unverified content. Selection still verifies every block.
    """
    if (not isinstance(generation, bytes) or len(generation) != 32 or
            (expected_current is not None and
             (not isinstance(expected_current, bytes) or len(expected_current) != 32)) or
            generation == expected_current):
        raise ValueError("Invalid recovery staging generation")
    _validate_reference(length, digest)
    with _recovery_directory(share_root) as (recovery, directory, metadata, root):
        _require_current(recovery, expected_current)
        name = generation.hex()
        try:
            os.mkdir(name, 0o700, dir_fd=recovery)
        except FileExistsError:
            pass
        staged = directory(name, recovery)
        _stage_immutable_file(staged, "index", ".index-", source, length, digest,
                              before_publish=lambda: _require_current(recovery, expected_current))
        os.fsync(recovery)
        os.fsync(metadata)
        os.fsync(root)


def _require_current(recovery, expected):
    try:
        with _regular_file("CURRENT", recovery) as selector:
            current = bytes.fromhex(_generation(_read_bounded(selector, 65)))
    except FileNotFoundError:
        current = None
    if current != expected:
        raise ValueError("Recovery selector changed")


def _validate_budget(index_length, blocks, max_references, max_declared_bytes):
    """Reject excessive references before opening any recovery path."""
    if (type(max_references) is not int or type(max_declared_bytes) is not int or
            not 0 <= max_references < 1 << 63 or not 0 <= max_declared_bytes < 1 << 63):
        raise ValueError("Invalid recovery verification budget")
    if type(blocks) is not tuple or len(blocks) > max_references:
        raise ValueError("Invalid or excessive recovery references")
    if type(index_length) is not int or not 0 <= index_length < 1 << 63:
        raise ValueError("Invalid recovery object length")
    remaining = max_declared_bytes - index_length
    if remaining < 0:
        raise ValueError("Recovery verification byte budget exhausted")
    for block in blocks:
        if type(block) is not tuple or len(block) != 2:
            raise ValueError("Invalid recovery reference")
        length, digest = block
        _validate_reference(length, digest)
        if length > remaining:
            raise ValueError("Recovery verification byte budget exhausted")
        remaining -= length


def verify_selected_generation(
    share_root: Path,
    generation: bytes,
    authenticated_index: bytes,
    blocks: tuple[tuple[int, bytes], ...],
    *, max_references: int, max_declared_bytes: int,
) -> None:
    """Check that the authenticated index is still selected and its blocks exist.

    The caller has verified the exact index bytes, share, history, signatures
    and inventory, and extracted the complete immutable tuple of references.
    Caller-selected budgets bound the number of references and declared bytes
    (index plus each reference, including repetitions) before any disk access.
    Keep the replica stopped. This is read-only preflight, not installation,
    freshness or authorization; verify block bytes again when consuming them.
    """
    if not isinstance(generation, bytes) or len(generation) != 32:
        raise ValueError("Invalid recovery generation ID")
    if not isinstance(authenticated_index, bytes):
        raise ValueError("Invalid authenticated recovery index")
    _validate_budget(len(authenticated_index), blocks, max_references, max_declared_bytes)
    index = (len(authenticated_index), sha256(authenticated_index).digest())
    _validate_reference(*index)
    with _recovery_directory(share_root) as (recovery, directory, _, _):
        _require_current(recovery, generation)
        selected = directory(generation.hex(), recovery)
        with _regular_file("index", selected) as stream:
            _verify_ciphertext_stream(stream, *index)
        if blocks:
            block_dir = directory("blocks", recovery)
            for length, digest in blocks:
                _validate_reference(length, digest)
                with _regular_file(digest.hex(), block_dir) as stream:
                    _verify_ciphertext_stream(stream, length, digest)
        _require_current(recovery, generation)


def open_selected_piece(
    share_root: Path, generation: bytes, read_secret: bytes, share_id: bytes,
    kind: ObjectKind, version: bytes, index: int, length: int, digest: bytes,
) -> bytes:
    """Read and authenticate one actual recovery block before returning plaintext.

    The caller has authenticated the selected index and inventory, verified
    completeness, and authorized reading with a reader or writer key. This
    consumes the same bounded bytes that are checked, not a reopened block.
    No output is installed. Keep the replica stopped and stage any eventual
    installation until all pieces and decrypted paths have been validated.
    """
    if not isinstance(generation, bytes) or len(generation) != 32:
        raise ValueError("Invalid recovery generation ID")
    _validate_reference(length, digest)
    if length > MAX_PIECE:
        raise ValueError("invalid object piece length")
    with _recovery_directory(share_root) as (recovery, directory, _, _):
        _require_current(recovery, generation)
        with _regular_file(digest.hex(), directory("blocks", recovery)) as stream:
            ciphertext = _read_bounded(stream, length + _TAG_SIZE)
        plaintext = open_piece(read_secret, share_id, kind, version, index, length, ciphertext, digest)
        _require_current(recovery, generation)
        return plaintext


def validate_recovery_paths(
    entries: tuple[tuple[tuple[bytes, ...], bool], ...],
    *, max_entries: int, max_path_bytes: int,
) -> None:
    """Preflight authenticated, decrypted live paths before staging any files.

    Each entry is a byte-component path and whether it denotes a directory.
    The caller parses and authenticates the full inventory first. Bounds are
    caller-selected component budgets, not final wire-format limits. This is
    lexical validation only: destination aliases, symlink targets, existing
    filesystem entries, and races must still be checked at installation.
    """
    if (type(max_entries) is not int or type(max_path_bytes) is not int or
            not 0 <= max_entries < 1 << 63 or not 0 <= max_path_bytes < 1 << 63):
        raise ValueError("Invalid recovery path budget")
    if type(entries) is not tuple or len(entries) > max_entries:
        raise ValueError("Recovery path entry budget exhausted")
    remaining = max_path_bytes
    for entry in entries:
        if type(entry) is not tuple or len(entry) != 2:
            raise ValueError("Invalid recovery path entry")
        path, directory = entry
        if (type(path) is not tuple or not 1 <= len(path) <= MAX_PATH_DEPTH or
                type(directory) is not bool):
            raise ValueError("Invalid recovery path entry")
        for name in path:
            if type(name) is not bytes:
                raise ValueError("Unsafe recovery path component")
            if len(name) > remaining:
                raise ValueError("Recovery path byte budget exhausted")
            remaining -= len(name)
            if not safe_name(name) or internal_name(name) or name.lower() == b".sync":
                raise ValueError("Unsafe recovery path component")

    # Lexical order makes an ancestor adjacent to its first descendant.
    previous = None
    for path, directory in sorted(entries, key=lambda entry: entry[0]):
        if previous is not None:
            parent, parent_directory = previous
            if path == parent or (not parent_directory and path[:len(parent)] == parent):
                raise ValueError("Conflicting recovery paths")
        previous = path, directory


def stage_selected_content(
    share_root: Path, staging_directory: Path, generation: bytes, authenticated_index: bytes,
    read_secret: bytes, share_id: bytes, version: bytes, pieces: Sequence[tuple[int, int, bytes]],
    expected_length: int, max_plaintext_bytes: int,
):
    """Reconstruct one authenticated content object into an anonymous staging file.

    The caller has authenticated the descriptor, exact selected inventory and
    complete ordered piece list, authorized reading, and supplied a trusted
    staging directory on a trusted device outside the stopped replica. This
    helper does not parse paths, establish authorization or install files.
    A zero-length object still needs an authenticated piece before staging.
    On failure no staging handle or named plaintext output is returned.
    """
    if (type(expected_length) is not int or type(max_plaintext_bytes) is not int or
            not 0 <= expected_length <= max_plaintext_bytes < 1 << 63 or not pieces):
        raise ValueError("Invalid recovery content size or piece list")
    if not isinstance(generation, bytes) or len(generation) != 32:
        raise ValueError("Invalid recovery generation ID")
    if not isinstance(authenticated_index, bytes):
        raise ValueError("Invalid authenticated recovery index")
    index_ref = (len(authenticated_index), sha256(authenticated_index).digest())
    _validate_reference(*index_ref)
    remaining = expected_length
    for position, (index, length, digest) in enumerate(pieces):
        _validate_reference(length, digest)
        if (type(index) is not int or index != position or length > MAX_PIECE or
                length > remaining or (length == 0 and (expected_length != 0 or len(pieces) != 1))):
            raise ValueError("Invalid recovery content piece")
        remaining -= length
    if remaining:
        raise ValueError("Recovery content length mismatch")

    staging_directory = staging_directory.resolve(strict=True)
    if staging_directory.is_relative_to(share_root.resolve(strict=True)):
        raise ValueError("Plaintext staging must be outside the replica")
    with _recovery_directory(share_root) as (recovery, directory, _, _):
        _require_current(recovery, generation)

        def verify_index():
            with _regular_file("index", directory(generation.hex(), recovery)) as stream:
                _verify_ciphertext_stream(stream, *index_ref)

        verify_index()
        block_dir = directory("blocks", recovery)

        def read_piece(reference):
            index, length, digest = reference
            _require_current(recovery, generation)
            with _regular_file(digest.hex(), block_dir) as stream:
                ciphertext = _read_bounded(stream, length + _TAG_SIZE)
            plaintext = open_piece(read_secret, share_id, ObjectKind.CONTENT, version,
                                   index, length, ciphertext, digest)
            _require_current(recovery, generation)
            return plaintext

        # Authenticate before opening any plaintext output, including empty files.
        first = read_piece(pieces[0])
        staged = TemporaryFile(mode="w+b", dir=staging_directory)
        try:
            staged.write(first)
            del first
            for position in range(1, len(pieces)):
                staged.write(read_piece(pieces[position]))
            staged.flush()
            if staged.tell() != expected_length:
                raise ValueError("Recovery content length mismatch")
            verify_index()
            _require_current(recovery, generation)
            staged.seek(0)
            return staged
        except BaseException:
            staged.close()
            raise


def publish_recovery_generation(
    share_root: Path,
    generation: bytes,
    expected_current: bytes | None,
    index: tuple[int, bytes],
    blocks: tuple[tuple[int, bytes], ...],
    *, max_references: int, max_declared_bytes: int,
) -> None:
    """Select a staged generation after verifying and syncing its files.

    The caller holds the exclusive share lock, checked freshness, and
    authenticated the index and its complete reference tuple. Validate the same
    caller-selected count and declared byte budgets as selected verification
    before opening any path. This
    function does not authorize a snapshot or modify or prune its objects.
    If the final sync fails, the rename may already be visible; re-read CURRENT.
    """
    if not isinstance(generation, bytes) or len(generation) != 32 or (
        expected_current is not None
        and (not isinstance(expected_current, bytes) or len(expected_current) != 32)
    ):
        raise ValueError("Invalid recovery generation ID")
    if type(index) is not tuple or len(index) != 2:
        raise ValueError("Invalid recovery reference")
    _validate_reference(*index)
    _validate_budget(index[0], blocks, max_references, max_declared_bytes)
    with _recovery_directory(share_root) as (recovery, directory, metadata, root):
        _require_current(recovery, expected_current)
        staged = directory(generation.hex(), recovery)
        with _regular_file("index", staged) as stream:
            _verify_ciphertext_stream(stream, *index)
            os.fsync(stream.fileno())
        if blocks:
            block_dir = directory("blocks", recovery)
            for length, digest in blocks:
                _validate_reference(length, digest)
                with _regular_file(digest.hex(), block_dir) as stream:
                    _verify_ciphertext_stream(stream, length, digest)
                    os.fsync(stream.fileno())
            os.fsync(block_dir)
        os.fsync(staged)
        os.fsync(recovery)
        os.fsync(metadata)
        os.fsync(root)

        temporary = ".CURRENT-" + token_hex(16)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=recovery)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(generation.hex().encode("ascii") + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            # Retain the exclusive lock; detect drift during verification.
            _require_current(recovery, expected_current)
            os.replace(temporary, "CURRENT", src_dir_fd=recovery, dst_dir_fd=recovery)
            os.fsync(recovery)
        finally:
            try:
                os.unlink(temporary, dir_fd=recovery)
            except FileNotFoundError:
                pass
