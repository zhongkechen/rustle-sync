# SPDX-License-Identifier: MPL-2.0

"""Byte codec for standard My Devices folder records.

Records are used within the authenticated master-folder runtime.
It describes records inside an already authenticated identity service share.
It neither allocates group folder IDs nor authorizes, installs or removes a
local registration. The signed decimal group ID is opaque, not a share hash.
"""

import base64
from contextlib import contextmanager, ExitStack
import os
import stat
import secrets
from dataclasses import dataclass, replace

from .codec import decode, encode
from .protocol import key_body


MAX_NATIVE_FOLDER_RECORD = 65536
_I64_MIN = -(1 << 63)
_I64_MAX = (1 << 63) - 1


def native_folder_id(component: str) -> int:
    """Accept exactly the canonical signed 64-bit decimal path component."""
    if not isinstance(component, str) or not 1 <= len(component) <= 20:
        raise ValueError("Invalid linked group folder ID")
    try:
        ident = int(component)
    except ValueError:
        raise ValueError("Invalid linked group folder ID") from None
    if str(ident) != component or not _I64_MIN <= ident <= _I64_MAX:
        raise ValueError("Invalid linked group folder ID")
    return ident


def _integer(value) -> int:
    if type(value) is not int or not _I64_MIN <= value <= _I64_MAX:
        raise ValueError("Invalid linked folder integer")
    return value


def _record(data: bytes, component: str, fields: set[bytes]) -> dict:
    ident = native_folder_id(component)
    if type(data) is not bytes or not 0 < len(data) <= MAX_NATIVE_FOLDER_RECORD:
        raise ValueError("Invalid linked folder record length")
    value = decode(data)
    if not isinstance(value, dict) or value.keys() != fields:
        raise ValueError("Unknown linked folder record shape")
    if _integer(value[b"id"]) != ident or encode(value) != data:
        raise ValueError("Noncanonical or inconsistent linked folder record")
    return value


def _standard_secret(value) -> bytes:
    if type(value) is not bytes or value[:1] not in (b"A", b"B", b"D", b"E", b"F", b"G", b"H"):
        raise ValueError("Expected a standard linked share key")
    try:
        body = key_body(value)
    except ValueError:
        raise ValueError("Invalid linked share key") from None
    if base64.b32encode(body).rstrip(b"=") != value[1:]:
        raise ValueError("Noncanonical linked share key")
    return value


@dataclass(frozen=True, repr=False)
class NativeFolderRecord:
    """Global folders/<id>/info.dat for a standard share.

    The name and creation time are opaque metadata at this layer. In
    particular the name is not a validated local path. A tombstone retains
    the validated key descriptor; decoding it is not authority to delete
    anything from disk or remove a different registration.
    """
    ident: int
    create_time: int
    name: bytes
    secret: bytes
    removed: bool

    @classmethod
    def parse(cls, component: str, data: bytes):
        value = _record(data, component, {b"createTime", b"id", b"key", b"name", b"status"})
        key = value[b"key"]
        if not isinstance(key, dict) or key.keys() != {b"secret"}:
            raise ValueError("Expected a standard linked share descriptor")
        name = value[b"name"]
        if type(name) is not bytes:
            raise ValueError("Invalid linked folder name")
        status = _integer(value[b"status"])
        if status not in (0, 1):
            raise ValueError("Unknown linked folder status")
        return cls(value[b"id"], _integer(value[b"createTime"]), name,
                   _standard_secret(key[b"secret"]), status == 1)

    def to_bytes(self) -> bytes:
        if (type(self.removed) is not bool or type(self.name) is not bytes
                or len(self.name) > MAX_NATIVE_FOLDER_RECORD):
            raise ValueError("Invalid linked folder record")
        value = {
            b"createTime": _integer(self.create_time), b"id": _integer(self.ident),
            b"key": {b"secret": _standard_secret(self.secret)}, b"name": self.name,
            b"status": int(self.removed),
        }
        data = encode(value)
        self.parse(str(self.ident), data)
        return data


@dataclass(frozen=True)
class NativeDeviceFolderRecord:
    """devices/<peer>/folders/<id>; distinct from a global removal record.

    This component recognizes the observed selective/full mode values 1/2.
    A disconnected device or absent record is not a global tombstone.
    """
    ident: int
    added: bool
    mode: int

    @classmethod
    def parse(cls, component: str, data: bytes):
        value = _record(data, component, {b"added", b"id", b"mode"})
        added, mode = _integer(value[b"added"]), _integer(value[b"mode"])
        if added not in (0, 1) or mode not in (1, 2):
            raise ValueError("Unknown linked device folder mode")
        return cls(value[b"id"], added == 1, mode)

    def to_bytes(self) -> bytes:
        if type(self.added) is not bool:
            raise ValueError("Invalid linked device folder record")
        data = encode({b"added": int(self.added), b"id": _integer(self.ident),
                       b"mode": _integer(self.mode)})
        self.parse(str(self.ident), data)
        return data


# A master inventory is bounded independently of the number of remote files.
MAX_NATIVE_FOLDER_INVENTORY = 1024


@contextmanager
def _directory(parent, component):
    fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def _read_at(directory, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Expected a regular linked folder record")
        return stream.read(MAX_NATIVE_FOLDER_RECORD + 1)


def read_native_inventory(root, peer):
    """Read global records and this device's optional records, without mutation.

    Call only on an authenticated master directory. Each global ID remains
    distinct even if multiple IDs advertise the same share key. The absence
    of a device record is not a removal or permission to install a folder.
    A malformed or incomplete inventory must not drive reconciliation.
    """
    if not isinstance(peer, str) or len(peer) != 32 or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" for c in peer):
        raise ValueError("Invalid linked device ID")
    result = {}
    with _directory(None, root) as root_fd:
        with ExitStack() as stack:
            try:
                folders = stack.enter_context(_directory(root_fd, "folders"))
            except FileNotFoundError:
                return result
            with os.scandir(folders) as entries:
                for count, entry in enumerate(entries, 1):
                    if count > MAX_NATIVE_FOLDER_INVENTORY:
                        raise ValueError("Linked folder inventory exceeds limit")
                    try:
                        ident = native_folder_id(entry.name)
                    except ValueError:
                        continue
                    with _directory(folders, entry.name) as child:
                        record = NativeFolderRecord.parse(entry.name, _read_at(child, "info.dat"))
                    result[ident] = (record, None)
        try:
            with _directory(root_fd, "devices") as devices, _directory(devices, peer) as own, _directory(own, "folders") as modes:
                for ident, (record, _) in result.items():
                    try:
                        raw = _read_at(modes, str(ident))
                    except FileNotFoundError:
                        continue
                    result[ident] = (record, NativeDeviceFolderRecord.parse(str(ident), raw))
        except FileNotFoundError:
            pass
    return result

@contextmanager
def _ensure_directory(parent, component):
    try:
        os.mkdir(component, mode=0o700, dir_fd=parent)
    except FileExistsError:
        pass
    with _directory(parent, component) as fd:
        yield fd


def _write_at(directory, name, data, *, create_only=False):
    """Publish complete records atomically, never follow remote symlinks."""
    try:
        previous = _read_at(directory, name)
    except FileNotFoundError:
        previous = None
    if previous == data:
        return False
    if create_only and previous is not None:
        raise ValueError("Conflicting linked global record")
    temp = ".rustle-sync-" + secrets.token_hex(12)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        if create_only:
            os.link(temp, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        else:
            os.replace(temp, name, src_dir_fd=directory, dst_dir_fd=directory)
        return True
    finally:
        try:
            os.unlink(temp, dir_fd=directory)
        except FileNotFoundError:
            pass


def publish_native_record(root, peer, record, device, *, create=False):
    """Create an owned global record or update this device's matching mode only."""
    if (len(peer) != 32 or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" for c in peer)
            or record.ident != device.ident or record.removed):
        raise ValueError("Invalid linked folder publication")
    name = str(record.ident)
    with _directory(None, root) as base:
        with _ensure_directory(base, "folders") as folders, _ensure_directory(folders, name) as entry:
            try:
                current = NativeFolderRecord.parse(name, _read_at(entry, "info.dat"))
            except FileNotFoundError:
                if not create:
                    return False
                changed = _write_at(entry, "info.dat", record.to_bytes(), create_only=True)
            else:
                if current.removed or current.secret != record.secret:
                    raise ValueError("Conflicting linked global record")
                changed = False
        with (_ensure_directory(base, "devices") as devices,
              _ensure_directory(devices, peer) as own,
              _ensure_directory(own, "folders") as modes):
            try:
                NativeDeviceFolderRecord.parse(name, _read_at(modes, name))
            except FileNotFoundError:
                pass
            changed |= _write_at(modes, name, device.to_bytes())
    return changed


def remove_native_record(root, record):
    """Publish an exact global tombstone without deleting user content."""
    name = str(record.ident)
    with (_directory(None, root) as base, _directory(base, "folders") as folders,
          _directory(folders, name) as entry):
        current = NativeFolderRecord.parse(name, _read_at(entry, "info.dat"))
        if current.secret != record.secret:
            raise ValueError("Conflicting linked global record")
        return _write_at(entry, "info.dat", replace(current, removed=True).to_bytes())
