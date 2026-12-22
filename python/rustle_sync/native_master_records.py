# SPDX-License-Identifier: MPL-2.0

"""Byte codec for standard My Devices folder records.

This codec is deliberately not connected to the master-folder runtime yet.
It describes records inside an already authenticated identity service share.
It neither allocates group folder IDs nor authorizes, installs or removes a
local registration. The signed decimal group ID is opaque, not a share hash.
"""

import base64
from contextlib import contextmanager, ExitStack
import os
import stat
from dataclasses import dataclass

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
