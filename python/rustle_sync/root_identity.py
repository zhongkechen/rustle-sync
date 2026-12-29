# SPDX-License-Identifier: MPL-2.0

"""Root observations: a stable APFS volume identity plus local inode."""

import ctypes
from dataclasses import dataclass
import os
import stat
import struct
import sys

ROOT_UNAVAILABLE = "Shared directory identity could not be verified; restore the original mount"
_ATTR_CMN_RETURNED_ATTRS = 0x80000000
_ATTR_VOL_INFO = 0x80000000
_ATTR_VOL_UUID = 0x00040000
_ATTR_VOL_FSTYPENAME = 0x00100000
_FSOPT_REPORT_FULLSIZE = 0x4


@dataclass(frozen=True)
class RootIdentity:
    pair: tuple[int, int]
    volume_uuid: str | None = None

    @classmethod
    def from_config(cls, config):
        if "root_identity" not in config:
            if "root_volume_uuid" in config:
                raise ValueError("Orphan root volume UUID")
            return None
        pair = config["root_identity"]
        if (not isinstance(pair, list) or len(pair) != 2
                or any(type(number) is not int or not 0 <= number < 2**64 for number in pair)):
            raise ValueError("Invalid root identity")
        uuid = config.get("root_volume_uuid")
        if "root_volume_uuid" in config and (
            not isinstance(uuid, str) or len(uuid) != 32 or uuid == "0" * 32
            or any(c not in "0123456789abcdef" for c in uuid)
        ):
            raise ValueError("Invalid root volume UUID")
        return cls(tuple(pair), uuid)

    def accepts(self, current):
        """Only an already verified stable volume may tolerate dev renumbering."""
        if self.volume_uuid is None:
            return self.pair == current.pair
        return self.volume_uuid == current.volume_uuid and self.pair[1] == current.pair[1]

    def renumbering(self, current):
        if self.volume_uuid is not None and self.accepts(current) and self.pair[0] != current.pair[0]:
            return self.pair[0], current.pair[0]
        return None


def rebase_fingerprint(stamp, old, new, *, partial=False):
    """Reinterpret the old root volume's device number, preserving all other
    observation fields so the subsequent scan still detects actual changes."""
    if stamp is None:
        return None
    if not isinstance(stamp, (tuple, list)):
        raise ValueError("Invalid local fingerprint")
    number = lambda value: type(value) is int and 0 <= value < 2**63
    if (len(stamp) == 5 and all(number(value) for value in stamp[:3])
            and all(type(value) is int and -(2**63) <= value < 2**63 for value in stamp[3:])):
        position = 0
    elif not partial and len(stamp) == 3 and all(number(value) for value in stamp[:2]) and (
            isinstance(stamp[2], bytes) or number(stamp[2]) and stamp[2] <= 0xFFFFFFFF):
        position = 0
    elif (not partial and len(stamp) == 4 and stamp[0] == b"xattr"
          and all(number(value) for value in stamp[1:3])
          and isinstance(stamp[3], bytes) and len(stamp[3]) == 20):
        position = 1
    else:
        raise ValueError("Invalid local fingerprint")
    if stamp[position] != old:
        return tuple(stamp)
    if not number(new):
        raise ValueError("Device number outside fingerprint range")
    return (*stamp[:position], new, *stamp[position + 1:])


def _parse_volume_attributes(buffer):
    """Validate returned-attribute bitmap, bounds, nonzero UUID and APFS type."""
    if len(buffer) < 48:
        return None
    length, common, volume = struct.unpack_from("=III", buffer)
    if (not 48 <= length <= len(buffer) or not common & _ATTR_CMN_RETURNED_ATTRS
            or volume & (_ATTR_VOL_UUID | _ATTR_VOL_FSTYPENAME)
            != _ATTR_VOL_UUID | _ATTR_VOL_FSTYPENAME):
        return None
    uuid = buffer[24:40]
    offset, name_length = struct.unpack_from("=iI", buffer, 40)
    # attrreference_t offsets are relative to the reference at 40.
    start = 40 + offset
    end = start + name_length
    if uuid == bytes(16) or start < 48 or end > length or buffer[start:end] != b"apfs\0":
        return None
    return uuid.hex()


def _darwin_volume_query():
    try:
        function = ctypes.CDLL(None).fgetattrlist
    except AttributeError:
        return None
    function.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
    function.restype = ctypes.c_int
    return function


_VOLUME_QUERY = _darwin_volume_query() if sys.platform == "darwin" else None


def _apfs_volume_uuid(directory):
    if _VOLUME_QUERY is None:
        return None
    # struct attrlist from Darwin sys/attr.h, query the containing volume of
    # this open directory rather than resolving a possibly changed path.
    attrs = ctypes.create_string_buffer(struct.pack(
        "=HHIIIII", 5, 0, _ATTR_CMN_RETURNED_ATTRS,
        _ATTR_VOL_INFO | _ATTR_VOL_UUID | _ATTR_VOL_FSTYPENAME, 0, 0, 0
    ))
    buffer = ctypes.create_string_buffer(256)
    if _VOLUME_QUERY(directory, attrs, buffer, len(buffer), _FSOPT_REPORT_FULLSIZE):
        return None
    return _parse_volume_attributes(buffer.raw)


def observe_directory(directory):
    status = os.fstat(directory)
    if not stat.S_ISDIR(status.st_mode):
        raise OSError(ROOT_UNAVAILABLE)
    return RootIdentity((status.st_dev, status.st_ino), _apfs_volume_uuid(directory))


def root_identity(root):
    try:
        directory = os.open(root, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            return observe_directory(directory)
        finally:
            os.close(directory)
    except OSError:
        raise OSError(ROOT_UNAVAILABLE) from None
