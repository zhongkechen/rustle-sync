# SPDX-License-Identifier: MPL-2.0

"""Root observations: persistent volume/subvolume identity, share ID hash, and local inode."""

import ctypes
import hashlib
import platform
from dataclasses import dataclass
import os
import stat
import struct
import sys

if sys.platform == "linux":
    import fcntl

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
    marker: str | None = None
    subvolume: str | None = None

    @classmethod
    def from_config(cls, config):
        if "root_identity" not in config:
            if any(k in config for k in ("root_volume_uuid", "root_id_hash", "root_subvolume")):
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
        def hex_field(name, length):
            if name not in config:
                return None
            value = config[name]
            if not isinstance(value, str) or len(value) != length or any(
                    c not in "0123456789abcdef" for c in value):
                raise ValueError("Invalid root identity extension")
            return value
        marker = hex_field("root_id_hash", 64)
        subvolume = hex_field("root_subvolume", 48)
        if subvolume is not None and (uuid is None or not _valid_subvolume(bytes.fromhex(subvolume))):
            raise ValueError("Invalid root subvolume")
        return cls(tuple(pair), uuid, marker, subvolume)

    def accepts(self, current):
        """Only an already verified stable volume may tolerate dev renumbering."""
        if self.marker is not None and self.marker != current.marker:
            return False
        if self.volume_uuid is not None and (
                self.volume_uuid != current.volume_uuid or self.subvolume != current.subvolume):
            return False
        if self.pair == current.pair:
            return True
        return (self.marker is not None and self.volume_uuid is not None
                and self.pair[1] == current.pair[1])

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


def is_numeric_folder_id(folder_id):
    """Return True iff folder_id is a canonical signed 64-bit integer string."""
    if not isinstance(folder_id, str) or not folder_id:
        return False
    try:
        value = int(folder_id)
    except ValueError:
        return False
    return -(2**63) <= value < 2**63 and str(value) == folder_id


def _valid_subvolume(value):
    if len(value) != 24:
        return False
    tree = int.from_bytes(value[:8], "little")
    return tree != 0


def _linux_libc():
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.fstatfs.argtypes = [ctypes.c_int, ctypes.c_void_p]
        libc.fstatfs.restype = ctypes.c_int
    except (OSError, AttributeError):
        return None
    try:
        libc.statx.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint32, ctypes.c_void_p]
        libc.statx.restype = ctypes.c_int
    except AttributeError:
        pass
    return libc


_LINUX_LIBC = _linux_libc() if sys.platform == "linux" else None


def _btrfs_statx_subvolume(directory):
    if _LINUX_LIBC is None or not hasattr(_LINUX_LIBC, "statx"):
        return None
    STATX_SUBVOL = 0x00008000
    AT_EMPTY_PATH = 0x1000
    stx = ctypes.create_string_buffer(256)
    if _LINUX_LIBC.statx(directory, b"", AT_EMPTY_PATH, STATX_SUBVOL, stx) != 0:
        return None
    mask = struct.unpack_from("=I", stx.raw, 0)[0]
    if not mask & STATX_SUBVOL:
        return None
    tree = struct.unpack_from("=Q", stx.raw, 160)[0]
    if tree == 0:
        return None
    return tree.to_bytes(8, "little") + bytes(16)


def _linux_volume_identity(directory):
    # asm-generic ioctl encoding, used by the supported Linux x86/arm64
    # architectures. Never identify a remote, overlay or transient FS by fsid.
    if _LINUX_LIBC is None or platform.machine() not in ("x86_64", "aarch64", "arm64", "i686", "i386", "riscv64"):
        return None, None
    buf = (ctypes.c_long * 64)()
    if _LINUX_LIBC.fstatfs(directory, ctypes.byref(buf)):
        return None, None
    fs_type = buf[0] & 0xffffffff
    try:
        if fs_type in (0xEF53, 0x58465342):  # ext family, XFS
            value = bytearray(17)
            try:
                fcntl.ioctl(directory, 0x80111500, value, True)  # FS_IOC_GETFSUUID
            except OSError:
                if fs_type == 0x58465342:
                    if struct.calcsize("P") != 8:
                        return None, None
                    # XFS_IOC_FSGEOMETRY_V1 (64-bit layout): UUID at offset 64.
                    geometry = bytearray(112)
                    fcntl.ioctl(directory, 0x80705864, geometry, True)
                    uuid = geometry[64:80]
                    return (uuid.hex(), None) if uuid != bytes(16) else (None, None)
                # Earlier Linux ext4 ABI: fsu_len, fsu_flags, UUID bytes.
                legacy = bytearray(struct.pack("=II", 16, 0) + bytes(16))
                fcntl.ioctl(directory, 0x8008662C, legacy, True)
                if struct.unpack_from("=II", legacy) != (16, 0) or legacy[8:] == bytes(16):
                    return None, None
                return legacy[8:].hex(), None
            if value[0] != 16 or value[1:] == bytes(16):
                return None, None
            return value[1:].hex(), None
        if fs_type == 0x9123683E and struct.calcsize("P") == 8:  # Btrfs, 64-bit UAPI layout
            fs = bytearray(1024)
            try:
                fcntl.ioctl(directory, 0x8400941F, fs, True)  # BTRFS_IOC_FS_INFO
                uuid = fs[16:32]
            except OSError:
                value = bytearray(17)
                fcntl.ioctl(directory, 0x80111500, value, True)  # FS_IOC_GETFSUUID
                if value[0] != 16:
                    return None, None
                uuid = bytes(value[1:])
            if uuid == bytes(16):
                return None, None
            sub = bytearray(504)
            try:
                fcntl.ioctl(directory, 0x81F8943C, sub, True)  # GET_SUBVOL_INFO
                tree = struct.unpack_from("=Q", sub)[0]
                identity = tree.to_bytes(8, "little") + sub[296:312]
            except OSError:
                identity = _btrfs_statx_subvolume(directory)
                if identity is None:
                    return None, None
            if not _valid_subvolume(identity):
                return None, None
            return uuid.hex(), identity.hex()
    except OSError:
        pass
    return None, None


_POSIX_ROOT_AVAILABLE = os.name == "posix"
if _POSIX_ROOT_AVAILABLE:
    _DIR_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
    _ID_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def _require_posix_root():
    if not _POSIX_ROOT_AVAILABLE:
        raise NotImplementedError("Native shared-directory identity observation is not supported on this platform")


def _read_marker(directory):
    _require_posix_root()
    try:
        meta = os.open(b".sync", _DIR_FLAGS, dir_fd=directory)
    except FileNotFoundError:
        return None
    try:
        try:
            fd = os.open(b"ID", _ID_FLAGS, dir_fd=meta)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as file:
            status = os.fstat(file.fileno())
            if not stat.S_ISREG(status.st_mode) or status.st_dev != os.fstat(directory).st_dev:
                raise OSError(ROOT_UNAVAILABLE)
            value = file.read(41)
            return value
    finally:
        os.close(meta)


def ensure_root_marker(root, identity, share, folder_id):
    _require_posix_root()
    # Internal service folders do not use numeric on-disk share IDs.
    if not is_numeric_folder_id(folder_id):
        return identity
    local_id = int(folder_id).to_bytes(8, "little", signed=True)
    directory = os.open(root, _DIR_FLAGS)
    try:
        if observe_directory(directory) != identity:
            raise OSError(ROOT_UNAVAILABLE)
        marker = _read_marker(directory)
        expected = share + local_id
        if marker is None:
            if identity.marker is not None:
                raise OSError(ROOT_UNAVAILABLE)
            try:
                os.mkdir(b".sync", 0o755, dir_fd=directory)
            except FileExistsError:
                pass
            meta = os.open(b".sync", _DIR_FLAGS, dir_fd=directory)
            try:
                if os.fstat(meta).st_dev != os.fstat(directory).st_dev:
                    raise OSError(ROOT_UNAVAILABLE)
                # Write to a temporary file first and publish via atomic no-replace
                # rename / hard link so a crash or ENOSPC never leaves an empty or
                # truncated .sync/ID behind. On volumes without either operation
                # (for example exFAT), fall back to exclusive creation.
                from .filesystem import NoClobberUnsupported, install_noclobber
                temp_name = os.fsencode(f".rustle-sync-id-{os.urandom(8).hex()}.tmp")
                fd = os.open(temp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                             | os.O_CLOEXEC, 0o600, dir_fd=meta)
                try:
                    with os.fdopen(fd, "wb") as file:
                        file.write(expected)
                        file.flush()
                        os.fsync(file.fileno())
                    try:
                        install_noclobber(meta, temp_name, b"ID")
                    except NoClobberUnsupported:
                        fd_direct = os.open(
                            b"ID", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                            | os.O_CLOEXEC, 0o600, dir_fd=meta,
                        )
                        with os.fdopen(fd_direct, "wb") as direct:
                            direct.write(expected)
                            direct.flush()
                            os.fsync(direct.fileno())
                finally:
                    try:
                        os.unlink(temp_name, dir_fd=meta)
                    except OSError:
                        pass
                os.fsync(meta)
                os.fsync(directory)
            finally:
                os.close(meta)
            marker = expected
        # First-time binding accepts an existing marker belonging to the same
        # share (share-only or share + prior local folder ID) so rebuilding
        # storage or re-adding an existing directory works. Already-bound
        # shares are verified against the full SHA-256 hash in RootIdentity.accepts.
        if not (marker == expected or marker == share
                or (len(marker) == len(share) + 8 and marker.startswith(share))):
            raise OSError(ROOT_UNAVAILABLE)
        current = observe_directory(directory)
        if (current.pair != identity.pair or current.volume_uuid != identity.volume_uuid
                or current.subvolume != identity.subvolume
                or current.marker != hashlib.sha256(marker).hexdigest()
                or root_identity(root) != current):
            raise OSError(ROOT_UNAVAILABLE)
        return current
    finally:
        os.close(directory)


def observe_directory(directory):
    _require_posix_root()
    status = os.fstat(directory)
    if not stat.S_ISDIR(status.st_mode):
        raise OSError(ROOT_UNAVAILABLE)
    uuid, subvolume = (_linux_volume_identity(directory) if sys.platform == "linux"
                       else (_apfs_volume_uuid(directory), None))
    marker = _read_marker(directory)
    return RootIdentity((status.st_dev, status.st_ino), uuid,
                        hashlib.sha256(marker).hexdigest() if marker is not None else None,
                        subvolume)


def root_identity(root):
    _require_posix_root()
    try:
        directory = os.open(root, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            return observe_directory(directory)
        finally:
            os.close(directory)
    except OSError:
        raise OSError(ROOT_UNAVAILABLE) from None
