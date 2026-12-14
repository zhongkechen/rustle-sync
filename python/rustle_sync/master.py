# SPDX-License-Identifier: MPL-2.0

"""Master folder (M key) identity, linked-device records, and cross-device share sync."""

import base64
from contextlib import suppress
import os
from pathlib import Path
import secrets
import time
import unicodedata

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .codec import decode, encode
from .tree import is_sync_path


MASTER_FOLDER_ID = "__master__"
CUR_VERSION = 0x03010003  # 3.1.3 packed version integer (50397187)
MIN_VERSION = 0x02000000  # 2.0.0 packed version integer (33554432)


def local_folder_label(name):
    """Return a portable single directory component, or None."""
    if not isinstance(name, str) or any(unicodedata.category(ch) == "Cc" for ch in name):
        return None
    clean = name.strip()
    try:
        raw = clean.encode("utf-8")
    except UnicodeError:
        return None
    return clean if len(raw) <= 240 and is_sync_path((raw,)) else None


def peer_id_base32(peer_id: bytes) -> str:
    if not isinstance(peer_id, bytes) or len(peer_id) != 20:
        raise ValueError("Expected a 20-byte peer ID")
    return base64.b32encode(peer_id).decode("ascii")


def peer_id_from_base32(value: str) -> bytes:
    text = value.strip().upper()
    if len(text) != 32 or not text.isascii():
        raise ValueError("Expected a 32-character Base32 peer ID")
    raw = base64.b32decode(text.encode("ascii"))
    if len(raw) != 20:
        raise ValueError("Expected a 20-byte decoded peer ID")
    return raw


def _generate_rsa_pair() -> tuple[bytes, bytes]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_der = priv.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_der = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pub_der, priv_der


def generate_identity(name: str) -> dict:
    """Create a bencoded identity.dat dictionary."""
    clean = name.strip()
    if not 1 <= len(clean) <= 255:
        raise ValueError("Identity name must be 1 to 255 characters")
    access_pub, access_priv = _generate_rsa_pair()
    authority_pub, authority_priv = _generate_rsa_pair()
    file_seed = secrets.token_bytes(32)
    file_pub = Ed25519PrivateKey.from_private_bytes(file_seed).public_key().public_bytes_raw()
    return {
        b"name": clean.encode("utf-8"),
        b"public_keys": {
            b"access": access_pub,
            b"authority": authority_pub,
            b"file": file_pub,
        },
        b"private_keys": {
            b"access": access_priv,
            b"authority": authority_priv,
            b"file": file_seed,
        },
    }


def build_device_info(
    peer_id: bytes,
    name: str,
    *,
    def_mode: int = 0,
    disconnected: bool = False,
    storage_path: str | Path | None = None,
    used_by_sync: int = 0,
    ip: bytes = b"::",
    mac: bytes = b"00:00:00:00:00:00",
    last_seen: int | None = None,
) -> dict:
    """Create a bencoded devices/<Base32(peer_id)>/info.dat dictionary."""
    total_space = 0
    free_space = 0
    if storage_path is not None:
        with suppress(OSError):
            st = os.statvfs(storage_path)
            total_space = st.f_blocks * st.f_frsize
            free_space = st.f_bavail * st.f_frsize
    return {
        b"aod": 0,
        b"cur_version": CUR_VERSION,
        b"def_mode": int(def_mode),
        b"disconnected": 1 if disconnected else 0,
        b"free_space": int(free_space),
        b"ip": ip,
        b"last_seen": int(time.time()) if last_seen is None else int(last_seen),
        b"mac": mac,
        b"min_version": MIN_VERSION,
        b"name": name.encode("utf-8"),
        b"peerid": peer_id_base32(peer_id).encode("ascii"),
        b"total_space": int(total_space),
        b"type": 2,
        b"used_by_sync": int(used_by_sync),
    }


def build_folder_advertisement(name: str, secret: str, *, deleted: bool = False, timestamp: int | None = None) -> dict:
    """Create a bencode record advertising a regular share across linked devices."""
    return {
        b"deleted": 1 if deleted else 0,
        b"name": name.encode("utf-8"),
        b"secret": secret.encode("ascii"),
        b"time": int(time.time()) if timestamp is None else int(timestamp),
    }


def write_bencode_atomic(path: Path, payload: dict, *, mode: int = 0o600, ignore_keys: tuple[bytes, ...] = ()) -> bool:
    """Atomically write a bencode dictionary if semantically changed. Returns True if written."""
    raw = encode(payload)
    if path.is_file() and not path.is_symlink():
        with suppress(OSError, ValueError):
            existing = path.read_bytes()
            if existing == raw:
                return False
            if ignore_keys:
                old_dict = decode(existing)
                if isinstance(old_dict, dict):
                    old_cmp = {k: v for k, v in old_dict.items() if k not in ignore_keys}
                    new_cmp = {k: v for k, v in payload.items() if k not in ignore_keys}
                    if old_cmp == new_cmp:
                        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".rustle-sync-{secrets.token_hex(8)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)
    return True


def read_bencode_file(path: Path) -> dict | None:
    if not path.is_file() or path.is_symlink():
        return None
    try:
        data = decode(path.read_bytes())
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def read_master_directory(root: Path) -> tuple[dict | None, dict[str, dict], dict[str, list[tuple[str, dict]]]]:
    """Return `(identity_dict, devices_by_b32, folder_ads_by_share_key)` from a master folder directory."""
    identity = read_bencode_file(root / "identity.dat")
    devices: dict[str, dict] = {}
    folder_ads: dict[str, list[tuple[str, dict]]] = {}
    devices_dir = root / "devices"
    if not devices_dir.is_dir() or devices_dir.is_symlink():
        return identity, devices, folder_ads
    for entry in sorted(devices_dir.iterdir()):
        if not entry.is_dir() or entry.is_symlink():
            continue
        info = read_bencode_file(entry / "info.dat")
        if info is not None and isinstance(info.get(b"peerid"), bytes):
            pid_str = info[b"peerid"].decode("ascii", "ignore").upper()
            if len(pid_str) == 32:
                devices[pid_str] = info
        fdir = entry / "folders"
        if fdir.is_dir() and not fdir.is_symlink():
            for ffile in sorted(fdir.iterdir()):
                if not ffile.is_file() or ffile.is_symlink() or not ffile.name.endswith(".dat"):
                    continue
                rec = read_bencode_file(ffile)
                if rec is not None and isinstance(rec.get(b"secret"), bytes):
                    folder_ads.setdefault(ffile.stem, []).append((entry.name.upper(), rec))
    return identity, devices, folder_ads
