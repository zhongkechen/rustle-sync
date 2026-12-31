# SPDX-License-Identifier: MPL-2.0

"""Detect destination-volume name equivalence and preserve original wire names."""

from dataclasses import dataclass
import errno
import os
from pathlib import Path
import secrets
import sys
import unicodedata

from .ignore import INTERNAL_NAMES, internal_name


PROBE_PREFIX = ".rustle-sync-volume-"


def _utf8(name):
    try:
        return name.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _ascii_lower(name):
    return bytes(byte + 32 if 65 <= byte <= 90 else byte for byte in name)


def windows_component_error(name, limit=255):
    """Return the ordinary Win32 filename rejection reason; never rewrite wire bytes."""
    text = _utf8(name)
    if text is None:
        return "non-UTF-8 component"
    if not text or text in (".", "..") or any(
        ord(ch) < 32 or ch in '<>:"/\\|?*' for ch in text
    ):
        return "invalid Windows filename character or component"
    if text.endswith((" ", ".")):
        return "trailing space or dot"
    # DOS device names are reserved even with an extension or spaces before
    # it; ¹²³ are also recognized as COM/LPT digits by Win32.
    stem = text.partition(".")[0].rstrip(" ").encode("utf-8").upper().decode("utf-8")
    if stem in ("CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$") or (
        len(stem) == 4 and stem[:3] in ("COM", "LPT") and stem[3] in "123456789¹²³"
    ):
        return "reserved Windows device name"
    if sum(1 + (ord(ch) > 0xffff) for ch in text) > limit:
        return "component exceeds destination UTF-16 name limit"
    return None


@dataclass(frozen=True)
class VolumeBehavior:
    case_insensitive: bool = False
    unicode_normalizing: bool = False
    utf8_only: bool = False
    name_max: int | None = None
    windows_names: bool = False

    @property
    def folds_names(self):
        return self.case_insensitive or self.unicode_normalizing

    def fold_name(self, name):
        if not self.folds_names:
            return name
        text = _utf8(name)
        if text is None:
            return _ascii_lower(name) if self.case_insensitive else name
        if self.unicode_normalizing:
            text = unicodedata.normalize("NFC", text)
        if self.case_insensitive:
            text = text.lower()
        return text.encode("utf-8")

    def equivalent(self, left, right):
        return left == right or self.folds_names and self.fold_name(left) == self.fold_name(right)

    def normalization_only(self, left, right):
        if left == right or not self.unicode_normalizing:
            return left == right
        left_text, right_text = _utf8(left), _utf8(right)
        if left_text is None or right_text is None:
            return False
        return unicodedata.normalize("NFC", left_text) == unicodedata.normalize("NFC", right_text)

    def unrepresentable_message(self, path):
        if self.windows_names:
            limit = min(self.name_max or 255, 255)
            for depth, part in enumerate(path, 1):
                if reason := windows_component_error(part, limit):
                    return (f"Cannot store Windows name: component {depth} ({reason}); "
                            "signed remote entry retained")
        elif self.utf8_only and any(_utf8(part) is None for part in path):
            return unrepresentable_message(path)
        return None

    def unrepresentable_path(self, path):
        return self.unrepresentable_message(path) is not None

    def encrypted_name_error(self, path):
        # F replica components are ASCII Base32. Unlike arbitrary Unicode
        # filenames, their byte lengths can be compared directly with NAME_MAX.
        if self.name_max is not None:
            for depth, part in enumerate(path, 1):
                if len(part) > self.name_max:
                    return (f"Cannot store encrypted name: component {depth} has {len(part)} bytes, "
                            f"exceeding destination NAME_MAX={self.name_max}; "
                            "F replica incomplete, signed remote entry retained")
        return None

    def reserved_alias(self, name):
        if internal_name(name):
            return True
        if not self.folds_names:
            return False
        folded = self.fold_name(name)
        if any(self.fold_name(reserved) == folded for reserved in INTERNAL_NAMES):
            return True
        if folded.startswith(self.fold_name(b".sync.")) or folded.startswith(self.fold_name(b".rustle-sync-")):
            return True
        return folded.endswith(self.fold_name(b".!sync")) or folded.endswith(self.fold_name(b".bts"))


CASE_SENSITIVE = VolumeBehavior()
CASE_INSENSITIVE = VolumeBehavior(case_insensitive=True)
NORMALIZING = VolumeBehavior(unicode_normalizing=True)
INSENSITIVE_NORMALIZING = VolumeBehavior(case_insensitive=True, unicode_normalizing=True)
UTF8_ONLY = VolumeBehavior(utf8_only=True)


def detect_volume(root):
    """Probe the destination directory instead of assuming behavior from the OS."""
    root = Path(root)
    windows_names = sys.platform == "win32"
    try:
        limit = None if windows_names else os.pathconf(root, "PC_NAME_MAX")
        name_max = limit if limit and limit > 0 else None
    except (OSError, ValueError):
        name_max = None
    probe = root / f"{PROBE_PREFIX}{secrets.token_hex(8)}"
    case_insensitive = False
    unicode_normalizing = False
    utf8_only = False
    try:
        probe.mkdir(mode=0o700)
        case_path = probe / "Aa"
        case_path.write_bytes(b"case")
        listed = {os.fsencode(entry.name) for entry in os.scandir(probe)}
        alias = probe / "aa"
        case_insensitive = b"Aa" in listed and alias.exists() and b"aa" not in listed
        nfc = unicodedata.normalize("NFC", "café").encode()
        nfd = unicodedata.normalize("NFD", "café").encode()
        if nfc != nfd:
            unicode_path = probe / os.fsdecode(nfc)
            unicode_path.write_bytes(b"unicode")
            listed = {os.fsencode(entry.name) for entry in os.scandir(probe)}
            nfd_path = probe / os.fsdecode(nfd)
            unicode_normalizing = nfc in listed and nfd_path.exists() and nfd not in listed
        if not windows_names:
            non_utf8 = os.path.join(os.fsencode(probe), b"utf8-\xff")
            try:
                fd = os.open(non_utf8, os.O_CREAT | os.O_WRONLY, 0o600)
                os.close(fd)
                os.unlink(non_utf8)
            except OSError as error:
                utf8_only = error.errno == getattr(errno, "EILSEQ", None)
        return VolumeBehavior(case_insensitive, unicode_normalizing, utf8_only, name_max, windows_names)
    except OSError:
        return VolumeBehavior(name_max=name_max, windows_names=windows_names)
    finally:
        try:
            for entry in os.scandir(probe):
                try:
                    os.unlink(entry.path)
                except OSError:
                    pass
            probe.rmdir()
        except OSError:
            pass


def list_names(directory):
    try:
        with os.scandir(directory) as entries:
            return [os.fsencode(entry.name) for entry in entries]
    except OSError:
        return None


def actual_name(directory, name, volume):
    names = list_names(directory)
    if names is None:
        return None
    if name in names:
        return name
    if not volume.folds_names:
        return None
    matches = [candidate for candidate in names if volume.equivalent(candidate, name)]
    return matches[0] if len(matches) == 1 else None


def equivalent_names(directory, name, volume):
    names = list_names(directory)
    if names is None:
        return []
    if name in names and not volume.folds_names:
        return [name]
    return [candidate for candidate in names if volume.equivalent(candidate, name)]


def display_path(path):
    return b"/".join(path).decode("utf-8", "replace")


def conflict_message(incoming, existing):
    return (
        f"Cannot store equivalent names {display_path(incoming)!r} and "
        f"{display_path(existing)!r} on this volume; both versions were preserved"
    )


def unrepresentable_message(path):
    return (
        f"Cannot store non-UTF-8 name {display_path(path)!r} "
        "on this volume; remote entry was left untouched"
    )
