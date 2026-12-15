# SPDX-License-Identifier: MPL-2.0

"""Match .sync/StreamsList rules and safely read/write Linux extended attributes."""

import errno
from fnmatch import fnmatchcase
import os

from .filesystem import open_source, safe_name


class StreamRules:
    """Whitelist rules from a share's `.sync/StreamsList`."""

    def __init__(self, content=b""):
        rules = []
        content = content.removeprefix(b"\xef\xbb\xbf").partition(b"\0")[0]
        for line in content.replace(b"\r", b"\n").split(b"\n"):
            if line.startswith(b"#"):
                continue
            line = line.strip(b" \t")
            if not line:
                continue
            exclude = line.startswith(b"!")
            pattern = line[1:] if exclude else line
            if not pattern:
                continue
            escaped = pattern.replace(b"[", b"[[]")
            rules.append((escaped, exclude))
        self.rules = tuple(rules)

    @classmethod
    def read(cls, root):
        try:
            with open_source(root, (b".sync", b"StreamsList")) as source:
                content = source.read(65537)
        except OSError as error:
            if error.errno not in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                raise
            return cls()
        except ValueError:
            return cls()
        if len(content) > 65536:
            raise ValueError(".sync/StreamsList exceeds 64 KiB")
        return cls(content)

    def __bool__(self):
        return bool(self.rules)

    def includes(self, attr_name):
        if not self.rules or not safe_name(attr_name):
            return False
        matched = False
        for pattern, exclude in self.rules:
            if fnmatchcase(attr_name, pattern):
                if exclude:
                    return False
                matched = True
        return matched


def _xattr_unsupported(error):
    return error.errno in (errno.EOPNOTSUPP, errno.ENOTSUP, errno.ENOSYS, errno.EPERM)


def list_xattrs(target, rules):
    """Return `{attr_bytes: value_bytes}` for whitelisted non-empty xattrs on `target`."""
    if not rules or not hasattr(os, "listxattr"):
        return {}
    try:
        names = os.listxattr(target, follow_symlinks=False)
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ENOTDIR, errno.EACCES) or _xattr_unsupported(error):
            return {}
        raise
    result = {}
    for name in names:
        raw_name = os.fsencode(name)
        if not rules.includes(raw_name):
            continue
        try:
            value = os.getxattr(target, raw_name, follow_symlinks=False)
        except OSError as error:
            if error.errno in (errno.ENOENT, errno.ENODATA, errno.EACCES) or _xattr_unsupported(error):
                continue
            raise
        if value:
            result[raw_name] = value
    return result


def read_xattr(target, attr_name):
    """Read a non-empty xattr value without following symlinks, or return None."""
    if not hasattr(os, "getxattr") or not safe_name(attr_name):
        return None
    try:
        value = os.getxattr(target, attr_name, follow_symlinks=False)
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ENODATA) or _xattr_unsupported(error):
            return None
        raise
    return value if value else None


def confirms_xattr_absence(root, parent, attr_name):
    """Confirm an attribute is absent, not just unavailable for inspection."""
    if not hasattr(os, "getxattr") or not safe_name(attr_name):
        return False
    try:
        with open_source(root, parent) as file:
            try:
                return not os.getxattr(file.fileno(), attr_name)
            except OSError as error:
                return error.errno == errno.ENODATA
    except (OSError, ValueError):
        # The file may have changed since the scan, or may not be readable.
        return False


def write_xattr(target, attr_name, value, *, create_only=False):
    """Set a non-empty xattr on `target` without following symlinks. Returns False if unsupported."""
    if not hasattr(os, "setxattr") or not safe_name(attr_name) or not value:
        return False
    try:
        flags = os.XATTR_CREATE if create_only else 0
        os.setxattr(target, attr_name, value, flags, follow_symlinks=False)
        return True
    except OSError as error:
        if (create_only and error.errno == errno.EEXIST) or _xattr_unsupported(error):
            return False
        raise


def remove_xattr(target, attr_name):
    """Remove an xattr from `target` without following symlinks. Returns True if removed."""
    if not hasattr(os, "removexattr") or not safe_name(attr_name):
        return False
    try:
        os.removexattr(target, attr_name, follow_symlinks=False)
        return True
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ENODATA) or _xattr_unsupported(error):
            return False
        raise
