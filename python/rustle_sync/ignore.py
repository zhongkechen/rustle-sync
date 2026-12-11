# SPDX-License-Identifier: MPL-2.0

"""Match the byte-oriented rules in a standard share's .sync/IgnoreList."""

import errno
from fnmatch import fnmatchcase

from .filesystem import open_source


INTERNAL_NAMES = frozenset((b".sync", b".SyncID", b".SyncIgnore", b".SyncArchive",
                            b"transfer_job_commit", b"root_acl_entry"))


def internal_name(name):
    return (name in INTERNAL_NAMES or name.startswith((b".sync.", b".rustle-sync-"))
            or name.endswith((b".!sync", b".bts")))


class IgnoreRules:
    def __init__(self, content=b""):
        rules = []
        content = content.removeprefix(b"\xef\xbb\xbf").partition(b"\0")[0]
        for line in content.replace(b"\r", b"\n").split(b"\n"):
            if line.startswith(b"#"):
                continue
            line = line.strip(b" \t")
            include = line.startswith(b"!")
            pattern = line[1:] if include else line
            components = pattern.strip(b"/").split(b"/")
            if not all(components):
                continue
            anchored = pattern.startswith(b"/") or len(components) > 1
            # Escape fnmatch's character classes. The original only interprets * and ?.
            patterns = tuple(part.replace(b"[", b"[[]") for part in components)
            rules.append((patterns, anchored, include))
        self.rules = sorted(rules, key=lambda rule: (len(rule[0]), rule[2]), reverse=True)

    @classmethod
    def read(cls, root):
        try:
            with open_source(root, (b".sync", b"IgnoreList")) as source:
                content = source.read(65537)
        except OSError as error:
            if error.errno not in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                raise
            return cls()
        except ValueError:
            return cls()  # IgnoreList is not a regular file.
        if len(content) > 65536:
            raise ValueError(".sync/IgnoreList exceeds 64 KiB")
        return cls(content)

    def excludes_entry(self, path):
        for patterns, anchored, include in self.rules:
            match = self._matches(path, patterns) if anchored else fnmatchcase(path[-1], patterns[0])
            if match:
                return not include
        return False

    def excludes(self, path):
        return bool(self.rules) and any(self.excludes_entry(path[:depth]) for depth in range(1, len(path) + 1))

    @staticmethod
    def _matches(path, patterns):
        positions = [0]
        for pattern in patterns:
            if pattern == b"**":
                positions = range(positions[0], len(path) + 1)
            else:
                positions = [index + 1 for index in positions
                             if index < len(path) and fnmatchcase(path[index], pattern)]
                if not positions:
                    return False
        return len(path) in positions
