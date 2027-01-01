# SPDX-License-Identifier: MPL-2.0

"""Signed folder tree, path queries and version selection."""

from bisect import bisect_left
from collections import defaultdict, deque
from functools import cached_property
from itertools import islice
from struct import pack

from .codec import encode, sha
from .filesystem import safe_name
from .ignore import internal_name
from .pieces import piece_bitmap


EMPTY_ROOT = bytes(20)


def is_sync_path(path):
    return 1 <= len(path) <= 32 and all(safe_name(part) and not internal_name(part) for part in path)


def newer(left, right, *, hash_fn=sha):
    """Compare two signed versions according to the standard-share merge order."""
    a, b = left[b"main"], right[b"main"]
    if a[b"owner"] == b[b"owner"] and a.get(b"otime", 0) and b.get(b"otime", 0):
        return a[b"otime"] > b[b"otime"]
    if (a[b"time"] == b[b"time"] and a[b"owner"] != b[b"owner"]
            and a[b"type"] == b[b"type"] == 1 and a[b"state"] != b[b"state"]):
        if a.get(b"size") == b.get(b"size") == 0 and a.get(b"perm") == b.get(b"perm"):
            return a[b"state"] == 2
    return (a[b"time"], len(a.get(b"hash", b"")), hash_fn(encode(a))) > (
        b[b"time"], len(b.get(b"hash", b"")), hash_fn(encode(b)),
    )


class Tree:
    def __init__(self, entries, partials=None, *, unselected=(), hash_fn=sha, digest_size=20):
        self.entries = entries
        self.partials = partials or {}
        self.unselected = frozenset(unselected)
        self.hash_fn = hash_fn
        self.digest_size = digest_size
        self.empty_root = bytes(digest_size)
        self.leaves = {path: hash_fn(encode(entry[b"main"])) for path, entry in entries.items()}
        children = defaultdict(set)
        for path in self.leaves:
            for depth, part in enumerate(path):
                children[path[:depth]].add(part)
        nodes = set(self.leaves) | set(children)
        hashes = {}
        self.children = {}
        for path in sorted(nodes, key=len, reverse=True):
            leaf = self.leaves.get(path, b"")
            descendants = {name: hashes[path + (name,)] for name in sorted(children.get(path, ()))}
            self.children[path] = descendants
            hashes[path] = hash_fn(leaf + hash_fn(b"".join(descendants.values()))) if descendants and leaf else (
                hash_fn(b"".join(descendants.values())) if descendants else leaf
            )
        self.root = hashes.get((), self.empty_root)

    def verify(self, verifier, root, *, sign_raw=False):
        if self.root != root:
            raise ValueError("Manifest differs from the advertised folder root")
        for path, entry in self.entries.items():
            payload = encode(entry[b"main"]) if sign_raw else self.leaves[path]
            verifier.verify(entry[b"sig"], payload)

    @cached_property
    def _ordered_paths(self):
        return tuple(sorted(self.entries))

    def entries_under(self, prefix):
        """Iterate a component-aligned prefix in the immutable tree snapshot."""
        paths = self._ordered_paths
        for i in range(bisect_left(paths, prefix), len(paths)):
            path = paths[i]
            if path[:len(prefix)] != prefix:
                break
            yield path, self.entries[path]

    def availability(self):
        return self._availability

    @cached_property
    def _availability(self):
        bits = bytearray()
        for path in self._ordered_paths:
            entry = self.entries[path]
            main = entry[b"main"]
            have = entry.get(b"have", 0)
            pieces = main.get(b"npieces", 0)
            live = main[b"state"] == 1
            available = live and have == pieces
            partial = self.partials.get(path)
            # Not-selected content is advertised as unavailable even when
            # local pieces are complete, empty, or partial.
            if live and path in self.unselected:
                bits.append(8)
            elif available:
                bits.append(1)
            elif have == 0:
                bits.append(2)
            elif partial and live and have > 0:
                bits.append(4)
                bits.extend(pack("<I", len(partial)))
                bits.extend(self.hash_fn(piece_bitmap(main[b"npieces"], partial, padded=True))[:4])
            else:
                bits.append(2)
        return (self.hash_fn(self.root + bits) if bits else self.hash_fn(b"")), bytes(bits)

    def remaining_children(self, path, offset):
        return max(0, len(self.children.get(path, {})) - offset)

    def node(self, path, offset, limit):
        children = self.children.get(path, {})
        page = dict(islice(children.items(), offset, offset + limit))
        return {b"offset": offset, b"children": page, b"file": self.leaves.get(path, self.empty_root),
                b"more": max(0, len(children) - offset - len(page))}

    def manifest_cursor(self, paths):
        """Create a bounded cursor over the immutable, component-ordered snapshot."""
        ordered = self._ordered_paths
        requested = sorted(tuple(part for part in value.split(b"/") if part)
                           for value in paths)
        prefixes = []
        for prefix in requested:
            if not prefixes or prefix[:len(prefixes[-1])] != prefixes[-1]:
                prefixes.append(prefix)
        ranges = []
        for prefix in prefixes:
            start = bisect_left(ordered, prefix)
            # Appending a zero byte to the final component is the immediate
            # lexicographic boundary above all paths starting with this
            # exact component (unlike a textual filename prefix).
            end = (bisect_left(ordered, (*prefix[:-1], prefix[-1] + b"\0"))
                   if prefix else len(ordered))
            if end > start:
                ranges.append((start, end))
        return ManifestCursor(self, ranges)

    def query(self, paths):
        cursor = self.manifest_cursor(paths)
        return cursor.page(cursor.remaining)


class ManifestCursor:
    """Retain ranges/cursors, never a second list of all matching records."""

    def __init__(self, tree, ranges):
        self.tree = tree
        self.ranges = deque(ranges)
        self.remaining = sum(end - start for start, end in ranges)

    def page(self, limit):
        count = min(limit, self.remaining)
        result = []
        while len(result) < count:
            start, end = self.ranges.popleft()
            stop = min(end, start + count - len(result))
            result.extend(self.tree.entries[path] for path in self.tree._ordered_paths[start:stop])
            if stop < end:
                self.ranges.appendleft((stop, end))
        self.remaining -= len(result)
        return result
