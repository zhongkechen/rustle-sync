# SPDX-License-Identifier: MPL-2.0

"""Remote directory pages and signed file manifests."""

from .codec import encode, sha
from .filesystem import MAX_PATH_DEPTH, safe_name


MAX_PAGES = 4096
FILE_PAGE = 256
MAX_QUERY_PATHS = 1000
MAX_NODE_CHILDREN = 1000
MAX_NODE_OFFSET = FILE_PAGE * MAX_PAGES
# Independent of the sender's preferred page size; shared across one pull.
MAX_MANIFEST_ENTRIES = 2_097_152
MAX_MANIFEST_BYTES = 256 * 1024 * 1024


class ManifestBudget:
    def __init__(self):
        self.entries = 0
        self.size = 0

    def add_page(self, page, files):
        self.entries += len(files)
        self.size += len(encode(page))
        if self.entries > MAX_MANIFEST_ENTRIES or self.size > MAX_MANIFEST_BYTES:
            raise ValueError("Manifest exceeds snapshot budget")


def node_summary_and_children(tunnel, channel, path, expected_hash, *, hash_fn=sha, digest_size=20):
    key = b"/" + b"/".join(path) + b"/" if path else b"/"
    children = {}
    summary = None
    query = key
    for _ in range(MAX_PAGES):
        tunnel.message(channel, {b"m": b"get_nodes", b"paths": [query]})
        node = tunnel.expect(channel, b"nodes")[b"nodes"][key]
        page = node.get(b"children", {})
        if node[b"offset"] != len(children) or children.keys() & page.keys():
            raise ValueError("Directory pagination changed during the pull")
        if any(len(digest) != digest_size for digest in page.values()):
            raise ValueError("Unexpected directory digest size")
        if path:
            if summary is not None and node[b"file"] != summary:
                raise ValueError("Directory summary changed between pages")
            summary = node[b"file"]
        children.update(page)
        if not node.get(b"more", 0):
            break
        if not page:
            raise ValueError("Directory page made no progress")
        query = {b"path": key, b"from": len(children)}
    else:
        raise ValueError("Too many directory pages")
    if children:
        digest = hash_fn(b"".join(children[name] for name in sorted(children)))
        if path:
            digest = hash_fn(summary + digest)
    else:
        digest = summary if path else bytes(digest_size)
    if digest != expected_hash:
        raise ValueError("Directory node hashes do not match the advertised snapshot")
    return summary, children


def node_children(tunnel, channel, path, expected_hash, *, hash_fn=sha, digest_size=20):
    _, children = node_summary_and_children(
        tunnel, channel, path, expected_hash, hash_fn=hash_fn, digest_size=digest_size,
    )
    return children


def manifest_entries(tunnel, channel, names, *, budget=None):
    budget = ManifestBudget() if budget is None else budget
    # Keep every request within the common wire limit, including CLI listing
    # of shares with more than 1,000 top-level paths. Finish each cursor
    # before opening the next batch and keep the snapshot budget shared.
    for start in range(0, len(names), MAX_QUERY_PATHS):
        paths = [b"/" + name + b"//" for name in names[start:start + MAX_QUERY_PATHS]]
        tunnel.message(channel, {b"m": b"get_files", b"paths": paths})
        for page in range(MAX_PAGES):
            manifest = tunnel.expect(channel, b"files")
            files = manifest[b"files"]
            more = manifest.get(b"more", 0)
            if not isinstance(files, list) or not isinstance(more, int) or more < 0:
                raise ValueError("Invalid manifest page")
            if more and (not files or page + 1 == MAX_PAGES):
                raise ValueError("Manifest pagination did not complete")
            budget.add_page(manifest, files)
            yield from files
            if not more:
                break
            tunnel.message(channel, {b"m": b"get_files_next"})


def verify_entry(entry, verifier, expected_hash, *, hash_fn=sha, sign_raw=False):
    raw = encode(entry[b"main"])
    digest = hash_fn(raw)
    verifier.verify(entry[b"sig"], raw if sign_raw else digest)
    if digest != expected_hash:
        raise ValueError("Signed manifest differs from the advertised directory snapshot")


def snapshot_entries(
    tunnel, channel, root, *,
    include_dirs=False, include_deleted=False, include_symlinks=False, include_xattrs=False,
    hash_fn=sha, digest_size=20,
):
    """Yield `(path, entry, leaf_digest)` verified against the advertised directory snapshot."""
    names = sorted(name for name in root if safe_name(name))
    if not names:
        return
    directories = {(): root}
    seen = set()
    for entry in manifest_entries(tunnel, channel, names):
        main = entry[b"main"]
        state = main[b"state"]
        entry_type = main[b"type"]
        if state == 2 and not include_deleted:
            continue
        if state not in (1, 2):
            continue
        if entry_type == 2 and not include_dirs:
            continue
        if entry_type == 3 and not include_symlinks:
            continue
        if entry_type == 5 and not include_xattrs:
            continue
        if entry_type not in (1, 2, 3, 5):
            continue
        path = tuple(main[b"path"])
        min_depth = 2 if entry_type == 5 else 1
        if not min_depth <= len(path) <= MAX_PATH_DEPTH or any(not safe_name(part) for part in path):
            raise ValueError("Invalid manifest path")
        if entry_type == 3 and not isinstance(main.get(b"link"), bytes):
            raise ValueError("Symbolic link manifest is missing link target")
        if path in seen:
            raise ValueError("Duplicate entry in the directory snapshot")
        seen.add(path)
        try:
            for depth in range(1, len(path)):
                parent = path[:depth]
                if parent not in directories:
                    digest = directories[parent[:-1]][parent[-1]]
                    directories[parent] = node_children(
                        tunnel, channel, parent, digest, hash_fn=hash_fn, digest_size=digest_size,
                    )
            expected = directories[path[:-1]][path[-1]]
        except KeyError as error:
            raise ValueError("Manifest path is absent from the directory snapshot") from error

        if entry_type in (1, 2):
            leaf = hash_fn(encode(main))
            if leaf == expected:
                if entry_type == 2:
                    directories.setdefault(path, {})
                yield path, entry, leaf
            else:
                summary, children = node_summary_and_children(
                    tunnel, channel, path, expected, hash_fn=hash_fn, digest_size=digest_size,
                )
                if summary != leaf:
                    raise ValueError("Node summary does not match its signed manifest")
                directories[path] = children
                yield path, entry, leaf
        else:
            yield path, entry, expected


def file_entries(tunnel, channel, root, *, hash_fn=sha, digest_size=20):
    """Yield live regular-file entries and their expected hashes in the snapshot."""
    yield from snapshot_entries(
        tunnel, channel, root, include_dirs=False, include_deleted=False,
        hash_fn=hash_fn, digest_size=digest_size,
    )
