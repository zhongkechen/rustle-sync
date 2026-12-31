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


# A delta is an optimization, not an alternative source of truth. Bound
# requests across the entire walk so widespread changes fall back to a full
# snapshot rather than issuing thousands of small sequential requests.
MAX_DIFF_NODE_PAGES = 128


class DiffBudget:
    def __init__(self):
        self.pages = 0
        self.children = 0
        self.size = 0

    def add_node(self, response, count):
        self.pages += 1
        self.children += count
        self.size += len(encode(response))
        if (self.pages > MAX_DIFF_NODE_PAGES or self.children > MAX_MANIFEST_ENTRIES
                or self.size > MAX_MANIFEST_BYTES):
            raise ValueError("Incremental manifest walk exceeds budget")


def diff_node(tunnel, channel, path, expected, budget, *, hash_fn=sha, digest_size=20):
    """Authenticate one directory page sequence against its parent digest."""
    if len(path) > MAX_PATH_DEPTH or len(expected) != digest_size:
        raise ValueError("Invalid incremental directory path or digest")
    key = b"/" + b"/".join(path) + b"/" if path else b"/"
    empty = bytes(digest_size)
    children = {}
    leaf = None
    while True:
        if budget.pages >= MAX_DIFF_NODE_PAGES or len(children) > MAX_NODE_OFFSET:
            raise ValueError("Incremental manifest walk exceeds budget")
        query = key if not children else {b"path": key, b"from": len(children)}
        tunnel.message(channel, {b"m": b"get_nodes", b"paths": [query]})
        response = tunnel.expect(channel, b"nodes")
        nodes = response[b"nodes"]
        if set(nodes) != {key}:
            raise ValueError("Unexpected incremental directory response")
        node = nodes[key]
        # A terminal page can omit the remaining-child count. The complete
        # directory digest below still authenticates the returned children.
        page, summary, more = node[b"children"], node[b"file"], node.get(b"more", 0)
        if (not isinstance(page, dict) or node[b"offset"] != len(children)
                or not isinstance(summary, bytes) or len(summary) != digest_size
                or (leaf is not None and summary != leaf) or (not path and summary != empty)
                or not isinstance(more, int) or more < 0
                or len(page) > MAX_NODE_CHILDREN or children.keys() & page.keys()
                or (more and not page) or (len(path) == MAX_PATH_DEPTH and page)
                or any(not safe_name(name) or not isinstance(digest, bytes)
                       or len(digest) != digest_size for name, digest in page.items())):
            raise ValueError("Invalid incremental directory page")
        budget.add_node(response, len(page))
        leaf = summary
        children.update(page)
        if not more:
            break
    if children:
        digest = hash_fn(b"".join(children[name] for name in sorted(children)))
        if leaf != empty:
            digest = hash_fn(leaf + digest)
    else:
        digest = leaf
    if digest != expected:
        raise ValueError("Incremental directory hashes differ from the advertised snapshot")
    return leaf, children


def availability_bits(root, response, *, hash_fn=sha, digest_size=20):
    bits = response.get(b"bitlist")
    digest = response.get(b"hash")
    if (not isinstance(bits, bytes) or not bits or not isinstance(digest, bytes)
            or len(digest) != digest_size or hash_fn(root + bits) != digest):
        raise ValueError("Peer did not provide a verifiable availability bitlist")
    return bits


def availability_counts(entries, bits):
    """Decode the digest-checked availability summary in path order.

    The Merkle digest covers signed main records, not unsigned piece counts.
    Never copy a local have value to an unchanged remote entry.
    """
    offset = 0
    for path in sorted(entries):
        main = entries[path][b"main"]
        count = main.get(b"npieces", 0)
        if offset >= len(bits) or not isinstance(count, int) or count < 0:
            raise ValueError("Invalid availability bitlist")
        flag = bits[offset]
        offset += 1
        if flag == 1 and main[b"state"] == 1:
            have = count
        elif flag == 2 and (main[b"state"] == 2 or count > 0):
            have = 0
        elif flag == 8 and main[b"state"] == 1 and main[b"type"] in (1, 5) and count > 0:
            have = 0  # An unselected entry is not a source for pieces.
        elif flag == 4 and main[b"state"] == 1 and offset + 8 <= len(bits):
            have = int.from_bytes(bits[offset:offset + 4], "little")
            offset += 8  # The trailing 4 bytes describe the remote piece bitmap.
            if not 0 < have < count:
                raise ValueError("Invalid partial piece count")
        else:
            raise ValueError("Invalid availability flag")
        yield path, have
    if offset != len(bits):
        raise ValueError("Availability bitlist does not match the manifest")


def verify_entry(entry, verifier, expected_hash, *, hash_fn=sha, sign_raw=False, enc_key=None):
    main = entry[b"main"]
    raw = encode(main)
    digest = hash_fn(raw)
    if enc_key is not None and b"epart" not in main:
        from .encrypted import encrypt_manifest_main
        signed_raw = encode(encrypt_manifest_main(main, enc_key))
        signed_digest = hash_fn(signed_raw)
    else:
        signed_raw = raw
        signed_digest = digest
    verifier.verify(entry[b"sig"], signed_raw if sign_raw else signed_digest)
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
