# SPDX-License-Identifier: MPL-2.0

"""One-time file transfer jobs (Send Files / TransferJob) link codecs, staging, verification, and delivery."""

import base64
from contextlib import suppress
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import shutil
import time
from urllib.parse import parse_qs, quote, urlencode, urlsplit

from .filedata import FileSource
from .filesystem import open_source
from .index import disk_stamp
from .placeholders import read_marker
from .protocol import StandardKey
from .share_links import MAX_LINK, encode_web_link
from .tracker import format_host_port, parse_host_port

from .state_contract import JOB_FIELDS, JOB_REQUIRED, read_record, valid_folder_id, write_record

JOB_FOLDER_PREFIX = "__job_"

JOB_TYPE_MASTER_TRANSFER = 0
JOB_TYPE_CONTINUOUS_MASTER = 1
JOB_TYPE_SLAVE_TRANSFER = 2
JOB_TYPE_SCRIPT_ONLY = 3
JOB_TYPE_MASTER_SHARE_FILES = 4
JOB_TYPE_SLAVE_SHARE_FILES = 5

JOB_STATE_INVALID = 0
JOB_STATE_WAITING_COMMIT = 1
JOB_STATE_WORKING = 3
JOB_STATE_SEEDING = 7
JOB_STATE_FINISHED = 10
JOB_STATE_EXPIRED = 11
JOB_STATE_ERROR = 12
JOB_STATE_VERSION = 13

DEFAULT_SHARE_FILE_TTL = 3 * 86400  # 3 days (matches rslsync share_file_ttl default)
MAX_SHARE_FILE_TTL = 365 * 86400


def job_folder_id(job_id: str) -> str:
    return f"{JOB_FOLDER_PREFIX}{job_id}"


def is_job_folder_id(folder_id: str) -> bool:
    return isinstance(folder_id, str) and folder_id.startswith(JOB_FOLDER_PREFIX)


def job_id_from_folder_id(folder_id: str) -> str:
    return folder_id[len(JOB_FOLDER_PREFIX):]


@dataclass(frozen=True)
class TransferJobRecord:
    id: str
    master: bool
    job_type: int
    state: int
    name: str
    key: str
    dest_path: str
    staging_path: str
    created_at: int
    ttl: int = DEFAULT_SHARE_FILE_TTL
    expiration: int = 0
    finish_time: int = 0
    total_size: int = 0
    total_files: int = 0
    tree_hash: str = ""
    sources: tuple[dict, ...] = ()
    delivered_files: tuple[dict, ...] = ()
    hosts: tuple[str, ...] = ()
    usehosts: bool = True
    searchlan: bool = True
    searchdht: bool = False
    usetracker: bool = False
    relay: bool = False
    link: str = ""
    error: str = ""

    def to_dict(self) -> dict:
        return write_record(self, JOB_FIELDS, arrays=("sources", "delivered_files", "hosts"))

    @classmethod
    def from_dict(cls, raw: dict) -> "TransferJobRecord":
        return cls(**read_record(raw, JOB_FIELDS, JOB_REQUIRED,
                                 arrays=("sources", "delivered_files", "hosts")))

    @classmethod
    def from_disk(cls, raw: dict, storage: Path) -> "TransferJobRecord":
        job = cls.from_dict(raw)
        if not valid_folder_id(job.id) or len(job.id) > 120:
            raise ValueError("Invalid transfer job identifier")
        if type(job.master) is not bool or type(job.job_type) is not int or job.job_type != (
            JOB_TYPE_MASTER_SHARE_FILES if job.master else JOB_TYPE_SLAVE_SHARE_FILES
        ):
            raise ValueError("Unsupported transfer job type")
        allowed = ((JOB_STATE_WAITING_COMMIT, JOB_STATE_SEEDING) if job.master else
                   (JOB_STATE_WORKING, JOB_STATE_FINISHED))
        if type(job.state) is not int or job.state not in (*allowed, JOB_STATE_EXPIRED, JOB_STATE_ERROR):
            raise ValueError("Unsupported transfer job state")
        stage = storage / ".TransferJobs" / job.id / ("staging" if job.master else "recv")
        if job.staging_path != str(stage):
            raise ValueError("Unexpected transfer staging directory")
        if not isinstance(job.dest_path, str) or not (job.master or Path(job.dest_path).is_absolute()):
            raise ValueError("Invalid transfer destination")
        if not isinstance(job.name, str):
            raise ValueError("Missing transfer job name")
        if type(job.created_at) is not int or not -(1 << 63) <= job.created_at < (1 << 63):
            raise ValueError("Invalid transfer creation timestamp")
        if not isinstance(job.key, str):
            raise ValueError("Missing transfer share key")
        if StandardKey(job.key).key.decode("ascii") != job.key:
            raise ValueError("Noncanonical transfer share key")
        return job


def encode_job_link(
    *,
    name: str,
    secret: str,
    job_id: str,
    size: int = 0,
    expiration: int = 0,
    files_count: int = 0,
    hosts: tuple[str, ...] | list[str] = (),
    job_type: int = JOB_TYPE_MASTER_SHARE_FILES,
    link_domain: str | None = None,
) -> str:
    """Encode a one-time file transfer link using the rslsync:// scheme."""
    params: list[tuple[str, str]] = [("f", name or "files")]
    if size > 0:
        params.append(("sz", str(int(size))))
    params.append(("t", str(int(job_type))))
    params.append(("s", secret))
    params.append(("i", job_id))
    if expiration and int(expiration) > 0:
        params.append(("e", str(int(expiration))))
    if files_count and int(files_count) > 0:
        params.append(("fc", str(int(files_count))))
    clean_hosts = [h for h in hosts if h]
    if clean_hosts:
        params.append(("h", ",".join(clean_hosts)))
    if link_domain:
        return encode_web_link(link_domain, "job", params)
    return "rslsync://" + urlencode(params, quote_via=quote)


def parse_job_link(raw_link: str, *, now: float | None = None) -> dict:
    """Parse a transfer URI, a web link with a fragment or query, or a raw query string."""
    text = (raw_link or "").strip()
    if not text or len(text) > MAX_LINK:
        raise ValueError("Transfer link must not be empty or exceed the size limit")

    query_str = ""
    if text.startswith(("rslsync://", "btsync://")):
        after_scheme = text.split("://", 1)[1]
        if after_scheme.startswith("?"):
            query_str = after_scheme[1:]
        elif "#" in after_scheme:
            query_str = after_scheme.split("#", 1)[1]
        elif "?" in after_scheme:
            query_str = after_scheme.split("?", 1)[1]
        else:
            query_str = after_scheme.lstrip("/")
    elif text.startswith(("http://", "https://")):
        parts = urlsplit(text)
        query_str = parts.fragment or parts.query
    else:
        query_str = text.lstrip("?#")

    fields = parse_qs(query_str, keep_blank_values=True, max_num_fields=64)
    if "r" in fields and (fields["r"] != ["job"] or any(len(values) != 1 for values in fields.values())):
        raise ValueError("Expected a file transfer link")
    parsed = {k: vals[-1] for k, vals in fields.items()}
    secret_raw = parsed.get("s", "").strip()
    if not secret_raw:
        raise ValueError("Transfer link is missing share secret ('s')")
    key = StandardKey(secret_raw)
    if key.is_master or key.is_ciphertext_only:
        raise ValueError("Transfer link secret must be a standard or readable encrypted share key")

    name = (parsed.get("f") or "Shared Files").strip() or "Shared Files"
    size = 0
    if parsed.get("sz"):
        try:
            size = max(0, int(parsed["sz"]))
        except ValueError:
            raise ValueError("Invalid size ('sz') in transfer link") from None
    job_type = JOB_TYPE_MASTER_SHARE_FILES
    if parsed.get("t"):
        try:
            job_type = int(parsed["t"])
        except ValueError:
            raise ValueError("Invalid type ('t') in transfer link") from None
    expiration = 0
    if parsed.get("e"):
        try:
            expiration = max(0, int(parsed["e"]))
        except ValueError:
            raise ValueError("Invalid expiration ('e') in transfer link") from None
    files_count = 0
    if parsed.get("fc"):
        try:
            files_count = max(0, int(parsed["fc"]))
        except ValueError:
            raise ValueError("Invalid file count ('fc') in transfer link") from None

    hosts: list[str] = []
    if parsed.get("h"):
        for item in parsed["h"].split(","):
            item = item.strip()
            if not item:
                continue
            host, port = parse_host_port(item)
            hosts.append(format_host_port(host, port))

    now_ts = time.time() if now is None else float(now)
    expired = bool(expiration > 0 and now_ts > expiration)
    return {
        "name": name,
        "secret": key.key.decode("ascii"),
        "key_type": key.kind,
        "job_id": (parsed.get("i") or "").strip(),
        "size": size,
        "type": job_type,
        "expiration": expiration,
        "expired": expired,
        "files_count": files_count,
        "hosts": tuple(dict.fromkeys(hosts)),
    }


def _deduplicate_name(base: str, used: set[str]) -> str:
    clean = Path(base).name or "file"
    if clean not in used:
        used.add(clean)
        return clean
    stem = Path(clean).stem
    suffix = Path(clean).suffix
    idx = 1
    while True:
        candidate = f"{stem} ({idx}){suffix}"
        if candidate not in used:
            used.add(candidate)
            return candidate
        idx += 1


def _link_or_copy(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        dst.unlink()
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)


def stage_source_paths(sources: list[dict] | tuple[dict, ...], staging_dir: Path) -> tuple[tuple[dict, ...], int, int, str]:
    """Stage attached regular files/directories into staging_dir and record commit-time snapshots."""
    if not sources:
        raise ValueError("Cannot commit a transfer job with no files attached")
    if staging_dir.exists():
        shutil.rmtree(staging_dir)
    staging_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    used_top: set[str] = set()
    updated_sources: list[dict] = []
    total_size = 0
    total_files = 0
    tree_hasher = hashlib.sha256()

    for entry in sources:
        src = Path(entry["src_path"]).resolve()
        if not src.exists():
            raise FileNotFoundError(f"Source path no longer exists: {src}")
        top_name = _deduplicate_name(entry.get("tree_path") or src.name, used_top)
        snapshots: list[dict] = []

        if src.is_file():
            if read_marker(src.parent, (os.fsencode(src.name),)) is not None:
                raise ValueError("Download the file before sending its placeholder")
            st = src.stat()
            dst = staging_dir / top_name
            _link_or_copy(src, dst)
            total_size += st.st_size
            total_files += 1
            snapshots.append({
                "path": str(src),
                "tree_path": top_name,
                "size": st.st_size,
                "mtime_ns": st.st_mtime_ns,
                "ino": st.st_ino,
            })
            tree_hasher.update(f"F:{top_name}:{st.st_size}:{st.st_mtime_ns}\n".encode("utf-8"))
        elif src.is_dir():
            dir_root = staging_dir / top_name
            dir_root.mkdir(parents=True, exist_ok=True)
            for current, dirs, files in os.walk(src):
                dirs.sort()
                files.sort()
                cur_path = Path(current)
                rel_dir = cur_path.relative_to(src)
                for dname in dirs:
                    (dir_root / rel_dir / dname).mkdir(parents=True, exist_ok=True)
                for fname in files:
                    fpath = cur_path / fname
                    if (not fpath.is_file() or fpath.is_symlink()
                            or read_marker(cur_path, (os.fsencode(fname),)) is not None):
                        continue
                    st = fpath.stat()
                    rel_file = (Path(top_name) / rel_dir / fname).as_posix()
                    _link_or_copy(fpath, staging_dir / rel_file)
                    total_size += st.st_size
                    total_files += 1
                    snapshots.append({
                        "path": str(fpath),
                        "tree_path": rel_file,
                        "size": st.st_size,
                        "mtime_ns": st.st_mtime_ns,
                        "ino": st.st_ino,
                    })
                    tree_hasher.update(f"F:{rel_file}:{st.st_size}:{st.st_mtime_ns}\n".encode("utf-8"))
        else:
            raise ValueError(f"Unsupported source path type: {src}")

        updated_sources.append({
            "src_path": str(src),
            "tree_path": top_name,
            "is_dir": src.is_dir(),
            "size": sum(s["size"] for s in snapshots),
            "files": snapshots,
        })

    if total_files == 0:
        raise ValueError("Attached path(s) contain no regular files to transfer")

    # Transfer manifests encode tree_hash as unpadded Base32 (RFC 4648 alphabet).
    tree_hash = base64.b32encode(tree_hasher.digest()[:20]).decode("ascii").rstrip("=")
    return tuple(updated_sources), total_size, total_files, tree_hash


def source_files_modified(sources: tuple[dict, ...]) -> str | None:
    """Return a reason string if any committed source file was modified or deleted on disk."""
    for entry in sources:
        for snap in entry.get("files", ()):
            fpath = Path(snap["path"])
            try:
                st = fpath.stat()
            except OSError:
                return f"Source file removed: {fpath.name}"
            if (
                st.st_size != snap["size"]
                or st.st_mtime_ns != snap["mtime_ns"]
                or ("ino" in snap and st.st_ino != snap["ino"])
            ):
                return f"Source file modified: {fpath.name}"
    return None


def verify_downloaded_file(root: Path, disk_parts: tuple[bytes, ...], expected_hash: bytes | None, key: StandardKey) -> bool:
    """Re-read a received file from disk and verify its digest against the signed manifest hash."""
    if not expected_hash:
        return True
    if key.enc_key is not None:
        # Encrypted shares already verified every decrypted piece against epieces before installation
        return True
    target = root.joinpath(*(os.fsdecode(p) for p in disk_parts))
    stamp = disk_stamp(target)
    if stamp is None:
        return False
    with open_source(root, disk_parts) as fh:
        src = FileSource(fh, stamp)
        if src.size == 0:
            return True
        info = src.metadata(hash_fn=key.hash_fn)
        actual = key.hash_fn(info[b"pieces"])
        return actual == expected_hash


def unique_destination_path(dest_dir: Path, rel_parts: tuple[str, ...]) -> Path:
    """Compute a conflict-safe path inside dest_dir using numbered suffixes ('name (1).ext')."""
    if not rel_parts:
        raise ValueError("Empty relative path")
    target_dir = dest_dir.joinpath(*rel_parts[:-1]) if len(rel_parts) > 1 else dest_dir
    target_dir.mkdir(parents=True, exist_ok=True)
    filename = rel_parts[-1]
    candidate = target_dir / filename
    if not candidate.exists():
        return candidate
    stem = Path(filename).stem
    suffix = Path(filename).suffix
    idx = 1
    while True:
        alt = target_dir / f"{stem} ({idx}){suffix}"
        if not alt.exists():
            return alt
        idx += 1


def deliver_received_files(recv_dir: Path, dest_dir: Path, live_files: list[tuple[tuple[bytes, ...], int]]) -> tuple[dict, ...]:
    """Move verified files from recv_dir into dest_dir with conflict-safe numbering."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    delivered: list[dict] = []
    for disk_parts, size in sorted(live_files, key=lambda item: item[0]):
        rel_strs = tuple(os.fsdecode(p) for p in disk_parts)
        src = recv_dir.joinpath(*rel_strs)
        if not src.is_file():
            continue
        dst = unique_destination_path(dest_dir, rel_strs)
        try:
            shutil.move(str(src), str(dst))
        except OSError:
            shutil.copy2(src, dst)
            with suppress(OSError):
                src.unlink()
        delivered.append({
            "tree_path": "/".join(rel_strs),
            "dest_path": str(dst),
            "size": size,
        })
    return tuple(delivered)
