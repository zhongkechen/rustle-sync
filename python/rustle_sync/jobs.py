# SPDX-License-Identifier: MPL-2.0

"""One-time file transfer jobs (Send Files / TransferJob) link codecs, staging, verification, and delivery."""

import base64
from contextlib import suppress
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
from secrets import token_hex
import shutil
import time
from urllib.parse import parse_qs, quote, urlencode

from .filedata import FileSource, file_fingerprint
from .filesystem import open_directory, open_source, safe_name
from .placeholders import read_marker
from .protocol import StandardKey, key_body
from .share_links import MAX_LINK, encode_web_link
from .tracker import format_host_port, parse_host_port
from .tree import is_sync_path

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


def _canonical_key(text):
    key = StandardKey(text)
    encoded = key.kind + base64.b32encode(key_body(key.key)).decode("ascii").rstrip("=")
    if encoded != text:
        raise ValueError("Noncanonical transfer share key")
    return key


def _job_endpoint(text):
    host, port = parse_host_port(text)
    if ":" in host:
        if "%" in host:
            raise ValueError("Invalid transfer IPv6 address")
    elif len(host) > 253 or not host.isascii() or not all(c.isalnum() or c in ".-" for c in host):
        raise ValueError("Invalid transfer hostname")
    return format_host_port(host, port)


def _validate_file(entry, path_field):
    if (not isinstance(entry, dict) or not isinstance(entry.get(path_field), str)
            or not isinstance(entry.get("tree_path"), str) or type(entry.get("size")) is not int
            or not 0 <= entry["size"] < (1 << 64)):
        raise ValueError("Invalid persisted transfer file")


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
        for field in ("expiration", "finish_time"):
            value = getattr(job, field)
            if type(value) is not int or not -(1 << 63) <= value < (1 << 63):
                raise ValueError(f"Invalid transfer {field}")
        for field in ("ttl", "total_size", "total_files"):
            value = getattr(job, field)
            if type(value) is not int or not 0 <= value < (1 << 64):
                raise ValueError(f"Invalid transfer {field}")
        if job.master and job.ttl > MAX_SHARE_FILE_TTL:
            raise ValueError("Invalid transfer lifetime")
        for field in ("usehosts", "searchlan", "searchdht", "usetracker", "relay"):
            if type(getattr(job, field)) is not bool:
                raise ValueError(f"Invalid transfer {field}")
        for field in ("tree_hash", "link", "error"):
            if not isinstance(getattr(job, field), str):
                raise ValueError(f"Invalid transfer {field}")
        if not all(isinstance(host, str) for host in job.hosts):
            raise ValueError("Invalid transfer hosts")
        if len({host.strip() for host in job.hosts if host.strip()}) > 64:
            raise ValueError("Too many transfer hosts")
        for host in job.hosts:
            if host.strip():
                _job_endpoint(host.strip())
        if job.link:
            parse_job_link(job.link)
        for entry in job.delivered_files:
            _validate_file(entry, "dest_path")
        for source in job.sources:
            _validate_file(source, "src_path")
            if type(source.get("is_dir")) is not bool or not isinstance(source.get("files"), list):
                raise ValueError("Invalid transfer source")
            for entry in source["files"]:
                _validate_file(entry, "path")
                if type(entry.get("mtime_ns")) is not int or not -(1 << 63) <= entry["mtime_ns"] < (1 << 63):
                    raise ValueError("Invalid transfer file timestamp")
                if entry.get("ino") is not None and (type(entry["ino"]) is not int or not 0 <= entry["ino"] < (1 << 64)):
                    raise ValueError("Invalid transfer file inode")
        for items, field in ((job.sources, "src_path"), (job.delivered_files, "dest_path")):
            if len({item[field] for item in items}) != len(items):
                raise ValueError("Duplicate transfer path")
        for source in job.sources:
            if len({item["path"] for item in source["files"]}) != len(source["files"]):
                raise ValueError("Duplicate transfer file path")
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
        _canonical_key(job.key)
        return job


def validate_job_registrations(jobs, configs):
    for fid, folder_cfg in configs.items():
        if not is_job_folder_id(fid):
            continue
        job = jobs.get(job_id_from_folder_id(fid))
        if job is None:
            raise ValueError("Missing persisted transfer job")
        if folder_cfg.service is not True or folder_cfg.key != job.key:
            raise ValueError("Unsupported transfer job registration")
        if job.state in (JOB_STATE_WORKING, JOB_STATE_SEEDING) and folder_cfg.path != job.staging_path:
            raise ValueError("Stored job folder path mismatch")
    for job in jobs.values():
        if job.state in (JOB_STATE_WORKING, JOB_STATE_SEEDING) and job_folder_id(job.id) not in configs:
            raise ValueError("Active transfer job has no service registration")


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
    if not text or len(text.encode("utf-8")) > MAX_LINK:
        raise ValueError("Transfer link must not be empty or exceed the size limit")

    if text.startswith(("rslsync://", "btsync://", "http://", "https://")):
        rest = text.split("://", 1)[1]
        if "#" in rest:
            query_str = rest.split("#", 1)[1]
        elif "?" in rest:
            query_str = rest.split("?", 1)[1]
        elif text.startswith(("http://", "https://")):
            raise ValueError("Missing file transfer fields")
        else:
            query_str = rest.lstrip("/")
    else:
        query_str = text.lstrip("?#")

    fields = parse_qs(query_str, keep_blank_values=True, max_num_fields=64)
    if fields.get("r", ["job"]) != ["job"] or any(len(values) != 1 for values in fields.values()):
        raise ValueError("Expected a file transfer link")
    parsed = {k: vals[-1] for k, vals in fields.items()}
    secret_raw = parsed.get("s", "").strip()
    if not secret_raw:
        raise ValueError("Transfer link is missing share secret ('s')")
    key = _canonical_key(secret_raw)
    if key.is_master or key.is_ciphertext_only:
        raise ValueError("Transfer link secret must be a standard or readable encrypted share key")

    name = (parsed.get("f") or "Shared Files").strip() or "Shared Files"

    def number(field):
        text = parsed.get(field) or "0"
        if not (text.isascii() and text.isdecimal()) or int(text) >= 1 << 63:
            raise ValueError(f"Invalid transfer link field {field!r}")
        return int(text)

    size = number("sz")
    job_type = number("t") if parsed.get("t") else JOB_TYPE_MASTER_SHARE_FILES
    expiration = number("e")
    files_count = number("fc")

    hosts: list[str] = []
    if parsed.get("h"):
        for item in parsed["h"].split(","):
            item = item.strip()
            if not item:
                continue
            hosts.append(_job_endpoint(item))
        if len(set(hosts)) > 64:
            raise ValueError("Too many transfer hosts")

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
        if (not is_sync_path((os.fsencode(src.name),))
                or not is_sync_path((os.fsencode(top_name),))):
            raise ValueError("Source name is not eligible for transfer")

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
                files.sort()
                cur_path = Path(current)
                rel_dir = cur_path.relative_to(src)
                prefix = tuple(os.fsencode(part) for part in (top_name, *rel_dir.parts))
                dirs[:] = sorted(dname for dname in dirs
                                 if is_sync_path((*prefix, os.fsencode(dname)))
                                 and not (cur_path / dname).is_symlink())
                for dname in dirs:
                    (dir_root / rel_dir / dname).mkdir(parents=True, exist_ok=True)
                for fname in files:
                    fpath = cur_path / fname
                    if (not is_sync_path((*prefix, os.fsencode(fname)))
                            or not fpath.is_file() or fpath.is_symlink()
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


def verify_downloaded_file(
    root: Path, disk_parts: tuple[bytes, ...], expected_hash: bytes | None, key: StandardKey, *, stamp=None,
) -> bool:
    """Check the current file identity and, where available, its signed content hash."""
    with open_source(root, disk_parts) as fh:
        current = file_fingerprint(os.fstat(fh.fileno()))
        if stamp is not None and current != stamp:
            return False
        src = FileSource(fh, current)
        if not expected_hash:
            return src.size == 0
        if src.size == 0:
            return False
        if key.enc_key is not None:
            # Encrypted shares verified each decrypted piece before installation.
            return True
        info = src.metadata(hash_fn=key.hash_fn)
        return key.hash_fn(info[b"pieces"]) == expected_hash


class DeliveryError(OSError):
    """A delivery stopped after publishing zero or more complete files."""

    def __init__(self, cause, delivered):
        super().__init__(str(cause))
        self.delivered = tuple(delivered)


def _deliver_one_file(recv_dir, dest_dir, disk_parts, size, stamp, delivered):
    if not disk_parts or not all(safe_name(part) for part in disk_parts):
        raise ValueError("Invalid transfer file path")
    rel_strs = tuple(os.fsdecode(p) for p in disk_parts)
    filename = Path(rel_strs[-1])
    # Start from the filesystem root. Applying no-follow only to the last
    # component of dest_dir would still follow replaced ancestor directories.
    destination_parts = (*dest_dir.parts[1:], *disk_parts[:-1])
    with open_source(recv_dir, disk_parts) as src, open_directory(
        dest_dir.anchor, destination_parts, create=True
    ) as directory:
        before = os.fstat(src.fileno())
        if before.st_size != size or (stamp is not None and file_fingerprint(before) != stamp):
            raise OSError("Transfer file changed before delivery")
        temp = f".rustle-sync-{token_hex(16)}.tmp"
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
        fd = os.open(temp, flags, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "wb") as out:
                shutil.copyfileobj(src, out)
                out.flush()
                after = os.fstat(src.fileno())
                if out.tell() != size or file_fingerprint(after) != file_fingerprint(before):
                    raise OSError("Transfer file changed during delivery")
                os.fchmod(out.fileno(), before.st_mode & 0o777)
                os.utime(out.fileno(), ns=(before.st_atime_ns, before.st_mtime_ns))
                os.fsync(out.fileno())
            with open_directory(dest_dir.anchor, destination_parts) as current:
                if not os.path.samestat(os.fstat(current), os.fstat(directory)):
                    raise OSError("Transfer destination directory changed")
                for index in range(10000):
                    name = filename.name if index == 0 else f"{filename.stem} ({index}){filename.suffix}"
                    try:
                        os.link(temp, name, src_dir_fd=directory, dst_dir_fd=directory,
                                follow_symlinks=False)
                        break
                    except FileExistsError:
                        continue
                else:
                    raise OSError("Too many destination conflicts")
                delivered.append({
                    "tree_path": "/".join(rel_strs),
                    "dest_path": str(dest_dir.joinpath(*rel_strs[:-1], name)),
                    "size": size,
                })
        finally:
            os.unlink(temp, dir_fd=directory)
        os.fsync(directory)


def deliver_received_files(
    recv_dir: Path, dest_dir: Path, live_files: list[tuple[tuple[bytes, ...], int]], *, fingerprints=None,
) -> tuple[dict, ...]:
    """Publish complete files without replacing existing entries or removing staging data."""
    dest_dir = dest_dir.absolute()
    delivered = []
    try:
        if any(part == ".." for part in dest_dir.parts):
            raise ValueError("Invalid transfer destination directory")
        for disk_parts, size in sorted(live_files, key=lambda item: item[0]):
            stamp = fingerprints[disk_parts] if fingerprints is not None else None
            _deliver_one_file(recv_dir, dest_dir, disk_parts, size, stamp, delivered)
    except (OSError, ValueError) as error:
        raise DeliveryError(error, delivered) from error
    return tuple(delivered)
