# SPDX-License-Identifier: MPL-2.0

"""Field names of the versioned disk contract, not runtime class layouts."""

import os

from .filesystem import safe_path
from .ignore import internal_name


APPLICATION_ID = 0x52534C53
SCHEMA_VERSION = 1
FOLDER_FIELDS = (
    "id", "key", "name", "path", "hosts", "usehosts", "deletetotrash", "override",
    "paused", "searchlan", "searchdht", "usetracker", "relay", "selective",
    "selected", "excluded", "transferpriority", "service", "legacy_placeholders",
    "placeholders", "native_group", "native_id", "native_pending",
)
FOLDER_REQUIRED = frozenset(("id", "key", "name", "path"))
JOB_FIELDS = (
    "id", "master", "job_type", "state", "name", "key", "dest_path",
    "staging_path", "created_at", "ttl", "expiration", "finish_time",
    "total_size", "total_files", "tree_hash", "sources", "delivered_files",
    "hosts", "usehosts", "searchlan", "searchdht", "usetracker", "relay", "link", "error",
)
JOB_REQUIRED = frozenset(JOB_FIELDS[:9])


def read_record(raw, fields, required, *, arrays=()):
    if not isinstance(raw, dict) or not required.issubset(raw):
        raise ValueError("Invalid persisted state record")
    result = {field: raw[field] for field in fields if field in raw}
    for field in arrays:
        if field in result:
            if not isinstance(result[field], (list, tuple)):
                raise ValueError(f"Expected an array in the persisted {field!r} field")
            result[field] = tuple(result[field])
    return result


def write_record(obj, fields, *, arrays=()):
    result = {field: getattr(obj, field) for field in fields}
    for field in arrays:
        result[field] = list(result[field])
    return result


def valid_folder_id(value):
    """A portable, opaque identifier that is safe as a cache directory name."""
    return (isinstance(value, str) and 1 <= len(value) <= 128 and value.isascii()
            and all(char.isalnum() or char in "_-" for char in value))


def folder_format(key):
    """Return the persisted credential family (empty key denotes advanced)."""
    if key == "":
        return "advanced"
    if not isinstance(key, str) or key[:1] not in "ABDEFGHM":
        raise ValueError("Invalid stored share key family")
    return key[0]


def _selection_bytes(path):
    parts = safe_path(path)
    if any(internal_name(part) for part in parts):
        raise ValueError("Invalid stored selection path")
    return b"/".join(parts)


def read_folder_selection(row, field):
    """Absent format denotes a pre-release row of ordinary filesystem strings.

    A formatted v1 row always holds lowercase hex of the full relative bytes.
    Never guess whether a filename such as 'ff' is a legacy name or hex.
    """
    fmt = row.get("format")
    if "format" in row and fmt != folder_format(row["key"]):
        raise ValueError("Stored format differs from share key")
    values = row.get(field, [])
    if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
        raise ValueError(f"Expected an array of stored {field} paths")
    result = []
    for value in values:
        if "format" not in row:
            raw = _selection_bytes(value)
        else:
            raw = bytes.fromhex(value)
            if raw.hex() != value:
                raise ValueError(f"Invalid hexadecimal {field} path")
            raw = _selection_bytes(raw)
        result.append(os.fsdecode(raw))
    return tuple(result)


def write_folder_selection(paths):
    return [_selection_bytes(path).hex() for path in paths]
