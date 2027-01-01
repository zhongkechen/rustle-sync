# SPDX-License-Identifier: MPL-2.0

"""Direct peer client for standard (A/B, G/H), encrypted (D/E/F), and master (M) shares."""

import sys

__version__ = "0.7.0a1"

__all__ = ["Client", "RemoteEntry", "RemoteFile"]


def _is_windows():
    return sys.platform == "win32"


def _require_sync_platform():
    if _is_windows():
        raise NotImplementedError(
            "Native Windows sync operations are not supported yet; "
            "only help, version, and startup configuration inspection are available."
        )


def __getattr__(name):
    # Package metadata and CLI help do not require directory descriptors,
    # POSIX ACLs, file locks, or Unix network interfaces.
    if name not in __all__:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    _require_sync_platform()
    from .client import Client, RemoteEntry, RemoteFile

    globals().update(Client=Client, RemoteEntry=RemoteEntry, RemoteFile=RemoteFile)
    return globals()[name]


def __dir__():
    return sorted(set(globals()) | set(__all__))
