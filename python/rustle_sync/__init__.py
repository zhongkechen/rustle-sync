# SPDX-License-Identifier: MPL-2.0

"""Direct peer client for standard (A/B, G/H), encrypted (D/E/F), and master (M) shares."""

__version__ = "0.5.0a1"

from .client import Client, RemoteEntry, RemoteFile

__all__ = ["Client", "RemoteEntry", "RemoteFile"]
