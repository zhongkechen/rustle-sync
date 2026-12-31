# SPDX-License-Identifier: MPL-2.0

"""Lexical policy for ordinary, fully-qualified Win32 server paths.

This deliberately does not resolve files, prove containment, or authorize I/O.
Native handle/volume checks still have to enforce the configured root.
"""

from .windows_names import windows_component_error


def windows_server_path(raw):
    """Return an ordinary display path or raise ValueError on ambiguous input."""
    text = raw.replace("/", "\\")
    if text.startswith(("\\\\?\\", "\\\\.\\")):
        raise ValueError("Device or extended namespace paths are not supported")
    if text.startswith("\\\\"):
        parts = text[2:].split("\\")
        if len(parts) < 2 or not parts[0] or not parts[1]:
            raise ValueError("UNC path requires both server and share")
        root = "\\\\" + "\\".join(parts[:2])
    elif len(text) >= 2 and text[0].isascii() and text[0].isalpha() and text[1] == ":":
        if len(text) < 3 or text[2] != "\\":
            raise ValueError("Drive-relative path is not fully qualified")
        parts = text[3:].split("\\")
        root = text[:3]
    else:
        raise ValueError("Expected a fully qualified Windows server path")

    # Validate UNC server/share names too; ordinary drive prefixes are not
    # filename components. Permit one trailing separator, but not empty
    # interior components, dot segments, reserved names, or ADS colons.
    if parts and parts[-1] == "":
        parts.pop()
    for component in parts:
        try:
            reason = windows_component_error(component.encode("utf-8"))
        except UnicodeError:
            reason = "non-UTF-8 component"
        if reason:
            raise ValueError("Invalid Windows path component: " + reason)

    if root.startswith("\\\\"):
        suffix = parts[2:]
        return root + ("\\" + "\\".join(suffix) if suffix else "")
    return root + "\\".join(parts)


def windows_display_path(raw):
    """Convert only ordinary drive/UNC forms emitted by native canonicalize."""
    if raw.startswith("\\\\?\\"):
        tail = raw[4:]
        if tail[:4].lower() == "unc\\":
            tail = "\\\\" + tail[4:]
        elif len(tail) < 3 or tail[1:3] != ":\\":
            raise ValueError("Device or extended namespace paths are not supported")
        return windows_server_path(tail)
    return windows_server_path(raw)
