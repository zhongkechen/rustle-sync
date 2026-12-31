# SPDX-License-Identifier: MPL-2.0

def windows_component_error(name, limit=255):
    """Return the ordinary Win32 filename rejection reason; never rewrite wire bytes."""
    try:
        text = name.decode("utf-8")
    except UnicodeDecodeError:
        return "non-UTF-8 component"
    if not text or text in (".", "..") or any(
        ord(ch) < 32 or ch in '<>:"/\\|?*' for ch in text
    ):
        return "invalid Windows filename character or component"
    if text.endswith((" ", ".")):
        return "trailing space or dot"
    # DOS device names are reserved even with an extension or spaces before
    # it; ¹²³ are also recognized as COM/LPT digits by Win32.
    stem = text.partition(".")[0].rstrip(" ").encode("utf-8").upper().decode("utf-8")
    if stem in ("CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$") or (
        len(stem) == 4 and stem[:3] in ("COM", "LPT") and stem[3] in "123456789¹²³"
    ):
        return "reserved Windows device name"
    if sum(1 + (ord(ch) > 0xffff) for ch in text) > limit:
        return "component exceeds destination UTF-16 name limit"
    return None
