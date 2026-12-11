# SPDX-License-Identifier: MPL-2.0

"""Self-contained browser links; the hub never receives the URL fragment."""

from base64 import b64encode
from hashlib import sha256
from importlib.resources import files
from ipaddress import ip_address
import re
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit

from .protocol import StandardKey
from .tracker import format_host_port, parse_host_port

MAX_LINK = 8192
HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)


def normalize_link_domain(value):
    """Return an HTTP(S) origin; a bare domain uses HTTPS."""
    if value is None or value == "":
        return None
    if not isinstance(value, str) or any(char.isspace() or ord(char) < 33 for char in value):
        raise ValueError("link_domain must be a hostname or an HTTP(S) origin")
    if "://" not in value:
        value = "https://" + value
    try:
        url = urlsplit(value)
        host, port = url.hostname, url.port
        if (url.scheme not in ("http", "https") or not host or url.username is not None
                or url.password is not None or url.path not in ("", "/") or "?" in value or "#" in value
                or "\\" in value or "%" in host or port == 0 or url.netloc.endswith(":")):
            raise ValueError
        try:
            ip = ip_address(host)
        except ValueError:
            if url.netloc.startswith("["):
                raise ValueError
            host = host.encode("idna").decode("ascii").lower()
            if len(host) > 253 or not all(HOST_LABEL.fullmatch(label) for label in host.rstrip(".").split(".")):
                raise ValueError
            authority = host if port is None else f"{host}:{port}"
        else:
            authority = format_host_port(str(ip), port) if port is not None else (
                f"[{ip}]" if ip.version == 6 else str(ip))
    except (ValueError, UnicodeError):
        raise ValueError("link_domain must be a hostname or an HTTP(S) origin without credentials, path, or query") from None
    return f"{url.scheme}://{authority}"


def normalize_link_path(path):
    """Canonicalize an absolute HTTP path without dot segments or escaped separators."""
    if (not isinstance(path, str) or not path.startswith("/") or "//" in path or len(path) > 4096
            or any(ch.isspace() or ord(ch) < 33 or ch in "\\?#" for ch in path)
            or re.search(r"%(?![0-9a-fA-F]{2})", path)):
        raise ValueError("Expected an absolute link path without query or fragment")
    parts = []
    for segment in path.split("/"):
        decoded = unquote(segment, errors="strict")
        if (decoded in (".", "..") or any(ch in "/\\%" or ord(ch) < 32 or ord(ch) == 127 for ch in decoded)):
            raise ValueError("Invalid link path segment")
        parts.append(quote(decoded, safe="-._~!$&'()*+,;=:@"))
    return "/".join(parts)


def normalize_link_url(value):
    """Accept a full HTTP(S) URL, with legacy domain-only values defaulting to /link."""
    if value is None or value == "":
        return None
    if not isinstance(value, str) or any(ch.isspace() or ord(ch) < 33 or ch in "\\?#" for ch in value):
        raise ValueError("link_url must be an HTTP(S) URL without a query or fragment")
    full = value if "://" in value else "https://" + value
    url = urlsplit(full)
    origin = normalize_link_domain(f"{url.scheme}://{url.netloc}")
    return origin + normalize_link_path(url.path or "/link")


def encode_web_link(domain, kind, fields):
    base = normalize_link_url(domain)
    if base is None:
        raise ValueError("Configure link_url to create a browser link")
    link = base + "#" + urlencode([("r", kind), *fields], quote_via=quote)
    if len(link) > MAX_LINK:
        raise ValueError("Share link exceeds the size limit")
    return link


def encode_folder_link(domain, name, key, *, hosts=()):
    fields = [("f", name), ("s", key)]
    if hosts:
        fields.append(("h", ",".join(hosts)))
    return encode_web_link(domain, "folder", fields)


def parse_folder_link(value):
    """Read a folder key from an HTTPS/HTTP fragment without visiting the URL."""
    if not isinstance(value, str) or len(value) > MAX_LINK:
        raise ValueError("Invalid folder share link")
    url = urlsplit(value.strip())
    if url.scheme not in ("http", "https") or not url.hostname or url.username is not None or url.query:
        raise ValueError("Expected a Rustle Sync folder link")
    fields = parse_qs(url.fragment, keep_blank_values=True, max_num_fields=16, encoding="utf-8", errors="strict")
    if (fields.get("r") != ["folder"] or any(len(values) != 1 for values in fields.values())
            or set(fields) - {"r", "s", "f", "h"} or "s" not in fields):
        raise ValueError("Expected a Rustle Sync folder link")
    key = StandardKey(fields["s"][0])
    if key.is_master or key.is_ciphertext_only:
        raise ValueError("This key cannot join a folder link")
    hosts = []
    for item in fields.get("h", [""])[0].split(","):
        if item.strip():
            host, port = parse_host_port(item.strip())
            hosts.append(format_host_port(host, port))
    return key, fields.get("f", [""])[0], tuple(dict.fromkeys(hosts))


_LINK_ASSETS = files(__package__).joinpath("assets")
LINK_CSS = _LINK_ASSETS.joinpath("link.css").read_bytes()
LINK_JS = _LINK_ASSETS.joinpath("link.js").read_bytes()
LINK_PAGE = _LINK_ASSETS.joinpath("link.html").read_bytes()


# Embed only static, hashed assets. A reverse proxy can expose one arbitrary
# landing path (with or without a trailing slash) without rewriting asset URLs.
def _csp_hash(payload):
    return "'sha256-" + b64encode(sha256(payload).digest()).decode("ascii") + "'"


LINK_CSP = (
    "default-src 'none'; script-src " + _csp_hash(LINK_JS) +
    "; style-src " + _csp_hash(LINK_CSS) +
    "; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
)
