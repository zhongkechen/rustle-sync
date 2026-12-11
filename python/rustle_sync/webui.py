# SPDX-License-Identifier: MPL-2.0

"""Self-contained, zero-dependency Web UI assets served at /gui/."""

from importlib.resources import files

WEBUI_HEADERS = {
    "Content_Security_Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'"
    ),
    "X_Content_Type_Options": "nosniff",
    "X_Frame_Options": "DENY",
    "Referrer_Policy": "no-referrer",
}

_ASSETS = files(__package__).joinpath("assets")

INDEX_HTML = _ASSETS.joinpath("index.html").read_bytes()
APP_CSS = _ASSETS.joinpath("app.css").read_bytes()
APP_JS = _ASSETS.joinpath("app.js").read_bytes()
