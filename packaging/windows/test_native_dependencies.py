# SPDX-License-Identifier: MPL-2.0
"""Execute native dependencies of the installed Python wheel from clean cwd."""

from importlib.resources import files
from pathlib import Path
import sqlite3
import ssl
import sys
from tempfile import TemporaryDirectory

import _sqlite3
import cryptography
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.bindings import _rust
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import rustle_sync


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    venv = Path(sys.prefix).resolve()
    check(sys.prefix != sys.base_prefix, "a fresh wheel environment is required")
    for module in (rustle_sync, cryptography, _rust):
        check(Path(module.__file__).resolve().is_relative_to(venv),
              f"{module.__name__} not loaded from installed environment")
    if sys.platform == "win32":
        for module in (_sqlite3, _rust):
            check(Path(module.__file__).suffix.lower() == ".pyd",
                  f"{module.__name__} is not a native extension")

    aes = AESGCM(bytes(32))  # fixed disposable probe vector, never a real key
    nonce = bytes(12)
    encrypted = aes.encrypt(nonce, b"rustle", b"probe")
    check(aes.decrypt(nonce, encrypted, b"probe") == b"rustle", "AES-GCM mismatch")
    modified = encrypted[:-1] + bytes([encrypted[-1] ^ 1])
    try:
        aes.decrypt(nonce, modified, b"probe")
    except InvalidTag:
        pass
    else:
        raise RuntimeError("AES-GCM accepted modified authentication tag")

    # Exercise the installed canonical state schema, actual disk DB and reopen.
    schema = files("rustle_sync").joinpath("state_schema.sql").read_text(encoding="utf-8")
    with TemporaryDirectory(dir=".") as directory:
        database = Path(directory).resolve() / "state.sqlite3"
        connection = sqlite3.connect(database)
        try:
            connection.executescript(schema)
            connection.execute("INSERT INTO settings(name, value) VALUES (?, ?)",
                               ("native-deps-probe", "sqlite-ok"))
            connection.commit()
        finally:
            connection.close()
        connection = sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)
        try:
            value = connection.execute(
                "SELECT value FROM settings WHERE name = 'native-deps-probe'"
            ).fetchone()
            check(value == ("sqlite-ok",), "SQLite reopen mismatch")
            check(connection.execute("PRAGMA integrity_check").fetchone() == ("ok",),
                  "SQLite integrity check failed")
        finally:
            connection.close()

    # This context uses the installed CPython TLS backend with verification on.
    context = ssl.create_default_context()
    check(context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED,
          "unexpected default TLS verification policy")
    print("cryptography:", cryptography.__version__, backend.openssl_version_text())
    print("CPython TLS:", ssl.OPENSSL_VERSION)
    print("SQLite:", sqlite3.sqlite_version)
    print("Installed native dependencies passed: authenticated encryption, SQLite schema/reopen")


if __name__ == "__main__":
    main()
