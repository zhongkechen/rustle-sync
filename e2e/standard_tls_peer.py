# SPDX-License-Identifier: MPL-2.0

"""Synthetic standard TLS peer; implementation imports occur only in the child."""

import base64
from contextlib import redirect_stdout
from ipaddress import ip_address
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys

from client_adapters import LOOPBACK


def context(identity, password, cipher):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # mutually authenticated PSK; no certificate cipher
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers(cipher)
    ctx.set_psk_client_callback(lambda _: (identity, password))
    return ctx


def exchange(message):
    # Credentials and payload are synthetic, but still use private pipes
    # rather than command-line arguments or logs. run() kills and reaps on timeout.
    result = subprocess.run(
        [sys.executable, str(Path(__file__).resolve())],
        input=json.dumps(message), text=True, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, timeout=30,
    )
    if result.returncode:
        raise AssertionError(f"Standard TLS peer failed (exit {result.returncode})")
    try:
        return json.loads(result.stdout)
    except ValueError:
        raise AssertionError("Invalid standard TLS peer reply") from None


def main():
    from rustle_sync.filesystem import safe_path
    from rustle_sync.protocol import StandardKey, SocketWire, Tunnel
    from rustle_sync.publish import _publish_on_tunnel

    request = json.load(sys.stdin)
    if request["operation"] == "generate":
        key = StandardKey.generate(version=2)
        result = {"write_key": key.key.decode("ascii"), "read_key": key.read_key,
                  "share": key.share.hex(), "password": key.password.hex()}
    elif request["operation"] == "publish":
        key = StandardKey(request["write_key"])
        port, cipher, i = request["port"], request["cipher"], request["index"]
        payload = bytes.fromhex(request["payload"])
        ctx = context(base64.b32encode(key.share).decode("ascii"), key.password, cipher)
        with socket.create_connection((LOOPBACK, port), timeout=5) as sock:
            with ctx.wrap_socket(sock) as tls:
                if tls.cipher()[0] != cipher:
                    raise AssertionError("Unexpected TLS cipher")
                tunnel = Tunnel(SocketWire(tls, timeout=10), ip_address(LOOPBACK),
                                port, key, secure_share=key.share,
                                peer_id=bytes([0x20 + i]) + bytes(19), verbose=False)
                with redirect_stdout(sys.stderr):
                    result = _publish_on_tunnel(tunnel, key, safe_path(request["name"]),
                                                payload, len(payload))
    else:
        raise ValueError("Unknown standard TLS fixture operation")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
