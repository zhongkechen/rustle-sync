# SPDX-License-Identifier: MPL-2.0

"""Synthetic standard TLS peer; implementation imports occur only in the child."""

import base64
from contextlib import contextmanager, redirect_stdout
from ipaddress import ip_address
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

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


@contextmanager
def connected_tunnel(key, request, peer_id):
    from rustle_sync.protocol import SocketWire, Tunnel

    port, cipher = request["port"], request["cipher"]
    ctx = context(base64.b32encode(key.share).decode("ascii"), key.password, cipher)
    with socket.create_connection((LOOPBACK, port), timeout=5) as sock:
        with ctx.wrap_socket(sock) as tls:
            if tls.cipher()[0] != cipher:
                raise AssertionError("Unexpected TLS cipher")
            yield Tunnel(SocketWire(tls, timeout=10), ip_address(LOOPBACK),
                         port, key, secure_share=key.share, peer_id=peer_id, verbose=False)


def reconcile_after_heartbeat(key, request, peer_id):
    # A real local signed source responds to the daemon's first state
    # channel; the fixture never opens a state channel or reconnects.
    from rustle_sync.index import Folder
    from rustle_sync.peer import PeerSession
    from rustle_sync.store import FolderConfig, Store

    with TemporaryDirectory() as temp:
        root = Path(temp)
        share = root / "share"
        share.mkdir()
        (share / request["name"]).write_bytes(bytes.fromhex(request["payload"]))
        store = Store(root / "state", initial_peer=peer_id)
        try:
            config = FolderConfig("fixture", key.key.decode(), "source", str(share))
            store.put_folder(config)
            folder = Folder(config, store, peer_id)
            folder.scan()
            with (connected_tunnel(key, request, peer_id) as tunnel,
                  PeerSession(tunnel, folder, b"heartbeat-fixture", incoming=False) as session):
                for _ in range(request["heartbeats"]):
                    tunnel.ping()
                    time.sleep(0.05)
                first = tunnel.read_frame(deadline=time.monotonic() + 4)
                if first[0] != 1:
                    raise AssertionError("Expected daemon-originated OPEN before fixture application data")
                # Follow a heartbeat immediately with the normal OPEN ack
                # on this connection, exercising the active receive path.
                tunnel.ping()
                session.frame(*first)
                deadline = time.monotonic() + 12
                while first[1] in session.channels or not session.served:
                    session.receive(deadline=deadline)
                return True
        finally:
            store.close()


def main():
    from rustle_sync.filesystem import safe_path
    from rustle_sync.protocol import StandardKey
    from rustle_sync.publish import _publish_on_tunnel

    request = json.load(sys.stdin)
    if request["operation"] == "generate":
        key = StandardKey.generate(version=2)
        result = {"write_key": key.key.decode("ascii"), "read_key": key.read_key,
                  "share": key.share.hex(), "password": key.password.hex()}
    elif request["operation"] in ("publish", "reconcile_after_heartbeat"):
        key = StandardKey(request["write_key"])
        peer_id = bytes([0x20 + request["index"]]) + bytes(19)
        with redirect_stdout(sys.stderr):
            if request["operation"] == "reconcile_after_heartbeat":
                result = reconcile_after_heartbeat(key, request, peer_id)
            else:
                payload = bytes.fromhex(request["payload"])
                with connected_tunnel(key, request, peer_id) as tunnel:
                    result = _publish_on_tunnel(tunnel, key, safe_path(request["name"]),
                                                payload, len(payload))
    else:
        raise ValueError("Unknown standard TLS fixture operation")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
