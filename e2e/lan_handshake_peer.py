# SPDX-License-Identifier: MPL-2.0
"""Passive LAN peer fixture. Only the child imports the implementation."""
import base64
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from client_adapters import LOOPBACK


def run_listener(request):
    result = subprocess.run([sys.executable, str(Path(__file__).resolve())],
                            input=json.dumps(request), text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=45)
    if result.returncode:
        raise AssertionError(f"LAN handshake fixture failed (exit {result.returncode})")
    return json.loads(result.stdout)


def main():
    from rustle_sync.index import Folder
    from rustle_sync.lan import build_ping
    from rustle_sync.peer import PeerSession
    from rustle_sync.protocol import SocketWire, StandardKey, Tunnel
    from rustle_sync.store import FolderConfig, Store

    request = json.load(sys.stdin)
    key = StandardKey(request["write_key"])
    advertised = bytes.fromhex(request["advertised"])
    actual = bytes.fromhex(request.get("actual", request["advertised"]))
    tls_expected = advertised[0] >> 4 >= 2
    outcome = request.get("outcome", "transfer")
    with TemporaryDirectory() as temp:
        root = Path(temp)
        share = root / "share"
        share.mkdir()
        (share / request["name"]).write_bytes(bytes.fromhex(request["payload"]))
        store = Store(root / "state", initial_peer=actual)
        try:
            config = FolderConfig("fixture", key.key.decode(), "source", str(share))
            store.put_folder(config)
            folder = Folder(config, store, actual)
            folder.scan()
            with socket.socket() as listener, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                listener.bind((LOOPBACK, 0))
                listener.listen(2)
                listener.settimeout(0.25)
                port = listener.getsockname()[1]
                udp.bind((LOOPBACK, 0))
                deadline = time.monotonic() + 10
                while True:
                    udp.sendto(build_ping(advertised, port, [key.share]),
                               (LOOPBACK, request["lan_port"]))
                    try:
                        sock, _ = listener.accept()
                        break
                    except TimeoutError:
                        if time.monotonic() >= deadline:
                            raise
                with sock:
                    sock.settimeout(5)
                    opening = sock.recv(1, socket.MSG_PEEK)
                    if opening != (b"\x16" if tls_expected else b"R"):
                        raise AssertionError("Incorrect daemon-originated opening")
                    if tls_expected:
                        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
                        context.set_ciphers(request["cipher"])
                        context.load_dh_params(str(Path(__import__("rustle_sync").__file__).with_name("ffdhe2048.pem")))
                        identity = base64.b32encode(key.share).decode("ascii")
                        def lookup(name):
                            if name != identity:
                                return b""
                            return bytes(20) if outcome == "wrong_psk" else key.password
                        context.set_psk_server_callback(lookup)
                        try:
                            connection = context.wrap_socket(sock, server_side=True)
                        except (ssl.SSLError, ConnectionError):
                            if outcome != "wrong_psk":
                                raise
                            connection = None
                        else:
                            if outcome == "wrong_psk":
                                connection.close()
                                raise AssertionError("Wrong PSK was accepted")
                            if connection.cipher()[0] != request["cipher"]:
                                raise AssertionError("Incorrect TLS cipher")
                    else:
                        connection = sock
                    if connection is not None:
                        with connection:
                            tunnel = Tunnel.accept(SocketWire(connection, timeout=5),
                                                   lambda sid: key if sid == key.share else None,
                                                   actual, secure_share=key.share if tls_expected else None)
                            if tunnel.remote_peer.hex() != request["local"]:
                                raise AssertionError("Unexpected daemon identity")
                            if outcome == "wrong_id":
                                try:
                                    tunnel.read_frame(deadline=time.monotonic() + 5)
                                except (EOFError, ConnectionError, ssl.SSLError):
                                    pass
                                else:
                                    raise AssertionError("Mismatched peer ID permitted application traffic")
                            else:
                                with PeerSession(tunnel, folder, b"lan-fixture", incoming=False) as session:
                                    deadline = time.monotonic() + 15
                                    while not session.served:
                                        session.receive(deadline=deadline)
                    if outcome != "transfer":
                        # Resend the same announcement during the first retry
                        # window. Any next connection must use the same TLS opening.
                        until = time.monotonic() + 3
                        while time.monotonic() < until:
                            udp.sendto(build_ping(advertised, port, [key.share]),
                                       (LOOPBACK, request["lan_port"]))
                            try:
                                retry, _ = listener.accept()
                            except TimeoutError:
                                continue
                            with retry:
                                retry.settimeout(2)
                                if retry.recv(1, socket.MSG_PEEK) != b"\x16":
                                    raise AssertionError("Unexpected SRP retry")
                    print(json.dumps({"opening": "tls" if tls_expected else "srp", "outcome": outcome}))
        finally:
            store.close()


if __name__ == "__main__":
    main()
