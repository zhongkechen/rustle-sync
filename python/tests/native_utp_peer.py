# SPDX-License-Identifier: MPL-2.0

"""Real Python uTP endpoint driven by the Rust native platform test."""

import queue
from pathlib import Path
import socket
import socketserver
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from rustle_sync.socket_binding import bind_tcp_server, bind_peer_udp, dht_uses_peer_socket
from rustle_sync.utp import UtpEndpoint

SIZE = 128 * 1024 + 17
TIMEOUT = 12.0
FAMILIES = ("127.0.0.1", "::1")


def payload(seed):
    return bytes((i * 37 + seed) % 256 for i in range(SIZE))


def read_exact_then_eof(stream, expected):
    value = bytearray()
    while len(value) < SIZE:
        data = stream.recv(SIZE - len(value))
        assert data, "premature uTP EOF"
        value.extend(data)
    assert value == expected
    assert stream.recv(1) == b"", "expected peer half-close"


def exchange(stream, initiator):
    with stream:
        stream.settimeout(TIMEOUT)
        outgoing = payload(11 if initiator else 79)
        incoming = payload(79 if initiator else 11)
        if initiator:
            stream.sendall(outgoing)
            stream.shutdown(socket.SHUT_WR)
            read_exact_then_eof(stream, incoming)
        else:
            read_exact_then_eof(stream, incoming)
            stream.sendall(outgoing)
            stream.shutdown(socket.SHUT_WR)


class DualTcp(socketserver.TCPServer):
    address_family = socket.AF_INET6

    def server_bind(self):
        bind_tcp_server(self, dual_wildcard=True)


def main(direction, rust_port):
    incoming = queue.Queue()
    with DualTcp(("::", 0), socketserver.BaseRequestHandler) as tcp:
        port = tcp.server_address[1]
        assert tcp.socket.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY) == 0
        endpoint = bind_peer_udp(tcp.server_address,
                                 lambda addr: UtpEndpoint(addr[:2], on_incoming=
                                                          lambda stream, peer: incoming.put((stream, peer))))
        try:
            assert endpoint.port == port, "UDP binding must not fall back"
            assert endpoint.bind_host == "::"
            assert dht_uses_peer_socket(endpoint.port, port)
            print(f"PORT {port}", flush=True)
            for host in FAMILIES:
                if direction == "connect":
                    exchange(endpoint.connect(host, rust_port, timeout=TIMEOUT), True)
                elif direction == "listen":
                    stream, peer = incoming.get(timeout=TIMEOUT)
                    assert peer == (host, rust_port), (peer, host, rust_port)
                    exchange(stream, False)
                else:
                    raise ValueError(direction)
            # Keep the datagram loop alive until remote FIN is acknowledged.
            deadline = time.monotonic() + TIMEOUT
            while time.monotonic() < deadline:
                with endpoint._lock:
                    if not endpoint._conns:
                        break
                time.sleep(0.02)
            else:
                raise TimeoutError("uTP connection did not close cleanly")
            # Both sides must verify clean link shutdown before either
            # UDP socket closes. Rust owns the idle receive deadline and
            # bounds this child's lifetime, including a missing RELEASE.
            print("DRAINED", flush=True)
            assert sys.stdin.readline() == "RELEASE\n", "Rust endpoint did not release"
        finally:
            endpoint.close()


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]))
