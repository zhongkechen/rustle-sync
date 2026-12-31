# SPDX-License-Identifier: MPL-2.0

"""Ordinary exclusive Windows listeners, separate from LAN group sockets."""

from contextlib import suppress
import os
import socket
import socketserver


def bind_tcp_server(server, *, dual_wildcard=False):
    """Bind the existing socketserver socket without enabling port sharing."""
    sock = server.socket
    wildcard = sock.family == socket.AF_INET6 and server.server_address[0] in ("::", "")
    if os.name == "nt":
        # Winsock SO_REUSEADDR is not Unix's restart-only reuse behavior:
        # a competing process could receive connections on our service port.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        if sock.family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, int(not (wildcard and dual_wildcard)))
        sock.bind(server.server_address)
        server.server_address = sock.getsockname()
    else:
        if wildcard and dual_wildcard:
            with suppress(OSError):
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        socketserver.TCPServer.server_bind(server)


def open_udp_socket(address, family, *, reuse_address=False, dual_wildcard=True):
    """Bind an ordinary UDP listener; close the socket if any setup fails."""
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        if os.name == "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        elif reuse_address:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            wildcard = address[0] in ("::", "")
            if os.name == "nt":
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, int(not (wildcard and dual_wildcard)))
            elif wildcard:
                # Preserve the pre-port Unix behavior.
                with suppress(OSError):
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        sock.bind(address)
        return sock
    except BaseException:
        sock.close()
        raise


def bind_peer_udp(peer_address, bind):
    """Try the actual TCP listener port; preserve address on UDP fallback."""
    try:
        return bind(peer_address)
    except OSError:
        return bind((peer_address[0], 0, *peer_address[2:]))


def dht_uses_peer_socket(utp_port, configured):
    return utp_port is not None and (configured is None or configured == utp_port)
