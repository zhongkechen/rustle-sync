#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

"""Shared endpoint setup helpers for process-level E2E cases."""

from contextlib import ExitStack
from pathlib import Path
import shlex
import socket

from client_adapters import LOOPBACK


def allocate_ports(count=4):
    # Hold all reservations at once to avoid handing out the same port.
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind((LOOPBACK, 0))
        return [sock.getsockname()[1] for sock in sockets]


def connect_pair(target, peer, creator_role, share_format, scenario, timeout):
    target.start(timeout)
    peer.start(timeout)
    creator, joiner = (target, peer) if creator_role == "target" else (peer, target)
    created = creator.add(share_format)
    key_name = "read_key" if scenario == "read-only" else "key"
    key = created.get(key_name)
    if not isinstance(key, str) or not key:
        raise RuntimeError(f"{creator.role} adapter did not return the required {key_name}")
    joined = joiner.add(share_format, key)
    joiner.connect(joined["id"], creator)
    creator.connect(created["id"], joiner)
    return joined["id"]


def command_prefix(value):
    command = shlex.split(value)
    if not command:
        raise ValueError("command must not be empty")
    if "/" in command[0] and not Path(command[0]).is_absolute():
        command[0] = str(Path(command[0]).resolve())
    return command
