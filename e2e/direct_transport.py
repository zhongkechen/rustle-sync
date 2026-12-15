# SPDX-License-Identifier: MPL-2.0

"""Verify direct TCP, not merely successful file transfer."""

from contextlib import suppress

from sync_scenarios import wait_for, write


def check_direct_tcp(target, peer, *, timeout):
    folders = target.http("GET", "folders")["folders"]
    folder, = folders  # Fresh fixture; this case owns the only share.
    folder_id = folder["id"]
    known, = target.http("GET", f"folders/{folder_id}/knownhosts")["knownhosts"]
    if known["port"] != peer.peer_port:
        raise AssertionError("Known host does not use the fixture peer listening port")
    address = f'{known["host"]}:{known["port"]}'

    def only_direct_tcp():
        target.alive()
        peer.alive()
        statuses = target.http("GET", f"folders/{folder_id}/peers")["peers"]
        return {(row.get("address"), row.get("transport"))
                for row in statuses if row.get("online")} == {(address, "tcp")}

    wait_for("the known peer to be online over direct TCP", timeout, only_direct_tcp)
    payload = b"Direct TCP interoperability fixture\n" * 8192
    write(peer, "direct-tcp.bin", payload)

    def delivered_over_direct_tcp():
        if not only_direct_tcp():
            return False
        with suppress(FileNotFoundError):
            return (target.share / "direct-tcp.bin").read_bytes() == payload
        return False

    wait_for("matching file bytes and a direct TCP peer", timeout, delivered_over_direct_tcp)
