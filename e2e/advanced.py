#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

"""Black-box advanced membership lifecycle with independent target/peer adapters."""

import time

from client_adapters import LOOPBACK
from sync_scenarios import wait_for, write


def require(condition, explanation):
    if not condition:
        raise RuntimeError(explanation)


def field(response, key):
    result = response.get(key) if isinstance(response, dict) else None
    require(isinstance(result, str) and result, f"Adapter did not supply {key}")
    return result


def equal_file(endpoint, name, data):
    endpoint.alive()
    try:
        return (endpoint.share / name).read_bytes() == data
    except FileNotFoundError:
        return False


def absent_through(receiver, sender, name, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        receiver.alive()
        sender.alive()
        require(not (receiver.share / name).exists(), f"Unexpected transfer: {name}")
        time.sleep(0.1)


def run_advanced(owner, member, *, timeout, quiet_time):
    owner_is_target = owner.role == "target"
    target = owner if owner_is_target else member
    owner.start(timeout)
    member.start(timeout)
    own = field(owner.control("advanced_create"), "id")

    def role_is(expected):
        return field(member.control("advanced_state", id=joined), "role") == expected

    def pending_request():
        result = owner.control("advanced_pending", id=own)
        pending = result.get("requests") if isinstance(result, dict) else None
        if owner_is_target:
            require(isinstance(pending, list) and len(pending) <= 1, "Unexpected pending request set")
        return field(pending[0], "id") if pending else None

    def change(action, role=None, ident=None):
        payload = {"id": own, "member": member_id if ident is None else ident, "action": action}
        if role:
            payload["role"] = role
        return owner.control("advanced_set_member", **payload)

    def delivered(receiver, source, name, data, *, mtime=None):
        write(source, name, data, mtime=mtime)
        wait_for(f"{receiver.role} to receive {name}", timeout,
                 lambda: equal_file(receiver, name, data))

    def invite_and_join():
        token = field(owner.control("advanced_invite", id=own, role="read", require_approval=True), "invite")
        return field(member.control("advanced_join", invite=token, peer_host=LOOPBACK,
                                    remote_port=owner.peer_port), "id")

    joined = invite_and_join()
    before = b"data must not be transferred before approval\n"
    write(owner, "approved.txt", before)
    wait_for("owner to see the pending membership", timeout, pending_request)
    if not owner_is_target:
        wait_for("member status to become pending", timeout, lambda: role_is("pending"))
    absent_through(member, owner, "approved.txt", quiet_time)
    approval = change("approve", "read", ident=pending_request())
    member.after_approval(timeout)
    member_id = field(approval, "member")
    if not owner_is_target:
        wait_for("member role to become read-only", timeout, lambda: role_is("read"))
    wait_for("member to receive exact bytes after approval", timeout,
             lambda: equal_file(member, "approved.txt", before))

    write(member, "read-only-local.txt", b"must never be published\n")
    delivered(member, owner, "read-only-barrier.txt", b"the read-only link is live\n")
    absent_through(owner, member, "read-only-local.txt", quiet_time)
    (member.share / "read-only-local.txt").unlink()

    change("role", "write")
    # The owner committing an ACL change doesn't make it immediately effective
    # on the member. Wait as setup, before creating data that requires write access.
    wait_for("member to observe read/write authorization before publishing", timeout,
             lambda: role_is("write"))
    written = b"authorized member content\n" * 60000
    delivered(owner, member, "member-wrote.bin", written, mtime=int(time.time()) - 86400)

    change("role", "read")
    if not owner_is_target:
        wait_for("member role to return to read-only", timeout, lambda: role_is("read"))
    target.stop()
    target.start(timeout)
    if not owner_is_target:
        wait_for("member read-only role after restart", timeout, lambda: role_is("read"))
    write(member, "demoted-local.txt", b"must not be published after demotion\n")
    delivered(member, owner, "demotion-barrier.txt", b"the demoted member can still read\n")
    absent_through(owner, member, "demoted-local.txt", quiet_time)

    change("revoke")
    if not owner_is_target:
        wait_for("member to receive definitive revocation", timeout, lambda: role_is("revoked"))
    target.stop()
    target.start(timeout)
    if not owner_is_target:
        wait_for("member to report definitive revocation", timeout, lambda: role_is("revoked"))
    write(owner, "revoked-new-content.txt", b"revoked membership cannot fetch these bytes\n")
    absent_through(member, owner, "revoked-new-content.txt", quiet_time)
    if owner_is_target:
        require(equal_file(owner, "member-wrote.bin", written), "Revocation erased previously accepted content")
    else:
        require(equal_file(member, "approved.txt", before), "Revocation erased the local copy")


def run_advanced_denial(owner, member, *, timeout, quiet_time):
    """Deny an ordinary request and confirm the outcome survives restart."""
    owner_is_target = owner.role == "target"
    target = owner if owner_is_target else member
    owner.start(timeout)
    member.start(timeout)
    own = field(owner.control("advanced_create"), "id")
    token = field(owner.control("advanced_invite", id=own, role="read",
                                require_approval=True), "invite")
    joined = field(member.control("advanced_join", invite=token, peer_host=LOOPBACK,
                                  remote_port=owner.peer_port), "id")

    def pending_requests():
        result = owner.control("advanced_pending", id=own)
        requests = result.get("requests") if isinstance(result, dict) else None
        if owner_is_target:
            require(isinstance(requests, list) and len(requests) <= 1,
                    "Unexpected pending request set")
        return requests

    def role_is(expected):
        return field(member.control("advanced_state", id=joined), "role") == expected

    wait_for("owner to see the pending membership", timeout, pending_requests)
    if not owner_is_target:
        wait_for("member status to become pending", timeout, lambda: role_is("pending"))
    request_id = field(pending_requests()[0], "id")
    result = owner.control("advanced_set_member", id=own, member=request_id, action="deny")
    if owner_is_target:
        require(field(result, "member") == request_id, "Denial returned the wrong member")
        wait_for("owner to clear the pending request", timeout, lambda: not pending_requests())
        target.stop()
        target.start(timeout)
        require(not pending_requests(), "Denied request reappeared after restart")
    else:
        wait_for("member to receive definitive denial", timeout, lambda: role_is("denied"))
        owner.stop()
        target.stop()
        target.start(timeout)
        wait_for("member to restore denial while the owner is offline", timeout, lambda: role_is("denied"))
        owner.start(timeout)
    write(owner, "denied-content.txt", b"only the owner has access\n")
    absent_through(member, owner, "denied-content.txt", quiet_time)
