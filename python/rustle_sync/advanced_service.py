# SPDX-License-Identifier: MPL-2.0

"""Persist advanced shares and apply local owner approvals."""

from contextlib import suppress
from dataclasses import replace
import secrets
from select import select
import socket
from threading import Condition
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .advanced import (
    AdvancedKey, DirectAuthority, Enrollment, Identity, Invitation, InvitationDenied, access_connection, rsa_der,
    verify_invite_proof,
)
from .codec import encode, sha
from .encrypted import keccak256
from .index import Folder
from .store import FolderConfig
from .tracker import format_host_port, parse_host_port


DEFAULT_INVITE_TTL = 24 * 60 * 60
MAX_INVITE_TTL = 7 * DEFAULT_INVITE_TTL
MAX_ACTIVE_INVITES = 256
MAX_PENDING_REQUESTS = 256
MAX_ADVANCED_MEMBERS = 4096
MAX_INVITE_USES = 4096


def _invite_remaining(value, route):
    remaining = value.get(b"invite_uses", {}).get(route)
    if remaining is None:
        return None
    if type(remaining) is not int or remaining < 0:
        return 0
    return remaining


def _live_invite(value, route, timestamp):
    secret = value.get(b"invites", {}).get(route)
    expiry = value.get(b"invite_expiry", {}).get(route)
    management_id = value.get(b"invite_ids", {}).get(route)
    remaining = _invite_remaining(value, route)
    # Exhausted invitations stay reachable for applicants that already enrolled
    # a pending request, but they are not advertised and cannot admit anyone new.
    if (
        secret is not None
        and type(expiry) is int and expiry > timestamp
        and isinstance(management_id, bytes) and len(management_id) == 20
    ):
        return secret, expiry, management_id, remaining
    return None


def _live_invites(value, timestamp, *, advertise=False):
    live = {}
    for route in value.get(b"invites", {}):
        invite = _live_invite(value, route, timestamp)
        if invite is None:
            continue
        if advertise and invite[3] == 0:
            continue
        live[route] = invite
    return live


class AdvancedShares:
    def __init__(self, node):
        self.node = node
        self.configs = {}
        self.state = {}
        self.identity = {}
        self.approvals = Condition(node.lock)
        self.candidates = {}

    def load(self, config):
        value = self.node.store.advanced_share(config.id)
        if value is None:
            raise ValueError("Advanced folder has no saved credentials")
        self.configs[config.id] = config
        self.state[config.id] = value
        self.identity[config.id] = Identity.from_private_data(value[b"identity"])
        if b"root" in value:
            return self._activate(config.id)
        return None

    def _save(self, fid, *, config=None, **changes):
        with self.node.lock:
            value = {**self.state[fid], **{name.encode("ascii"): val for name, val in changes.items()}}
            if config is None:
                self.node.store.update_advanced_data(fid, value)
            else:
                self.node.store.put_advanced_share(config, value)
                self.configs[fid] = config
            self.state[fid] = value

    def _activate(self, fid):
        value = self.state[fid]
        enrollment = Enrollment(value[b"root"], value[b"access"], value[b"acl"])
        key = AdvancedKey(enrollment, self.identity[fid], on_acl=lambda document: self._save(fid, acl=document),
                          on_revoked=lambda: self._save(fid, revoked=1), revoked=bool(value.get(b"revoked")),
                          lock=self.node.lock)
        if value[b"owner"]:
            authority = DirectAuthority(enrollment.root, self.identity[fid], self.node.peer_id)
            self._refresh_revocations(key, authority, value[b"members"])
        return Folder(self.configs[fid], self.node.store, self.node.peer_id, key=key,
                      posix_fs_acl_mode=self.node.posix_fs_acl_mode,
                      ignore_symlinks=self.node.ignore_symlinks,
                      sync_extended_attributes=self.node.sync_extended_attributes)

    def create(self, path, *, link=None, address=None, searchlan=True, usetracker=None):
        invitation = Invitation.parse(link) if link is not None else None
        if address is not None and not isinstance(address, str):
            raise ValueError("Expected a TCP sync address in host:port format")
        address = address.strip() if address else None
        if address:
            if invitation is None:
                raise ValueError("An owner address is only used when joining an advanced share")
            address = format_host_port(*parse_host_port(address))
        if usetracker is None:
            usetracker = self.node.tracker is not None
        if invitation is not None and not (address or searchlan or usetracker):
            raise ValueError("Provide an owner address or enable LAN or Tracker discovery")
        identity = Identity.generate(self.node.name.encode())
        with self.node.lock:
            root = self.node.folder_path(path)
            if invitation is not None and any(root.iterdir()):
                raise ValueError("The advanced join directory must be empty")
            fid = str(secrets.randbits(63))
            while fid in self.configs or fid in self.node.folders:
                fid = str(secrets.randbits(63))
            config = FolderConfig(fid, "", root.name, str(root), (address,) if address else (),
                                  searchlan=searchlan, usetracker=usetracker)
            value = {b"identity": identity.private_data(), b"owner": int(invitation is None)}
            if invitation is not None:
                value.update({b"share": invitation.share, b"invite": invitation.secret})
            else:
                _, enrollment = DirectAuthority.create(identity, self.node.peer_id)
                value.update({b"root": enrollment.root, b"access": enrollment.access, b"acl": enrollment.acl,
                              b"invites": {}, b"members": {}})
            self.node.store.put_advanced_share(config, value)
            self.configs[fid], self.state[fid], self.identity[fid] = config, value, identity
            if invitation is None:
                self.node.folders[fid] = self._activate(fid)
            self._wake_discovery()
            self.node.changed.set()
        return {"id": fid}

    def _wake_discovery(self):
        self.node.lan_wakeup.set()
        if self.node.tracker is not None:
            self.node.tracker.wakeup.set()

    def discovery_shares(self, *, tracker):
        # Use the existing opaque invitation routing ID, never the invite secret
        # or the ordinary share ID. Only the owner advertises it on the LAN.
        with self.node.lock:
            shares = []
            for fid, value in self.state.items():
                folder = self.node.folders.get(fid)
                config = folder.config if folder is not None else self.configs[fid]
                enabled = config.usetracker if tracker else config.searchlan
                if not enabled or config.paused or not config.path:
                    continue
                if value[b"owner"]:
                    shares.extend(_live_invites(value, int(time.time()), advertise=True))
                elif tracker and folder is None and value.get(b"invite"):
                    shares.append(sha(value[b"invite"]))
            return shares

    def record_discovery(self, share, addresses, *, tracker):
        with self.node.lock:
            if self.node.paused:
                return
            now = time.monotonic()
            for fid, value in self.state.items():
                if fid in self.node.folders or not value.get(b"invite") or sha(value[b"invite"]) != share:
                    continue
                config = self.configs[fid]
                enabled = config.usetracker if tracker else config.searchlan
                if not enabled or config.paused or not config.path:
                    continue
                found = self.candidates.setdefault(fid, {})
                for old, expires in tuple(found.items()):
                    if expires <= now:
                        del found[old]
                notify = False
                for address in addresses:
                    if address in config.hosts:
                        continue
                    if address not in found:
                        if len(found) >= 16:
                            continue
                        notify = True
                    found[address] = max(found.get(address, 0), now + (120 if tracker else 30))
                if notify:
                    self.node.rescan(fid)

    def poll(self, fid):
        with self.node.lock:
            config, value, identity = self.configs[fid], self.state[fid], self.identity[fid]
            if not value.get(b"invite"):
                return
            found = self.candidates.get(fid, {})
            now = time.monotonic()
            discovered = [address for address, expires in found.items() if expires > now]
            candidates = tuple(dict.fromkeys((*config.hosts, *discovered[:2])))
            # Rotate cached candidates so stale or unreachable peers cannot
            # permanently crowd out a reachable owner.
            for address in discovered[:2]:
                found[address] = found.pop(address)
        invite = Invitation(value[b"share"], value[b"invite"])
        for address in candidates:
            if self.node.stopping.is_set():
                return
            try:
                host, port = parse_host_port(address)
                with access_connection(invite, identity, host, port, self.node.peer_id, timeout=3) as reply:
                    enrollment = reply()
                    if enrollment is None:
                        enrollment = reply()
                if enrollment is None:
                    continue
                if enrollment.acl is None:
                    with self.node.lock:
                        current = self.state.get(fid)
                        if (current is None or current.get(b"invite") != invite.secret
                                or current.get(b"share") != invite.share or fid in self.node.folders
                                or self.identity.get(fid) is not identity or self.node.stopping.is_set()):
                            return
                        self._save(fid, revoked=1, invite=b"")
                        self.candidates.pop(fid, None)
                        self._wake_discovery()
                    return
            except InvitationDenied:
                with self.node.lock:
                    current = self.state.get(fid)
                    if (current is None or current.get(b"invite") != invite.secret
                            or current.get(b"share") != invite.share or fid in self.node.folders
                            or self.identity.get(fid) is not identity or self.node.stopping.is_set()):
                        return
                    self._save(fid, denied=1, invite=b"")
                    self.candidates.pop(fid, None)
                    self._wake_discovery()
                return
            except (EOFError, OSError, ValueError, KeyError, TypeError, InvalidSignature):
                continue
            with self.node.lock:
                if fid in self.node.folders or self.node.stopping.is_set():
                    return
                # Keep the authenticated endpoint for subsequent sync and restarts.
                config = replace(config, hosts=tuple(dict.fromkeys((address, *config.hosts))))
                self._save(fid, config=config, root=enrollment.root, access=enrollment.access,
                           acl=enrollment.acl, invite=b"")
                self.candidates.pop(fid, None)
                self.node.folders[fid] = self._activate(fid)
                self._wake_discovery()
                self.node.rescan(fid)
            return

    def status(self, fid):
        with self.node.lock:
            value = self.state[fid]
            folder = self.node.folders.get(fid)
            if value[b"owner"]:
                role = "owner"
            elif value.get(b"denied"):
                role = "denied"
            elif value.get(b"revoked"):
                role = "revoked"
            elif folder is None:
                role = "pending"
            elif not folder.key.active(folder.key.user):
                role = "revoked"
            else:
                role = "write" if folder.key.signer is not None else "read"
            return {"id": fid, "role": role}

    def list_shares(self):
        with self.node.lock:
            shares = []
            for fid, saved in self.configs.items():
                folder = self.node.folders.get(fid)
                config = folder.config if folder is not None else saved
                shares.append({**self.status(fid), "name": config.name, "path": config.path})
            return {"shares": shares}

    def members(self, fid):
        with self.node.lock:
            key = self._owner(fid).key
            members = []
            for user, record in self.state[fid][b"members"].items():
                if b"access_cert" not in record:
                    continue
                active = key.active(user)
                can_write = active and any(grant[b"state"] == 1 for grant in key.write_entries(user))
                members.append({
                    "id": user.hex(),
                    "name": record[b"name"].decode("utf-8", "replace"),
                    "role": ("write" if can_write else "read") if active else "revoked",
                })
            return {"members": members}

    def _owner(self, fid):
        if not self.state[fid][b"owner"]:
            raise ValueError("Advanced share operation requires the owner")
        return self.node.folders[fid]

    def invite(self, fid, ttl=DEFAULT_INVITE_TTL, max_uses=None):
        if type(ttl) is not int or not 1 <= ttl <= MAX_INVITE_TTL:
            raise ValueError("Invalid advanced invitation lifetime")
        if max_uses is not None and (type(max_uses) is not int or not 1 <= max_uses <= MAX_INVITE_USES):
            raise ValueError("Invalid advanced invitation use limit")
        with self.node.lock:
            folder = self._owner(fid)
            timestamp = int(time.time())
            active = _live_invites(self.state[fid], timestamp)
            if len(active) >= MAX_ACTIVE_INVITES:
                raise ValueError("Advanced invitation limit reached")
            invitation = Invitation(folder.key.share, secrets.token_bytes(20))
            route = sha(invitation.secret)
            # Management uses a separate random handle, never the wire route.
            used = {management_id for _, _, management_id, _ in active.values()}
            management_id = secrets.token_bytes(20)
            while management_id in used or management_id in (route, invitation.secret):
                management_id = secrets.token_bytes(20)
            expires = timestamp + ttl
            active[route] = (invitation.secret, expires, management_id, max_uses)
            uses = {route: remaining for route, (_, _, _, remaining) in active.items() if remaining is not None}
            self._save(
                fid, invites={route: token for route, (token, _, _, _) in active.items()},
                invite_expiry={route: expiry for route, (_, expiry, _, _) in active.items()},
                invite_ids={route: handle for route, (_, _, handle, _) in active.items()},
                invite_uses=uses,
            )
            self._wake_discovery()
            result = {"invite": invitation.link(folder.config.name), "id": management_id.hex(), "expires_at": expires}
            if max_uses is not None:
                result["max_uses"] = max_uses
                result["remaining_uses"] = max_uses
            return result

    def invites(self, fid):
        with self.node.lock:
            self._owner(fid)
            active = _live_invites(self.state[fid], int(time.time()))
            invites = []
            for _, expires, management_id, remaining in sorted(active.values(), key=lambda invite: invite[2]):
                record = {"id": management_id.hex(), "expires_at": expires}
                if remaining is not None:
                    record["remaining_uses"] = remaining
                invites.append(record)
            return {"invites": invites}

    def revoke_invite(self, fid, invitation_id):
        if len(invitation_id) != 40:
            raise ValueError("Invalid advanced invitation ID")
        management_id = bytes.fromhex(invitation_id)
        if len(management_id) != 20:
            raise ValueError("Invalid advanced invitation ID")
        with self.node.lock:
            self._owner(fid)
            state = self.state[fid]
            ids = dict(state.get(b"invite_ids", {}))
            route = next((route for route, handle in ids.items() if handle == management_id), None)
            invites = dict(state[b"invites"])
            if route not in invites:
                raise KeyError("Unknown advanced invitation")
            del invites[route]
            del ids[route]
            expiry = dict(state.get(b"invite_expiry", {}))
            expiry.pop(route, None)
            uses = dict(state.get(b"invite_uses", {}))
            uses.pop(route, None)
            self._save(fid, invites=invites, invite_expiry=expiry, invite_ids=ids, invite_uses=uses)
            self.approvals.notify_all()
            self._wake_discovery()
            return {"id": management_id.hex()}

    def _find_invite(self, share):
        timestamp = int(time.time())
        for fid, value in self.state.items():
            if _live_invite(value, share, timestamp) is not None:
                return fid
        return None

    def credential(self, share):
        with self.node.lock:
            if self.node.paused or self.node.stopping.is_set():
                return None
            fid = self._find_invite(share)
            if fid is None:
                return None
            config = self.node.folders[fid].config
            if config.path is None or config.paused:
                return None
            return self.state[fid][b"invites"][share]

    def _require_invite_proof(self, tunnel, fid, request, user, keys):
        proof = request.get(b"proof")
        rustle = request.get(b"tunnel_revocation") == 1
        if proof is None:
            if rustle:
                raise ValueError("Advanced invitation requires proof of possession")
            return
        if tunnel.invite_binding is None:
            raise ValueError("Invitation tunnel binding is unavailable")
        verify_invite_proof(
            keys, proof, self.node.folders[fid].key.share, tunnel.share, user, tunnel.invite_binding,
        )

    def _refresh_revocations(self, key, authority, members):
        # Clients that understand the authenticated tunnel error can finish TLS
        # and receive revocation without racing a TCP reset during the handshake.
        revoked = [member[b"access_cert"] for user, member in members.items()
                   if b"access_cert" in member and not member.get(b"tunnel_revocation") and not key.active(user)]
        key.revocations = authority.revocation_list(revoked) if revoked else None

    def serve_invite(self, tunnel):
        with self.node.lock:
            fid = self._find_invite(tunnel.share)
        if fid is None:
            return False
        deadline = time.monotonic() + 40
        previous = None
        opening = None
        for _ in range(16):
            if opening is None:
                opening = tunnel.read_frame(deadline=deadline)
            opcode, channel, payload = opening
            opening = None
            if previous is not None and opcode == 4 and channel == previous and not payload:
                opcode, channel, payload = tunnel.read_frame(deadline=deadline)
                previous = None
            if opcode != 1 or payload or channel == previous:
                raise ValueError("Expected an advanced invitation substream")
            tunnel.mux(2, channel)
            request = tunnel.record(channel, deadline=deadline, strict=True)
            if request.get(b"m") != b"get_access":
                raise ValueError("Expected an advanced invitation request")
            user = self._register_invitation_request(tunnel, fid, request)
            pending = False
            while time.monotonic() < deadline:
                response = self._invitation_response(tunnel, fid, user, request)
                if response is not None:
                    tunnel.message(channel, response)
                    tunnel.flush_compressed()
                    # Keep successful approval's existing orderly shutdown.
                    with suppress(OSError):
                        sock = tunnel.wire.sock
                        sock.shutdown(socket.SHUT_WR)
                        sock.settimeout(0.5)
                        sock.recv(4096)
                    return True
                if not pending:
                    tunnel.message(channel, {b"m": b"pending"})
                    tunnel.flush_compressed()
                    pending = True
                sock = tunnel.wire.sock
                if not (getattr(tunnel.wire, "prefix", b"") or tunnel._rx_mux_buf
                        or select([sock], [], [], min(0.1, max(0, deadline - time.monotonic())))[0]):
                    continue
                opcode, source, payload = tunnel.read_frame(deadline=deadline)
                if opcode == 4 and source == channel and not payload:
                    tunnel.pending.pop(channel, None)
                    previous = None
                    break
                if opcode == 1 and source != channel and not payload:
                    tunnel.pending.pop(channel, None)
                    previous = channel
                    opening = (opcode, source, payload)
                    break
                raise ValueError("Unexpected advanced invitation substream frame")
        return True

    def _register_invitation_request(self, tunnel, fid, request):
        name, keys = request[b"identity"][b"name"], request[b"identity"][b"public_keys"]
        if not isinstance(name, bytes) or not 0 < len(name) <= 1024 or set(keys) != {b"access", b"authority", b"file"}:
            raise ValueError("Invalid advanced member identity")
        if not isinstance(keys[b"file"], bytes) or len(keys[b"file"]) != 32:
            raise ValueError("Invalid advanced member file key")
        for raw in (keys[b"access"], keys[b"authority"]):
            if not isinstance(raw, bytes) or not 0 < len(raw) <= 4096:
                raise ValueError("Invalid advanced member RSA key")
            public = serialization.load_der_public_key(raw)
            if not isinstance(public, rsa.RSAPublicKey) or public.key_size < 2048 or rsa_der(public) != raw:
                raise ValueError("Invalid advanced member RSA key")
        user = keccak256(encode(keys))
        with self.node.lock:
            folder = self._owner(fid)
            if self.credential(tunnel.share) is None:
                raise EOFError("Advanced invitation is unavailable")
            self._require_invite_proof(tunnel, fid, request, user, keys)
            if user == folder.key.owner:
                raise ValueError("Cannot enroll the advanced share owner")
            members = self.state[fid][b"members"]
            existing = members.get(user)
            if existing is None:
                remaining = _invite_remaining(self.state[fid], tunnel.share)
                if remaining == 0:
                    raise EOFError("Advanced invitation is unavailable")
                outstanding = sum(
                    b"access_cert" not in record and not record.get(b"denied")
                    for record in members.values()
                )
                if len(members) >= MAX_ADVANCED_MEMBERS or outstanding >= MAX_PENDING_REQUESTS:
                    raise ValueError("Advanced membership request limit reached")
                member = {b"name": name, b"public_keys": keys, b"request_invite": tunnel.share,
                          b"tunnel_revocation": int(request.get(b"tunnel_revocation") == 1)}
                changes = {"members": {**members, user: member}}
                if remaining is not None:
                    uses = dict(self.state[fid].get(b"invite_uses", {}))
                    uses[tunnel.share] = remaining - 1
                    changes["invite_uses"] = uses
                self._save(fid, **changes)
        return user

    def _invitation_response(self, tunnel, fid, user, request):
        with self.node.lock:
            if self._find_invite(tunnel.share) != fid or self.credential(tunnel.share) is None:
                raise EOFError("Advanced invitation is unavailable")
            folder = self._owner(fid)
            record = self.state[fid][b"members"][user]
            access = record.get(b"access_cert")
            denied = bool(record.get(b"denied"))
            if access is None and not denied:
                return None
            if denied:
                if record.get(b"request_invite") != tunnel.share:
                    raise EOFError("Advanced denial belongs to another invitation")
                authority = DirectAuthority(folder.key.enrollment.root, self.identity[fid], self.node.peer_id)
                response = authority.denial(folder.key.share, tunnel.share, user)
                if request.get(b"tunnel_revocation") != 1:
                    response.update({b"m": b"access", b"status": b"rejected"})
                return response
            if not folder.key.active(user):
                # Revoked members must not keep polling the invitation stream
                # for the current membership list.
                return {b"m": b"access", b"status": b"revoked",
                        b"root_cert": folder.key.enrollment.root, b"access_cert": access}
            entries = [{b"main": entry[b"main"], b"signature": entry[b"signature"]}
                       for entry in folder.key.acl[b"entries"]]
            return {b"m": b"access", b"status": b"approved", b"acl": entries,
                    b"root_cert": folder.key.enrollment.root, b"access_cert": access}

    @staticmethod
    def _pending_rows(state):
        return [
            {"id": user.hex(), "name": member[b"name"].decode("utf-8", "replace")}
            for user, member in state[b"members"].items()
            if b"access_cert" not in member and not member.get(b"denied")
        ]

    def pending(self, fid):
        with self.node.lock:
            self._owner(fid)
            return {"requests": self._pending_rows(self.state[fid])}

    def legacy_pending(self):
        # Keep the folder ID and member ID in their distinct namespaces.
        # The applicant does not specify a requested access level in the
        # enrollment identity; the owner chooses an explicit level at approval.
        with self.node.lock:
            return [
                {"id": fid, "user_identity": {
                    "fingerprint": request["id"],
                    "username": request["name"],
                }}
                for fid in sorted(self.state)
                if self.state[fid][b"owner"]
                for request in sorted(self._pending_rows(self.state[fid]), key=lambda request: request["id"])
            ]

    def set_member(self, fid, member, action, role=None):
        user = bytes.fromhex(member)
        if action not in ("approve", "deny", "role", "revoke") or (
            action in ("approve", "role") and role not in ("read", "write")
        ):
            raise ValueError("Invalid advanced membership change")
        with self.node.lock:
            folder = self._owner(fid)
        with folder.receive_lock, self.node.lock, folder.lock:
            members = self.state[fid][b"members"]
            record = members[user]
            if record.get(b"denied") or ((action in ("approve", "deny")) == (b"access_cert" in record)):
                raise ValueError("Advanced share request and membership state differ")
            if action == "deny":
                self._save(fid, members={**members, user: {**record, b"denied": 1}})
                self.approvals.notify_all()
                return {"member": member}
            authority = DirectAuthority(folder.key.enrollment.root, self.identity[fid], self.node.peer_id)
            document = authority.update_member(folder.key, user, role if action != "revoke" else "revoked",
                                               (record.entry for record in folder.records.values()),
                                               identity={b"name": record[b"name"], b"public_keys": record[b"public_keys"]}
                                               if action == "approve" else None)
            if action == "approve":
                access = authority.access_cert(user, record[b"public_keys"])
                self._save(fid, acl=document, members={**members, user: {**record, b"access_cert": access}})
            else:
                self._save(fid, acl=document)
            folder.key.acl = document
            if action == "revoke":
                self._refresh_revocations(folder.key, authority, members)
            elif action == "approve":
                self.approvals.notify_all()
        self.node.changed.set()
        return {"member": member}
