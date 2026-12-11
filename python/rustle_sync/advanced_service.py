# SPDX-License-Identifier: MPL-2.0

"""Persist advanced shares and apply local owner approvals."""

from contextlib import suppress
from dataclasses import replace
import secrets
import socket
from threading import Condition
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .advanced import (
    AdvancedKey, DirectAuthority, Enrollment, Identity, Invitation, InvitationDenied, access_connection, rsa_der,
)
from .codec import encode, sha
from .encrypted import keccak256
from .index import Folder
from .store import FolderConfig
from .tracker import format_host_port, parse_host_port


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
            if config is None:
                config = self.node.folders[fid].config if fid in self.node.folders else self.configs[fid]
            value = {**self.state[fid], **{name.encode("ascii"): val for name, val in changes.items()}}
            self.node.store.put_advanced_share(config, value)
            self.configs[fid], self.state[fid] = config, value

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
                    shares.extend(value[b"invites"])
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
            except InvitationDenied:
                with self.node.lock:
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

    def invite(self, fid):
        with self.node.lock:
            folder = self._owner(fid)
            invitation = Invitation(folder.key.share, secrets.token_bytes(20))
            self._save(fid, invites={**self.state[fid][b"invites"], sha(invitation.secret): invitation.secret})
            self._wake_discovery()
            return {"invite": invitation.link(folder.config.name)}

    def _find_invite(self, share):
        for fid, value in self.state.items():
            if share in value.get(b"invites", {}):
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
        opcode, channel, payload = tunnel.read_frame()
        if opcode != 1 or payload:
            raise ValueError("Expected an advanced invitation substream")
        tunnel.mux(2, channel)
        request = tunnel.record(channel)
        if request.get(b"m") != b"get_access":
            raise ValueError("Expected an advanced invitation request")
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
            members = self.state[fid][b"members"]
            existing = members.get(user)
            if existing is None:
                member = {b"name": name, b"public_keys": keys,
                          b"tunnel_revocation": int(request.get(b"tunnel_revocation") == 1)}
                self._save(fid, members={**members, user: member})

        def decision():
            record = self.state[fid][b"members"][user]
            return record.get(b"access_cert"), bool(record.get(b"denied"))

        with self.approvals:
            access, denied = decision()
        if access is None and not denied:
            tunnel.message(channel, {b"m": b"pending"})
            with self.approvals:
                self.approvals.wait_for(lambda: any(decision()) or self.node.stopping.is_set(), timeout=20)
                access, denied = decision()
        if access is not None or denied:
            with self.node.lock:
                if self.credential(tunnel.share) is None:
                    raise EOFError("Advanced invitation is unavailable")
                if denied:
                    authority = DirectAuthority(folder.key.enrollment.root, self.identity[fid], self.node.peer_id)
                    response = authority.denial(folder.key.share, tunnel.share, user)
                else:
                    entries = [{b"main": entry[b"main"], b"signature": entry[b"signature"]}
                               for entry in folder.key.acl[b"entries"]]
                    status = b"approved" if folder.key.active(user) else b"revoked"
                    response = {b"m": b"access", b"status": status, b"acl": entries,
                                b"root_cert": folder.key.enrollment.root, b"access_cert": access}
            tunnel.message(channel, response)
            tunnel.flush_compressed()
            # Deliver the credentials before closing the invitation connection.
            # A peer can still have queued stream messages when it gets approved.
            with suppress(OSError):
                sock = tunnel.wire.sock
                sock.shutdown(socket.SHUT_WR)
                sock.settimeout(0.5)
                sock.recv(4096)
        return True

    def pending(self, fid):
        with self.node.lock:
            self._owner(fid)
            return {"requests": [
                {"id": user.hex(), "name": member[b"name"].decode("utf-8", "replace")}
                for user, member in self.state[fid][b"members"].items()
                if b"access_cert" not in member and not member.get(b"denied")
            ]}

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
