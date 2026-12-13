# SPDX-License-Identifier: MPL-2.0
"""Direct v1 disk checks plus bidirectional daemon handoff for service features."""

import argparse
import json
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory

from rustle_sync.advanced_acl import verify_document
from rustle_sync.codec import decode

from advanced import absent_through
from client_adapters import LOOPBACK, RustleAdapter
from compat import allocate_ports, command_prefix
from sync_scenarios import wait_for


def data(node, query, parameters=()):
    with sqlite3.connect((node.state / "rustle-sync.sqlite3").as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 1
        return db.execute(query, parameters).fetchall()


def ciphertext(path):
    return {p.name: p.read_bytes() for p in path.iterdir() if p.is_file() and not p.name.startswith(".")}


def exercise(first, second, feature):
    with TemporaryDirectory(prefix="rustle-feature-handoff-") as tmp:
        root = Path(tmp)
        node = RustleAdapter(first, "handoff", root / "node", *allocate_ports(2))
        peer = RustleAdapter(first, "owner", root / "peer", *allocate_ports(2))
        readers = []
        try:
            node.start(10)
            peer.start(10)
            pid = node.http("GET", "client")["peerid"]
            if feature == "master":
                master = peer.http("POST", "master", {"name": "Portable identity", "searchlan": False})
                node.http("POST", "master", {
                    "secret": master["secret"], "defaultsynclevel": 2, "searchlan": False,
                    "known_hosts": [f"127.0.0.1:{peer.peer_port}"],
                })
                wait_for("both linked devices", 20, lambda: len(node.http("GET", "master/devices")["devices"]) == 2)
                fid = "__master__"
            else:
                master = peer.http("POST", "folders", {"path": str(peer.share), "encrypted": True})
                fid = node.add("def", master["encryptsecret"])["id"]
                node.connect(fid, peer)
                (peer.share / "one.dat").write_bytes(b"first immutable ciphertext fixture" * 2048)
                wait_for("F ciphertext", 20, lambda: ciphertext(node.share))

            node.stop()
            [(raw,)] = data(node, "SELECT config FROM folders WHERE id=?", (fid,))
            config = json.loads(raw)
            assert config["id"] == fid
            assert not (node.state / "state.json").exists()
            old_index = data(node, "SELECT path, entry FROM files WHERE folder=? ORDER BY path", (fid,))
            assert old_index
            if feature == "master":
                identity = Path(config["path"]) / "identity.dat"
                identity_bytes = identity.read_bytes()
                assert config["service"] and config["key"].startswith("M")
            else:
                assert config["key"].startswith("F") and not config["service"]
                initial_ciphertext = ciphertext(node.share)
                assert initial_ciphertext and "one.dat" not in initial_ciphertext
                (peer.share / "two.dat").write_bytes(b"received after switch" * 2048)

            for command in (second, first):
                node.command = command
                node.start(10)
                assert node.http("GET", "client")["peerid"] == pid
                if feature == "master":
                    status = node.http("GET", "master")
                    assert status["identity_name"] == "Portable identity"
                    assert len(node.http("GET", "master/devices")["devices"]) == 2
                    assert identity.read_bytes() == identity_bytes
                else:
                    details = node.http("GET", f"folders/{fid}")
                    assert details["id"] == fid
                    wait_for("F sync after handoff", 20,
                             lambda: len(ciphertext(node.share)) >= 2)
                    for name, payload in initial_ciphertext.items():
                        assert (node.share / name).read_bytes() == payload
                node.stop()

            if feature == "master":
                node.command = second
                node.start(10)
                node.http("DELETE", "master")
                node.stop()
                assert not data(node, "SELECT id FROM folders WHERE id=?", (fid,))
            else:
                peer.stop()
                node.start(10)
                reader = RustleAdapter(second, "reader", root / "reader", *allocate_ports(2))
                readers.append(reader)
                reader.start(10)
                joined = reader.add("def", master["rosecret"])
                reader.connect(joined["id"], node)
                wait_for("reader restores from the handed-off replica", 20, lambda:
                         (reader.share / "two.dat").is_file()
                         and (reader.share / "two.dat").read_bytes() == b"received after switch" * 2048)
        finally:
            for process in [*readers, node, peer]:
                process.stop()


def exercise_jobs(first, second):
    with TemporaryDirectory(prefix="rustle-job-handoff-") as tmp:
        root = Path(tmp)
        sender = RustleAdapter(first, "sender", root / "sender", *allocate_ports(2))
        receiver = RustleAdapter(first, "receiver", root / "receiver", *allocate_ports(2))
        payload = b"job survives handoff" * 4096
        try:
            sender.start(10)
            pid = sender.http("GET", "client")["peerid"]
            source = sender.share / "fixture.dat"
            source.write_bytes(payload)
            send = sender.http("POST", "jobs/send", {"paths": [str(source)], "ttl": 3600,
                              "searchlan": False, "known_hosts": [f"127.0.0.1:{sender.peer_port}"]})
            assert send["state"] == 7
            sid = send["id"]
            sender.stop()
            [(raw,)] = data(sender, "SELECT data FROM transfer_jobs WHERE id=?", (sid,))
            record = json.loads(raw)
            assert record["job_type"] == 4 and record["state"] == 7
            assert record["sources"][0]["files"][0]["tree_path"] == "fixture.dat"
            staged = Path(record["staging_path"]) / "fixture.dat"
            assert staged.read_bytes() == payload
            assert Path(record["staging_path"]).name == "staging"
            assert data(sender, "SELECT id FROM folders WHERE id=?", ("__job_" + sid,))

            sender.command = second
            sender.start(10)
            assert sender.http("GET", "client")["peerid"] == pid
            assert sender.http("GET", f"jobs/{sid}")["state"] == 7
            sender.stop()
            receiver.start(10)
            received = receiver.http("POST", "jobs/receive", {"path": str(receiver.share),
                                     "link": send["link"], "searchlan": False})
            rid = received["id"]
            receiver.stop()
            [(raw,)] = data(receiver, "SELECT data FROM transfer_jobs WHERE id=?", (rid,))
            assert json.loads(raw)["state"] == 3
            assert data(receiver, "SELECT id FROM folders WHERE id=?", ("__job_" + rid,))
            receiver.command = second
            receiver.start(10)
            assert receiver.http("GET", f"jobs/{rid}")["state"] == 3
            sender.start(10)
            wait_for("transferred staged file", 20, lambda:
                     receiver.http("GET", f"jobs/{rid}")["state"] == 10)
            assert (receiver.share / "fixture.dat").read_bytes() == payload
            receiver.stop()
            [(raw,)] = data(receiver, "SELECT data FROM transfer_jobs WHERE id=?", (rid,))
            record = json.loads(raw)
            assert record["job_type"] == 5 and record["state"] == 10
            [delivered] = record["delivered_files"]
            assert delivered == {"tree_path": "fixture.dat", "dest_path": str(receiver.share / "fixture.dat"),
                                 "size": len(payload)}
            assert not data(receiver, "SELECT id FROM folders WHERE id=?", ("__job_" + rid,))
            receiver.command = first
            receiver.start(10)
            assert receiver.http("GET", f"jobs/{rid}")["state"] == 10
            assert [p.name for p in receiver.share.iterdir()] == ["fixture.dat"]
            sender.stop()
            sender.command = first
            sender.start(10)
            assert sender.http("GET", f"jobs/{sid}")["state"] == 7
            assert staged.read_bytes() == payload
        finally:
            receiver.stop()
            sender.stop()



def exercise_advanced(first, second):
    with TemporaryDirectory(prefix="rustle-advanced-handoff-") as tmp:
        root = Path(tmp)
        owner = RustleAdapter(first, "owner", root / "owner", *allocate_ports(2))
        member = RustleAdapter(first, "member", root / "member", *allocate_ports(2))
        denied = RustleAdapter(first, "denied", root / "denied", *allocate_ports(2))
        nodes = (owner, member, denied)
        identities = {}
        try:
            for node in nodes:
                node.start(10)
                identities[node] = node.http("GET", "client")["peerid"]
            oid = owner.control("advanced_create")["id"]

            def join(node):
                token = owner.control("advanced_invite", id=oid)["invite"]
                fid = node.control("advanced_join", invite=token, peer_host=LOOPBACK,
                                   remote_port=owner.peer_port)["id"]
                wait_for("pending request", 20,
                         lambda: owner.control("advanced_pending", id=oid)["requests"])
                [request] = owner.control("advanced_pending", id=oid)["requests"]
                return fid, request["id"]

            def decision(target, action, role=None):
                attrs = {} if role is None else {"role": role}
                owner.control("advanced_set_member", id=oid, member=target, action=action, **attrs)

            def role(node, fid):
                return node.control("advanced_state", id=fid)["role"]

            def change_all(command):
                for node in nodes:
                    node.stop()
                    node.command = command
                for node in nodes:
                    node.start(10)
                    assert node.http("GET", "client")["peerid"] == identities[node]

            mid, muser = join(member)
            change_all(second)
            assert role(member, mid) == "pending"
            assert [req["id"] for req in owner.control("advanced_pending", id=oid)["requests"]] == [muser]
            decision(muser, "approve", "write")
            wait_for("approved member", 20, lambda: role(member, mid) == "write")
            (member.share / "authorized.dat").write_bytes(b"signed member fixture")
            wait_for("signed member write", 20, lambda: (owner.share / "authorized.dat").exists())
            did, duser = join(denied)
            decision(duser, "deny")
            wait_for("denied member", 20, lambda: role(denied, did) == "denied")
            decision(muser, "revoke")
            wait_for("revoked writer", 20, lambda: role(member, mid) == "revoked")

            keys = {}
            for node, fid in zip(nodes, (oid, mid, did)):
                node.stop()
                [(raw,)] = data(node, "SELECT data FROM advanced_shares WHERE folder=?", (fid,))
                value = decode(raw)
                assert value[b"protocol"] == b"advanced"
                assert type(value[b"version"]) is int and value[b"version"] == 1
                keys[node] = value[b"identity"]
                for field in (b"access", b"authority", b"file"):
                    assert keys[node][field].startswith(b"-----BEGIN PRIVATE KEY-----")
                if node is not denied:
                    assert verify_document(value[b"acl"], value[b"root"])
                else:
                    assert value[b"denied"] == 1 and value[b"invite"] == b""
                assert not list((node.state / "advanced").glob("*.acl"))
                assert not list((node.state / "advanced").glob("*.state"))
                if node is owner:
                    assert value[b"members"][bytes.fromhex(duser)][b"denied"] == 1
                    assert value[b"members"][bytes.fromhex(muser)][b"access_cert"]
                    assert data(node, "SELECT entry FROM files WHERE folder=?", (fid,))

            change_all(first)
            assert role(owner, oid) == "owner"
            assert role(member, mid) == "revoked"
            assert role(denied, did) == "denied"
            assert (owner.share / "authorized.dat").read_bytes() == b"signed member fixture"
            (owner.share / "must-not-leak.dat").write_bytes(b"post-revocation")
            absent_through(member, owner, "must-not-leak.dat", 1)
            for node, fid in zip(nodes, (oid, mid, did)):
                node.stop()
                [(raw,)] = data(node, "SELECT data FROM advanced_shares WHERE folder=?", (fid,))
                value = decode(raw)
                assert value[b"protocol"] == b"advanced"
                assert type(value[b"version"]) is int and value[b"version"] == 1
                assert value[b"identity"] == keys[node]
        finally:
            for node in nodes:
                node.stop()



def exercise_disconnected_advanced(python, rust):
    with TemporaryDirectory(prefix="rustle-disconnected-advanced-") as tmp:
        root = Path(tmp)
        node = RustleAdapter(python, "owner", root / "owner", *allocate_ports(2))
        peer = RustleAdapter(python, "reader", root / "reader", *allocate_ports(2))
        try:
            node.start(10)
            peer.start(10)
            identity = node.http("GET", "client")["peerid"]
            ordinary = node.add("ab")
            reader = peer.add("ab", ordinary["read_key"])
            peer.connect(reader["id"], node)
            advanced_path = node.root / "advanced"
            advanced_path.mkdir()
            advanced_id = node.http("POST", "advanced", {
                "path": str(advanced_path), "searchlan": False,
            })["id"]
            invitation = node.control("advanced_invite", id=advanced_id)["invite"]
            member_path = peer.root / "advanced"
            member_path.mkdir()
            member_id = peer.http("POST", "advanced", {
                "path": str(member_path), "invite": invitation,
                "address": f"{LOOPBACK}:{node.peer_port}",
            })["id"]
            wait_for("advanced join request", 20,
                     lambda: node.control("advanced_pending", id=advanced_id)["requests"])
            [request] = node.control("advanced_pending", id=advanced_id)["requests"]
            node.control("advanced_set_member", id=advanced_id, member=request["id"],
                         action="approve", role="read")
            wait_for("advanced reader approval", 20,
                     lambda: peer.control("advanced_state", id=member_id)["role"] == "read")
            node.http("PATCH", f"folders/{advanced_id}", {"synclevel": 0})
            assert node.http("GET", f"folders/{advanced_id}")["synclevel"] == 0
            node.stop()
            query = "SELECT config,data FROM folders JOIN advanced_shares ON id=folder WHERE id=?"
            saved = data(node, query, (advanced_id,))
            assert json.loads(saved[0][0])["path"] is None
            state = decode(saved[0][1])
            assert state[b"invites"]
            assert verify_document(state[b"acl"], state[b"root"])
            assert state[b"members"][bytes.fromhex(request["id"])][b"access_cert"]
            (advanced_path / "reattached.txt").write_bytes(b"advanced share after reconnect")
            received = member_path / "reattached.txt"

            node.command = rust
            node.start(10)
            assert node.http("GET", "client")["peerid"] == identity
            shares = node.http("GET", "advanced")["shares"]
            assert shares == [
                {"id": advanced_id, "role": "owner", "name": "advanced", "path": None}
            ]
            assert node.http("GET", f"folders/{ordinary['id']}")["path"] == str(node.share)
            payload = b"ordinary share remains available"
            (node.share / "still-active.txt").write_bytes(payload)
            wait_for("unrelated share is still syncing", 20,
                     lambda: (peer.share / "still-active.txt").is_file()
                     and (peer.share / "still-active.txt").read_bytes() == payload)
            assert not received.exists(), "disconnected advanced share still served files"
            node.stop()
            assert data(node, query, (advanced_id,)) == saved

            node.start(10)
            route = f"folders/{advanced_id}"
            assert node.http("GET", route)["synclevel"] == 0
            members = node.http("GET", f"advanced/{advanced_id}/members")["members"]
            assert [(item["id"], item["role"]) for item in members] == [(request["id"], "read")]
            node.http("PATCH", route, {"path": str(advanced_path), "synclevel": 2})
            wait_for("Rust reconnect serves the approved reader", 20,
                     lambda: received.is_file() and received.read_bytes() == b"advanced share after reconnect")
            node.http("PATCH", route, {"synclevel": 0})
            node.stop()
            (advanced_path / "second.txt").write_bytes(b"after returning to Python")
            node.command = python
            node.start(10)
            assert node.http("GET", "client")["peerid"] == identity
            assert node.http("GET", f"advanced/{advanced_id}")["role"] == "owner"
            node.http("PATCH", f"folders/{advanced_id}", {
                "path": str(advanced_path), "synclevel": 2,
            })
            assert node.http("GET", f"folders/{advanced_id}")["path"] == str(advanced_path)
            members = node.http("GET", f"advanced/{advanced_id}/members")["members"]
            assert [(item["id"], item["role"]) for item in members] == [(request["id"], "read")]
            wait_for("previously approved reader can still sync", 20,
                     lambda: (member_path / "second.txt").is_file()
                     and (member_path / "second.txt").read_bytes() == b"after returning to Python")

            # Only the second configured address reaches the owner. Restart the
            # reader so an existing session cannot mask a lost fallback.
            hosts = f"folders/{member_id}/knownhosts"
            peer.http("DELETE", hosts)
            [unused] = allocate_ports(1)
            for port in (unused, node.peer_port):
                peer.http("POST", hosts, {"host": LOOPBACK, "port": port})
            peer.stop()
            (advanced_path / "fallback.txt").write_bytes(b"second host")
            peer.command = rust
            peer.start(10)
            assert [h["port"] for h in peer.http("GET", hosts)["knownhosts"]] == [unused, node.peer_port]
            wait_for("Rust reader uses second known host", 20,
                     lambda: (member_path / "fallback.txt").is_file()
                     and (member_path / "fallback.txt").read_bytes() == b"second host")
        finally:
            peer.stop()
            node.stop()


def exercise_diagnostics(first, second):
    with TemporaryDirectory(prefix="rustle-diagnostics-handoff-") as tmp:
        node = RustleAdapter(first, "diagnostics", Path(tmp) / "node", *allocate_ports(2),
                            config={"enable_dht": True, "dht_bootstrap_nodes": ["127.0.0.1:1"]})
        try:
            node.start(10)
            node.http("PATCH", "client", {"paused": True})
            folder = node.add("ab")["id"]
            node.http("POST", f"folders/{folder}/rescan")
            node.http("POST", "client/shutdown")
            node.process.wait(timeout=10)
            saved = data(node, "SELECT id, folder, message FROM diagnostic_events ORDER BY id")
            assert any(row[1:] == (folder, "Folder rescan requested") for row in saved)
            for legacy in ("diagnostics.json", "dht.json", "trackers.json"):
                assert not (node.state / legacy).exists()
            dht_id = data(node, "SELECT value FROM settings WHERE name='dht_node_id'")
            assert len(json.loads(dht_id[0][0])) == 40
            node.command = second
            node.start(10)
            history = node.http("GET", f"client/history?kind=folder&folder={folder}")["history"]
            assert any(event["message"] == "Folder rescan requested" for event in history)
            assert data(node, "SELECT value FROM settings WHERE name='dht_node_id'") == dht_id
        finally:
            node.stop()



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", required=True)
    parser.add_argument("--rust", required=True)
    features = ("F", "master", "jobs", "advanced", "disconnected-advanced", "diagnostics")
    parser.add_argument("--feature", choices=features, action="append")
    args = parser.parse_args()
    py, rs = command_prefix(args.python), command_prefix(args.rust)
    for feature in args.feature or features:
        if feature == "disconnected-advanced":
            exercise_disconnected_advanced(py, rs)
            print("disconnected advanced Python→Rust→Python: disk and handoff checks passed", flush=True)
            continue
        for label, first, second in (("Python→Rust→Python", py, rs), ("Rust→Python→Rust", rs, py)):
            if feature == "jobs":
                exercise_jobs(first, second)
            elif feature == "advanced":
                exercise_advanced(first, second)
            elif feature == "diagnostics":
                exercise_diagnostics(first, second)
            else:
                exercise(first, second, feature)
            print(f"{feature} {label}: disk and handoff checks passed", flush=True)


if __name__ == "__main__":
    main()
