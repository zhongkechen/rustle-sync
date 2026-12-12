# SPDX-License-Identifier: MPL-2.0
"""Direct v1 disk checks plus bidirectional daemon handoff for service features."""

import argparse
from hashlib import sha256
import json
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory

from rustle_sync.advanced_acl import verify_document
from rustle_sync.codec import decode
from rustle_sync.protocol import StandardKey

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
                assert decode(raw)[b"identity"] == keys[node]
        finally:
            for node in nodes:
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




def exercise_placeholders(first, second):
    with TemporaryDirectory(prefix="rustle-marker-handoff-") as tmp:
        root = Path(tmp)
        receiver = RustleAdapter(first, "receiver", root / "receiver", *allocate_ports(2))
        owner = RustleAdapter(first, "owner", root / "owner", *allocate_ports(2))
        names = ("ordinary", "legacy-rust", "edited", "foreign")
        try:
            owner.start(10)
            receiver.start(10)
            pid = receiver.http("GET", "client")["peerid"]
            share = owner.add("ab")
            folder = receiver.http("POST", "folders", {
                "path": str(receiver.share), "secret": share["read_key"],
                "selectivesync": True, "searchlan": False, "searchdht": False,
                "usetracker": False, "relay": False,
            })
            fid = folder["id"]
            route = f"folders/{fid}/prefs"
            receiver.http("PATCH", route, {"placeholders": True})
            receiver.connect(fid, owner)
            for name in names:
                (owner.share / name).write_bytes(b"selective file not kept locally")
            markers = {name: receiver.share / (name + ".rsls") for name in names}
            wait_for("placeholders before restart", 15,
                     lambda: all(marker.is_file() for marker in markers.values()))
            receiver.stop()

            tag = sha256(bytes.fromhex(pid) + b":" + fid.encode("utf-8")).hexdigest().encode()
            share_id = StandardKey(share["read_key"]).share
            old_tag = sha256(bytes.fromhex(pid) + b":" + share_id.hex().encode()).hexdigest().encode()
            marker_bytes = markers["ordinary"].read_bytes()
            # Simulate an unchanged marker written by a pre-fix Rust daemon.
            markers["legacy-rust"].write_bytes(marker_bytes[:-65] + old_tag + b"\n")
            preserved = {
                "edited": marker_bytes + b"user contents\n",
                "foreign": marker_bytes[:-65] + b"f" * 64 + b"\n",
            }
            for name, payload in preserved.items():
                markers[name].write_bytes(payload)
            older_suffix = receiver.share / "legacy-rust.rustlelink"
            older_suffix.write_bytes(marker_bytes)

            receiver.command = second
            receiver.start(10)
            assert receiver.http("GET", route)["placeholders"]
            receiver.http("PATCH", route, {"placeholders": False})
            assert not receiver.http("GET", route)["placeholders"]
            wait_for("unchanged owned placeholders to be removed", 10,
                     lambda: not markers["ordinary"].exists() and not markers["legacy-rust"].exists())
            assert marker_bytes.endswith(tag + b"\n"), "writer used a non-v1 ownership tag"
            for name, payload in preserved.items():
                assert markers[name].read_bytes() == payload
            assert older_suffix.read_bytes() == marker_bytes

            receiver.stop()
            receiver.command = first
            receiver.start(10)
            assert receiver.http("GET", "client")["peerid"] == pid
            assert not receiver.http("GET", route)["placeholders"]
            assert not markers["ordinary"].exists() and not markers["legacy-rust"].exists()
            for name, payload in preserved.items():
                assert markers[name].read_bytes() == payload
        finally:
            receiver.stop()
            owner.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", required=True)
    parser.add_argument("--rust", required=True)
    parser.add_argument("--feature", choices=("F", "master", "jobs", "advanced", "diagnostics", "placeholders"), action="append")
    args = parser.parse_args()
    py, rs = command_prefix(args.python), command_prefix(args.rust)
    for feature in args.feature or ("F", "master", "jobs", "advanced", "diagnostics", "placeholders"):
        for label, first, second in (("Python→Rust→Python", py, rs), ("Rust→Python→Rust", rs, py)):
            if feature == "jobs":
                exercise_jobs(first, second)
            elif feature == "advanced":
                exercise_advanced(first, second)
            elif feature == "diagnostics":
                exercise_diagnostics(first, second)
            elif feature == "placeholders":
                exercise_placeholders(first, second)
            else:
                exercise(first, second, feature)
            print(f"{feature} {label}: disk and handoff checks passed", flush=True)


if __name__ == "__main__":
    main()
