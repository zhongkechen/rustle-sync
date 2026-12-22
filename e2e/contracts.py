#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

"""Black-box contracts for management HTTP and user-visible files."""
import json
from hashlib import shake_256
from pathlib import Path
import secrets
import socket
import subprocess
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote, urlsplit
from urllib.request import Request

from client_adapters import HTTP, LOOPBACK, allocate_lan_port, cli_invocation
from compat import allocate_ports
from sync_scenarios import wait_for, write


def require(condition, description):
    if not condition:
        raise RuntimeError(description)


def bad_request(node, path, status, headers=None, *, method="GET", payload=None):
    url = f"http://{LOOPBACK}:{node.http_port}/api/v2/{path}"
    headers = dict(headers or {})
    if payload is not None:
        headers["Content-Type"] = "application/json"
    req = Request(url, headers=headers, method=method,
                  data=json.dumps(payload).encode() if payload is not None else None)
    try:
        with HTTP.open(req, timeout=3):
            raise RuntimeError(f"Expected HTTP {status} for {method} {path}")
    except HTTPError as exc:
        with exc:
            require(exc.code == status, f"Wrong error status for {method} {path}: expected {status}")
            require(json.load(exc).get("status") == status, "Error envelope disagrees with HTTP status")


def management_contract(target, peer, timeout):
    target.start(timeout)
    bad_request(target, "client", 401)
    bad_request(target, "client", 401, {"X-Api-Key": target.api_key + "x"})
    bad_request(target, "folders/unknown", 404, {"X-Api-Key": target.api_key})
    before = target.http("GET", "client")
    require(isinstance(before.get("peerid"), str) and before["peerid"], "Client identity is missing")

    folder = target.add("ab")
    path = f"folders/{quote(str(folder['id']), safe='')}"
    require(target.http("GET", path).get("path") == str(target.share), "Folder path did not round-trip")
    target.connect(folder["id"], peer)
    target.http("PATCH", "client", {"paused": True})
    require(target.http("GET", "client").get("paused") is True, "Pause did not take effect")
    write(target, "keep.txt", b"local file survives removal\n")
    target.stop()
    target.start(timeout)

    bad_request(target, "client", 401)
    after = target.http("GET", "client")
    require(after.get("peerid") == before["peerid"], "Client identity changed across restart")
    require(after.get("paused") is True, "Pause state did not persist")
    folders = target.http("GET", "folders").get("folders", [])
    require(any(f.get("id") == folder["id"] and f.get("path") == str(target.share) for f in folders),
            "Folder registration did not persist")
    hosts = target.http("GET", f"{path}/knownhosts").get("knownhosts", [])
    require(any(h.get("host") == LOOPBACK and h.get("port") == peer.peer_port for h in hosts),
            "Known peer address did not persist")
    target.http("PATCH", "client", {"paused": False})
    require(target.http("GET", "client").get("paused") is False, "Resume did not take effect")
    target.http("DELETE", path)
    require((target.share / "keep.txt").read_bytes() == b"local file survives removal\n",
            "Unlinking the folder changed its local files")
    listed = target.http("GET", "folders").get("folders", [])
    require(not any(f.get("id") == folder["id"] for f in listed), "Unlinked folder is still active")


def _contains(path, expected):
    try:
        return path.read_bytes() == expected
    except FileNotFoundError:
        return False


def default_share_contract(target, peer, timeout):
    target.start(timeout)
    peer.start(timeout)
    created = target.http("POST", "folders", {"path": str(target.share), "searchlan": False})
    require(created.get("secret", "").startswith("D"), "Default folder is not a D share")
    require(created.get("rosecret", "").startswith("E"), "Default folder has no E key")
    require(created.get("encryptsecret", "").startswith("F"), "Default folder has no F key")
    receiver = peer.add("def", created["rosecret"])
    peer.connect(receiver["id"], target)
    write(target, "new-share.txt", b"default encrypted share\n")
    wait_for("the default share to sync from D to E", timeout,
             lambda: _contains(peer.share / "new-share.txt", b"default encrypted share\n"))


def ciphertext_replica_contract(target, peer, timeout):
    target.start(timeout)
    peer.start(timeout)
    owner = peer.control("share_create", **{"path": str(peer.share), "encrypted": True})
    replica = target.add("def", owner["encryptsecret"])
    target.connect(replica["id"], peer)

    name = "private.txt"
    contents = shake_256(b"ciphertext replica E2E fixture").digest(2 * 1024 * 1024 + 31)
    write(peer, name, contents)

    def ciphertext_arrived():
        for path in target.share.iterdir():
            if path.is_file() and not path.name.startswith("."):
                return path.stat().st_size == len(contents) and path.read_bytes() != contents
        return False

    wait_for("ciphertext data on the replica", timeout, ciphertext_arrived)
    require(not (target.share / name).exists(), "The replica exposed the plaintext filename")
    peer.stop()
    target.stop()
    target.start(timeout)

    reader = peer.spec.make("reader", peer.root.parent / "reader", *allocate_ports(2))
    try:
        reader.start(timeout)
        joined = reader.add("def", owner["rosecret"])
        reader.connect(joined["id"], target)
        wait_for("the read-only peer to decrypt from the restarted replica", timeout,
                 lambda: _contains(reader.share / name, contents))
    finally:
        reader.stop()


def lan_discovery_contract(target, peer, timeout):
    port = allocate_lan_port(target.spec, peer.spec)
    lan_mode = 1 if sys.platform == "darwin" else 2
    for node in (target, peer):
        node.config.update(lan_discovery=True, lan_port=port, lan_discovery_mode=lan_mode,
                           bind_interface=LOOPBACK)
        node.start(timeout)

    # The read-only join must discover a file that predates the share.
    owner_readonly = peer.root / "lan-read-only"
    receiver_readonly = target.root / "lan-read-only"
    owner_readonly.mkdir()
    receiver_readonly.mkdir()
    seed = b"found over udp lan"
    (owner_readonly / "preexisting.txt").write_bytes(seed)
    owner = peer.control("share_create", **{
        "path": str(owner_readonly), "version": 2, "force": True, "searchlan": True,
    })
    reader = target.http("POST", "folders", {
        "path": str(receiver_readonly), "secret": owner["rosecret"], "searchlan": True,
    })
    require(reader["iswritable"] is False, "LAN peer must join read-only")
    wait_for("LAN read-only join to receive preexisting data", timeout,
             lambda: _contains(receiver_readonly / "preexisting.txt", seed))

    owner = peer.control("share_create", **{"path": str(peer.share), "version": 2, "searchlan": True})
    target.http("POST", "folders", {
        "path": str(target.share), "secret": owner["secret"], "searchlan": True,
    })
    for sender, receiver, name in ((peer, target, "from-peer.txt"), (target, peer, "from-target.txt")):
        contents = name.encode()
        write(sender, name, contents)
        wait_for(f"LAN discovery to deliver {name}", timeout,
                 lambda: _contains(receiver.share / name, contents))


def filesystem_contract(target, peer, timeout):
    # Exercise only the target's rules. Some receivers exclude *.tmp by
    # default, which would hide the target's successful exception.
    rules = b"# Black-box fixture\n*.ignore-fixture\n!keep.ignore-fixture\n"
    ignore = target.share / ".sync" / "IgnoreList"
    ignore.parent.mkdir()
    ignore.write_bytes(rules)
    target.start(timeout)
    peer.start(timeout)
    owner = peer.add("ab")
    receiver = target.add("ab", owner["key"])
    target.connect(receiver["id"], peer)
    peer.connect(owner["id"], target)
    route = f"folders/{quote(str(receiver['id']), safe='')}"
    (target.share / "nested").mkdir(exist_ok=True)

    write(target, "nested/exclude.ignore-fixture", b"local file to exclude\n")
    write(target, "nested/keep.ignore-fixture", b"exception to ignore rule\n")
    wait_for("peer to receive the exception to the ignore rule", timeout,
             lambda: _contains(peer.share / "nested/keep.ignore-fixture", b"exception to ignore rule\n"))
    require(not (peer.share / "nested/exclude.ignore-fixture").exists(), "Ignored file was synchronized")
    files = target.http("GET", f"{route}/files").get("files", [])
    require(any(f.get("path") == "nested/keep.ignore-fixture" and f.get("size") == len(b"exception to ignore rule\n")
                for f in files), "HTTP file index omitted the expected path or size")
    require(not any(f.get("path") == "nested/exclude.ignore-fixture" for f in files),
            "Ignored file is present in the HTTP index")

    active = target.share / "nested/history.txt"
    write(peer, "nested/history.txt", b"previous remote content\n")
    wait_for("initial file to reach target", timeout,
             lambda: _contains(active, b"previous remote content\n"))
    write(peer, "nested/history.txt", b"replacement remote content\n")
    wait_for("replacement file to reach target", timeout,
             lambda: _contains(active, b"replacement remote content\n"))

    def archived_version():
        root = target.share / ".sync" / "Archive"
        versions = target.http("GET", f"{route}/archive?path=nested%2Fhistory.txt").get("versions", [])
        for item in versions:
            if not isinstance(item.get("archive_path"), str):
                continue
            path = Path(item["archive_path"])
            if path.resolve().is_relative_to(root.resolve()) and _contains(path, b"previous remote content\n"):
                return item.get("id")
        return None

    wait_for("original bytes in archive and management API", timeout, archived_version)
    target.stop()
    target.start(timeout)
    wait_for("archive to remain visible after restart", timeout, archived_version)
    require(ignore.read_bytes() == rules, "Restart changed the user-managed ignore file")
    require(not (peer.share / "nested/exclude.ignore-fixture").exists(), "Ignored file escaped after restart")
    require(active.read_bytes() == b"replacement remote content\n", "Restart changed active file")
    archived_id = quote(str(archived_version()), safe="")
    target.http("POST", f"{route}/archive/{archived_id}/restore", {"replace": True})
    require(_contains(active, b"previous remote content\n"), "HTTP restore did not recover archived bytes")
    wait_for("restored bytes to synchronize back to peer", timeout,
             lambda: _contains(peer.share / "nested/history.txt", b"previous remote content\n"))


def placeholder_contract(target, peer, timeout):
    _placeholder_contract(target, peer, timeout, sync_ordinary_suffix=False)


def ordinary_suffix_placeholder_contract(target, peer, timeout):
    _placeholder_contract(target, peer, timeout, sync_ordinary_suffix=True)


def _placeholder_contract(target, peer, timeout, *, sync_ordinary_suffix):
    target.start(timeout)
    peer.start(timeout)
    owner = peer.add("ab")
    receiver = target.http("POST", "folders", {
        "path": str(target.share), "secret": owner["key"], "selectivesync": True,
        "searchlan": False, "searchdht": False, "usetracker": False, "relay": False,
    })
    route = f"folders/{quote(str(receiver['id']), safe='')}"

    def indexed(name):
        files = target.http("GET", f"{route}/files").get("files", [])
        return next((file for file in files if file.get("path") == name), None)

    name = "nested/报告.txt"
    active = target.share / name
    marker = target.share / f"{name}.rsls"
    empty = target.share / "nested/empty.dat.rsls"
    orphan = target.share / "nested/delete.txt.rsls"
    collision = target.share / "collision.txt.rsls"
    real_collision = b"ordinary file with the same suffix\x00\n"
    data = b"download actual remote bytes\n"
    write(target, "collision.txt.rsls", real_collision)
    write(peer, "collision.txt", b"remote file with a colliding placeholder name\n")
    write(peer, name, data)
    write(peer, "nested/empty.dat", b"")
    write(peer, "nested/delete.txt", b"remote file to delete\n")
    target.connect(receiver["id"], peer)
    peer.connect(owner["id"], target)

    wait_for("remote file to be indexed without downloaded content", timeout,
             lambda: indexed(name))
    require(not active.exists() and not marker.exists(), "Placeholders must be opt-in")
    target.http("PATCH", f"{route}/prefs", {"placeholders": True})
    wait_for("regular and empty-file placeholders", timeout,
             lambda: marker.is_file() and empty.is_file() and orphan.is_file())
    require(not active.exists(), "Placeholder materialized the actual file")
    require(collision.read_bytes() == real_collision, "Placeholder overwrote a real file")

    # Previous versions wrote the same local marker with a different suffix.
    # Keep old markers on disk without advertising them or cleaning them up.
    previous_marker = target.share / f"{name}.rustlelink"
    previous_bytes = marker.read_bytes()
    target.stop()
    previous_marker.write_bytes(previous_bytes)
    marker.unlink()
    target.start(timeout)
    wait_for("deleted placeholder to be recreated after restart", timeout, marker.is_file)
    require(target.http("GET", f"{route}/prefs")["placeholders"], "Placeholder preference was lost")

    # A real local file is a positive synchronization barrier so a writable
    # target has scanned/published while the placeholder is present.
    write(target, "barrier.txt", b"target has published\n")
    wait_for("positive publication barrier", timeout,
             lambda: _contains(peer.share / "barrier.txt", b"target has published\n"))
    require(indexed(f"{name}.rsls") is None, "Marker entered the target index")
    require(not (peer.share / f"{name}.rsls").exists(), "Marker escaped to peer")
    require(indexed(f"{name}.rustlelink") is None, "Old marker entered the target index")
    if sync_ordinary_suffix:
        wait_for("ordinary suffix file to synchronize", timeout,
                 lambda: _contains(peer.share / "collision.txt.rsls", real_collision))

    file = indexed(name)
    file_route = f"{route}/files/{quote(str(file['id']), safe='')}"
    target.http("PATCH", file_route, {"download": True})
    wait_for("exact content replaces the placeholder", timeout,
             lambda: _contains(active, data) and not marker.exists())
    target.http("PATCH", file_route, {"download": False})
    wait_for("evicted file returns to a placeholder", timeout,
             lambda: not active.exists() and marker.is_file())
    (peer.share / "nested/delete.txt").unlink()
    wait_for("remote deletion to remove the obsolete marker", timeout, lambda: not orphan.exists())

    if sync_ordinary_suffix:
        # If the peer later creates a real .rsls file, its exact name wins.
        remote_name = "nested/suffix-source"
        write(peer, remote_name, b"underlying file")
        remote_marker = target.share / f"{remote_name}.rsls"
        wait_for("marker before a remote name collision", timeout, remote_marker.is_file)
        real_name = f"{remote_name}.rsls"
        write(peer, real_name, b"real file from the peer")
        wait_for("real remote suffix file to enter the index", timeout,
                        lambda: indexed(real_name))
        item = indexed(real_name)
        real_route = f"{route}/files/{quote(str(item['id']), safe='')}"
        target.http("PATCH", real_route, {"download": True})
        wait_for("real suffix file to take precedence over the marker", timeout,
                 lambda: _contains(remote_marker, b"real file from the peer"))

    target.http("PATCH", f"{route}/prefs", {"placeholders": False})
    wait_for("disabling markers removes owned placeholders", timeout,
             lambda: not marker.exists() and not empty.exists())
    require(_contains(collision, real_collision), "Disabling markers deleted an ordinary file")
    if sync_ordinary_suffix:
        require(_contains(remote_marker, b"real file from the peer"), "Disabling markers deleted a downloaded file")
    target.http("PATCH", f"{route}/prefs", {"placeholders": True})
    wait_for("placeholder before unlinking the share", timeout, marker.is_file)
    target.http("DELETE", route)
    require(not marker.exists() and not empty.exists(), "Unlinking left managed markers behind")
    require(_contains(previous_marker, previous_bytes), "An old marker was changed or removed")
    require(not (peer.share / f"{name}.rustlelink").exists(), "Old marker escaped to peer")
    require(_contains(collision, real_collision), "Unlinking changed an ordinary file")


def link_hub_contract(target, peer, timeout):
    reserved = {target.peer_port, target.http_port, peer.peer_port}
    port = 0
    while not port or port in reserved:
        with socket.socket() as probe:
            probe.bind((LOOPBACK, 0))
            port = probe.getsockname()[1]
    origin = f"http://{LOOPBACK}:{port}"
    path = "/sharing/open/"
    link_url = origin + path
    with subprocess.Popen(cli_invocation(target.spec, "hub", "--no-tracker", "--no-relay",
                           "--conf", f"{LOOPBACK}:{port}", "--link-path", path), cwd=target.root,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as hub:
        try:
            def hub_ready():
                require(hub.poll() is None, "Hub exited before serving the link page")
                try:
                    with HTTP.open(origin + "/sync.conf", timeout=2) as conf:
                        return json.load(conf).get("trackers") == []
                except (URLError, TimeoutError):
                    return False

            wait_for("hub HTTP listener", timeout, hub_ready)
            target.config["link_url"] = "https://unused.example/unused"
            target.serve_args = ("--link-url", link_url)
            target.start(timeout)
            peer.start(timeout)
            require(target.http("GET", "client")["link_url"] == link_url, "CLI did not override link URL")
            disabled_discovery = {"searchlan": False, "searchdht": False, "usetracker": False, "relay": False}
            owner = target.http("POST", "folders", {"path": str(target.share), "name": "例行资料 & sync",
                                                      "version": 4, **disabled_discovery})
            route = f"folders/{quote(str(owner['id']), safe='')}"
            addresses = [f"{LOOPBACK}:{target.peer_port}"]
            link = target.http("POST", f"{route}/link", {"hosts": addresses})["link"]
            url = urlsplit(link)
            fields = parse_qs(url.fragment)
            require(link.startswith(link_url + "#") and not url.query and fields.get("r") == ["folder"],
                    "Folder link did not use the configured origin and fragment")
            require(fields.get("s") == [owner["rosecret"]], "Default link did not grant only read access")
            writable = target.http("POST", f"{route}/link", {"readonly": False})["link"]
            require(parse_qs(urlsplit(writable).fragment).get("s") == [owner["secret"]],
                    "Explicit write link did not grant write access")

            with HTTP.open(link, timeout=3) as page:
                html = page.read()
                require(page.headers.get("Referrer-Policy") == "no-referrer", "Link page may send a referrer")
                require(page.headers.get("Cache-Control") == "no-store", "Link page is cacheable")
                require("frame-ancestors 'none'" in page.headers.get("Content-Security-Policy", ""),
                        "Link page can be embedded")
                require(owner["rosecret"].encode() not in html and b"<script>" in html
                        and b"<script src=" not in html,
                        "Hub echoed the key or the landing page depends on another HTTP path")

            peer.control("share_join", **{"path": str(peer.share), "link": link, **disabled_discovery})
            write(target, "folder-link.txt", b"folder data via the hosted link")
            wait_for("joined folder to receive actual bytes", timeout,
                     lambda: _contains(peer.share / "folder-link.txt", b"folder data via the hosted link"))

            send_file = target.root / "one-off.bin"
            send_file.write_bytes(b"one-time file via the same hub")
            sent = target.http("POST", "jobs/send", {"paths": [str(send_file)], "ttl": 120,
                                                     "advertise_hosts": addresses, **disabled_discovery})
            job_link = sent["link"]
            require(job_link.startswith(link_url + "#")
                    and parse_qs(urlsplit(job_link).fragment).get("r") == ["job"], "Job link did not use the hub")
            # The landing page only hands off data in the fragment. Joining does
            # not require a reachable web hub once the recipient has the link.
            hub.terminate()
            hub.wait(timeout=8)
            destination = peer.root / "received"
            peer.control("job_receive", **{"link": job_link, "path": str(destination), **disabled_discovery})
            wait_for("one-time file to arrive without the link server", timeout,
                     lambda: _contains(destination / "one-off.bin", b"one-time file via the same hub"))
        finally:
            if hub.poll() is None:
                hub.terminate()
                try:
                    hub.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    hub.kill()
                    hub.wait()


LINK_JOIN_SHARE_NAME = "例行资料 & sync"


def link_join_contract(target, peer, timeout):
    # No landing page is running at this origin. The sender supplies links
    # as inputs; the recipient's own API and filesystem are under test.
    link_url = "http://links.example.invalid/sharing/open/"
    target.config["link_url"] = link_url
    peer.config["link_url"] = link_url
    target.start(timeout)
    peer.start(timeout)
    require(target.http("GET", "client")["link_url"] == link_url, "Config link URL did not round-trip")

    discovery_off = {"searchlan": False, "searchdht": False, "usetracker": False, "relay": False}
    owner = peer.control("share_create", **{
        "path": str(peer.share), "name": LINK_JOIN_SHARE_NAME, "version": 4, **discovery_off,
    })
    addresses = [f"{LOOPBACK}:{peer.peer_port}"]
    link = peer.control("share_link", id=owner["id"], hosts=addresses)["link"]
    joined = target.http("POST", "folders", {"path": str(target.share), "link": link, **discovery_off})
    route = f"folders/{quote(str(joined['id']), safe='')}"
    require(joined.get("iswritable") is False and joined.get("name") == LINK_JOIN_SHARE_NAME,
            "Folder link did not preserve the read-only permission and Unicode name")
    bad_request(target, f"{route}/link", 403, {"X-Api-Key": target.api_key},
                method="POST", payload={"readonly": False})
    write(peer, "folder-link.txt", b"folder data via the hosted link")
    wait_for("target to receive bytes after joining by link", timeout,
             lambda: _contains(target.share / "folder-link.txt", b"folder data via the hosted link"))

    send_file = peer.root / "one-off.bin"
    data = b"one-time file without a landing page"
    send_file.write_bytes(data)
    sent = peer.control("job_send", **{
        "paths": [str(send_file)], "ttl": 120, "advertise_hosts": addresses, **discovery_off,
    })
    job_link = sent["link"]
    info = target.http("POST", "jobs/parse", {"link": job_link})
    require(not info["expired"] and info["expiration"] == sent["expiration"],
            "Parsing the job link did not return the advertised expiration")
    destination = target.root / "received"
    target.http("POST", "jobs/receive", {"link": job_link, "path": str(destination), **discovery_off})
    wait_for("target to receive a one-time file without the link server", timeout,
             lambda: _contains(destination / "one-off.bin", data))
