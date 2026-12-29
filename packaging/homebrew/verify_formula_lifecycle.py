# SPDX-License-Identifier: MPL-2.0
"""Opt-in integration smoke test for a disposable Homebrew fixture.

Uses the installed formula and the user service manager when available.
Never run it on a user's existing state volume.
"""
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import platform
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

from runner_fixture import require_reserved

FORMULA = "rustle-ci/packaging/rustle-sync-cli"


def brew(*args):
    subprocess.run(["brew", *args], check=True)


def port_pair():
    with socket.socket() as first, socket.socket() as second:
        first.bind(("127.0.0.1", 0))
        second.bind(("127.0.0.1", 0))
        return first.getsockname()[1], second.getsockname()[1]


def wait_for(predicate, label, timeout=45):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(.25)
    raise RuntimeError(f"Timed out waiting for {label}")


def service_available():
    if platform.system() == "Darwin":
        command = ["launchctl", "print", f"gui/{os.getuid()}"]
    elif platform.system() == "Linux":
        command = ["systemctl", "--user", "show-environment"]
    else:
        raise RuntimeError("Unsupported service test platform")
    try:
        result = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    except FileNotFoundError:
        return False
    return result.returncode == 0


def service_info():
    output = subprocess.check_output(["brew", "services", "info", FORMULA, "--json"], text=True, timeout=30)
    info, = json.loads(output)
    return info


def check_inactive():
    info = service_info()
    if info["running"] or info["loaded"] or info["registered"]:
        raise RuntimeError("Service is still running or registered")


def running_pid(previous=None):
    info = service_info()
    pid = info["pid"]
    if not info["running"] or not pid or pid == previous:
        raise RuntimeError("Expected a new running service process")
    return pid


@contextmanager
def started(managed, cli, state, config):
    if managed:
        try:
            brew("services", "start", FORMULA)
            yield
        finally:
            brew("services", "stop", FORMULA)
        check_inactive()
    else:
        # Still exercise the installed binary and real persistent state on
        # runners without a user bus. This cannot validate brew services.
        with subprocess.Popen([cli, "serve", "--storage", state, "--config", config],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
            try:
                yield
            finally:
                process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    raise


def run():
    release_mac = (os.environ.get("RUNNER_ENVIRONMENT") == "self-hosted"
                   and os.environ.get("GITHUB_EVENT_NAME") == "release")
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or (os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" and not release_mac)
            or not os.environ.get("RUNNER_TEMP")):
        raise RuntimeError("Use only on a disposable hosted runner or reserved release Mac")
    prefix = Path(subprocess.check_output(["brew", "--prefix"], text=True).strip())
    if release_mac:
        require_reserved(prefix)
    state = prefix / "var/rustle-sync-cli"
    config = prefix / "etc/rustle-sync-cli/config.json"
    # Installing the formula alone must not populate its service state.
    if (state.exists() or state.is_symlink() or not config.is_file()
            or config.is_symlink() or config.parent.is_symlink()):
        raise RuntimeError("Expected a fresh formula installation with no service state")
    defaults = json.loads(config.read_text())
    if defaults != {"listening_address": "0.0.0.0", "listening_port": 36482,
                    "webui": {"listen": "127.0.0.1:8889"}}:
        raise RuntimeError("Refusing to overwrite a non-default service configuration")
    managed = service_available()
    if managed:
        check_inactive()
    else:
        print("::warning::No user service manager. Running the daemon directly. "
              "Manual brew services acceptance is still required.")
    cli = prefix / "bin/rustle-sync"
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"], prefix="rustle-service-test-") as temp:
        exercise(managed, cli, state, config, Path(temp))


def exercise(managed, cli, state, config, root):
    version = subprocess.check_output([cli, "--version"], text=True).strip()
    sync_port, http_port = port_pair()
    api_key = secrets.token_hex(24)
    fixture_config = {
        "directory_root": str(root),
        "lan_discovery": False, "enable_dht": False, "enable_utp": False, "use_upnp": False,
        "listening_address": "127.0.0.1",
        "listening_port": sync_port,
        "webui": {"listen": f"127.0.0.1:{http_port}", "api_key": api_key},
    }
    config.chmod(0o600)
    config.write_text(json.dumps(fixture_config, indent=2) + "\n")
    config_contents = config.read_bytes()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def api(method, endpoint, data=None):
        request = urllib.request.Request(
            f"http://127.0.0.1:{http_port}/api/v2/{endpoint}",
            data=None if data is None else json.dumps(data).encode(),
            headers={"X-Api-Key": api_key, "Content-Type": "application/json"},
            method=method,
        )
        with opener.open(request, timeout=2) as response:
            return json.load(response)["data"]

    def online():
        try:
            return isinstance(api("GET", "client"), dict)
        except urllib.error.HTTPError:
            raise
        except OSError:
            return False

    def stopped():
        # No TCP listener at the endpoint, not simply an API error / 401.
        with socket.socket() as sock:
            sock.settimeout(.5)
            return sock.connect_ex(("127.0.0.1", http_port)) != 0

    def identity():
        database = state / "rustle-sync.sqlite3"
        # mode=ro prevents an incorrect state path from creating a database.
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
            row = db.execute("SELECT value FROM settings WHERE name = 'peer_id'").fetchone()
        if row is None or not json.loads(row[0]):
            raise RuntimeError("No persisted peer identity")
        return row[0]

    folder = root / "share"
    folder.mkdir()
    sentinel = folder / "sentinel.txt"
    sentinel.write_bytes(b"lifecycle fixture\n")

    def indexed():
        files = api("GET", f"folders/{share_id}/files")["files"]
        return any(row["path"] == sentinel.name for row in files)

    def check_preserved():
        if identity() != original or config.read_bytes() != config_contents:
            raise RuntimeError("Service identity or user configuration changed")
        if sentinel.read_bytes() != b"lifecycle fixture\n":
            raise RuntimeError("User file was lost or changed")

    if not stopped():
        raise RuntimeError("A listener was present before explicit service start")
    with started(managed, cli, state, config):
        wait_for(online, "service start")
        share = api("POST", "folders", {
            "path": str(folder), "version": 2, "force": True,
            "searchlan": False, "searchdht": False,
            "usetracker": False, "relay": False,
        })
        share_id = share["id"]
        wait_for(indexed, "share scan")
        original = identity()
        if managed:
            pid = running_pid()
            brew("services", "restart", FORMULA)
            wait_for(online, "service restart")
            running_pid(previous=pid)
            check_preserved()
            wait_for(indexed, "registered share after restart")
    wait_for(stopped, "service stop")

    brew("uninstall", "--formula", FORMULA)
    if cli.exists() or cli.is_symlink():
        raise RuntimeError("Formula CLI still linked after uninstall")
    check_preserved()
    brew("install", "--formula", "--build-from-source", FORMULA)
    if subprocess.check_output([cli, "--version"], text=True).strip() != version:
        raise RuntimeError("Reinstall changed the CLI version")
    if managed:
        check_inactive()
    if not stopped():
        raise RuntimeError("Reinstall started the service")
    check_preserved()
    with started(managed, cli, state, config):
        wait_for(online, "service start after reinstall")
        if managed:
            running_pid()
        check_preserved()
        wait_for(indexed, "registered share after reinstall")
    wait_for(stopped, "fixture service cleanup")
    print("Formula uninstall/reinstall and data retention checks passed.")


if __name__ == "__main__":
    run()
