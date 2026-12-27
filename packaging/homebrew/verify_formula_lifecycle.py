# SPDX-License-Identifier: MPL-2.0
"""Opt-in integration smoke test for a disposable hosted Homebrew runner.

Not a unittest: the test uses the installed formula and real service manager.
Never run it on a user's existing state volume.
"""
from contextlib import closing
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
        try:
            if predicate():
                return
        except (OSError, sqlite3.OperationalError):
            pass
        time.sleep(.25)
    raise RuntimeError(f"Timed out waiting for {label}")


def service_available():
    if platform.system() == "Darwin":
        command = ["launchctl", "print", f"gui/{os.getuid()}"]
    elif platform.system() == "Linux":
        command = ["systemctl", "--user", "show-environment"]
    else:
        raise RuntimeError("Unsupported service test platform")
    return subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def run():
    if os.environ.get("GITHUB_ACTIONS") != "true" or not os.environ.get("RUNNER_TEMP"):
        raise RuntimeError("Use only on a disposable hosted GitHub Actions runner")
    prefix = Path(subprocess.check_output(["brew", "--prefix"], text=True).strip())
    state = prefix / "var/rustle-sync-cli"
    config = prefix / "etc/rustle-sync-cli/config.json"
    # Installing the formula alone must not populate its service state.
    if state.exists() or state.is_symlink() or not config.is_file() or config.is_symlink():
        raise RuntimeError("Expected a fresh formula installation with no service state")
    if not service_available():
        print("::warning::No usable per-user service manager; lifecycle checks skipped; manual acceptance still required.")
        return

    sync_port, http_port = port_pair()
    api_key = secrets.token_hex(24)
    fixture_config = json.loads(config.read_text())
    fixture_config.update({
        "listening_address": "127.0.0.1",
        "listening_port": sync_port,
        "webui": {"listen": f"127.0.0.1:{http_port}", "api_key": api_key},
    })
    config.write_text(json.dumps(fixture_config, indent=2) + "\n")
    config.chmod(0o600)
    config_contents = config.read_bytes()
    # Explicitly avoid proxies and authenticate the local management requests.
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
        except (OSError, urllib.error.URLError):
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

    def assert_preserved(expected_identity, folder, share_id):
        if identity() != expected_identity or config.read_bytes() != config_contents:
            raise RuntimeError("Service identity or user configuration changed")
        files = api("GET", f"folders/{share_id}/files")["files"]
        if not any(row["path"] == "sentinel.txt" for row in files):
            raise RuntimeError("Share registration or index was lost")
        if (folder / "sentinel.txt").read_bytes() != b"lifecycle fixture\n":
            raise RuntimeError("User file was lost or changed")

    # When installed but not explicitly started, the service must be stopped.
    if not stopped():
        raise RuntimeError("A listener was present before explicit service start")
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"], prefix="rustle-service-test-") as temporary:
        folder = Path(temporary) / "share"
        folder.mkdir()
        (folder / "sentinel.txt").write_bytes(b"lifecycle fixture\n")
        try:
            brew("services", "start", FORMULA)
            wait_for(online, "service start")
            share = api("POST", "folders", {
                "path": str(folder), "version": 2, "force": True,
                "searchlan": False, "searchdht": False,
                "usetracker": False, "relay": False,
            })
            share_id = share["id"]
            wait_for(lambda: any(row["path"] == "sentinel.txt" for row in
                                 api("GET", f"folders/{share_id}/files")["files"]), "share scan")
            original = identity()
            brew("services", "restart", FORMULA)
            wait_for(online, "service restart")
            assert_preserved(original, folder, share_id)
            brew("services", "stop", FORMULA)
            wait_for(stopped, "service stop")

            brew("uninstall", "--formula", FORMULA)
            if config.read_bytes() != config_contents or identity() != original:
                raise RuntimeError("Formula uninstall erased service state")
            brew("install", "--formula", "--build-from-source", FORMULA)
            if not stopped() or config.read_bytes() != config_contents:
                raise RuntimeError("Reinstall started service or overwrote user configuration")
            brew("services", "start", FORMULA)
            wait_for(online, "service start after reinstall")
            assert_preserved(original, folder, share_id)
            print("Formula service start/restart/stop and uninstall/reinstall checks passed.")
        finally:
            # Do not leave the fixture daemon alive even after a failure.
            subprocess.run(["brew", "services", "stop", FORMULA], check=False)
            wait_for(stopped, "fixture service cleanup")


if __name__ == "__main__":
    run()
