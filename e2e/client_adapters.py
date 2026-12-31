# SPDX-License-Identifier: MPL-2.0

"""Process control adapters; shared assertions live in sync_scenarios."""
from contextlib import ExitStack, contextmanager, nullcontext, suppress
from copy import deepcopy
from dataclasses import dataclass
import errno
from functools import lru_cache
import os
from pathlib import Path
import random
import re
import socket
import stat
import secrets
import subprocess
import sys
from urllib.request import ProxyHandler, build_opener

from process_control import start_endpoint, stop_endpoint
from sync_scenarios import progress, wait_for


LOOPBACK = "127.0.0.1"
HTTP = build_opener(ProxyHandler({}))
worker_ports = None
case_port_leases = None


@contextmanager
def port_lease_scope():
    """Keep dynamic listener ports reserved through a complete test case."""
    global case_port_leases
    if case_port_leases is not None:
        raise RuntimeError("Nested E2E port lease scope")
    with ExitStack() as leases:
        case_port_leases = leases
        try:
            yield
        finally:
            case_port_leases = None


def acquire_port_lease(stack, port):
    if sys.platform == "win32":
        from windows_port_lease import acquire_port_lease as native_lease
        return native_lease(stack, port)
    # Independent runner installations can have distinct TMPDIRs but the
    # same network namespace. Use a stable, owner-only host directory.
    # Do not unlink lock files: another process could lock the old inode
    # while a new one acquires the same port on a replacement inode.
    import fcntl

    directory = Path("/tmp") / f"rustle-sync-e2e-ports-{os.getuid()}"
    directory.mkdir(mode=0o700, exist_ok=True)
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory_fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise RuntimeError("E2E port lease directory must be private and owned by the runner user")
        fd = os.open(str(port), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600,
                     dir_fd=directory_fd)
    finally:
        os.close(directory_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise RuntimeError("Invalid E2E port lease file")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        stack.callback(os.close, fd)
        fd = None
        return True
    finally:
        if fd is not None:
            os.close(fd)


def macos_fixture_port_range():
    # Older checkouts on another self-hosted runner do not honor our port
    # leases. Avoid their dynamic range, as well as both native ephemeral
    # ranges, without changing the user's host sysctl settings.
    keys = ("first", "last", "hifirst", "hilast")
    values = subprocess.check_output(
        ["/usr/sbin/sysctl", "-n", *(f"net.inet.ip.portrange.{key}" for key in keys)],
        text=True, timeout=5,
    ).split()
    first, last, high_first, high_last = map(int, values)
    if not all(1 <= port <= 65535 for port in (first, last, high_first, high_last)):
        raise RuntimeError("Invalid macOS ephemeral port range")
    blocked = sorted(((20000, 29999), tuple(sorted((first, last))),
                      tuple(sorted((high_first, high_last)))))
    available = []
    cursor = 1024
    for start, end in blocked:
        if cursor < start:
            available.append(range(cursor, start))
        cursor = max(cursor, end + 1)
    if cursor <= 65535:
        available.append(range(cursor, 65536))
    if not available:
        raise RuntimeError("No macOS E2E listener ports outside ephemeral and legacy ranges")
    # Prefer the same dedicated region on default macOS hosts, then choose
    # the largest remaining range on hosts with custom ephemeral settings.
    return max(available, key=len)


def windows_fixture_port_range():
    # Windows can configure different dynamic ranges for IPv4/IPv6 and
    # TCP/UDP. Do not parse locale-specific labels or change host settings.
    blocked = []
    netsh = "netsh.exe"
    if os.name == "nt":
        # Do not resolve a similarly named executable in the fixture checkout.
        root = Path(os.environ["SystemRoot"])
        if not root.is_absolute():
            raise RuntimeError("Invalid Windows system root")
        netsh = str(root / "System32" / netsh)
    for family in ("ipv4", "ipv6"):
        for protocol in ("tcp", "udp"):
            output = subprocess.check_output(
                [netsh, "interface", family, "show", "dynamicport", protocol],
                text=True, errors="replace", timeout=10,
            )
            numbers = re.findall(r"(?m)[:：]\s*([0-9]+)[ \t]*\r?$", output)
            if len(numbers) != 2:
                raise RuntimeError("Cannot read Windows dynamic port range")
            first, count = map(int, numbers)
            if not 1 <= first <= 65535 or not 1 <= count <= 65536 - first:
                raise RuntimeError("Invalid Windows dynamic port range")
            blocked.append((first, first + count - 1))
    available = []
    cursor = 1024
    for start, end in sorted(blocked):
        if cursor < start:
            available.append(range(cursor, start))
        cursor = max(cursor, end + 1)
    if cursor <= 65535:
        available.append(range(cursor, 65536))
    if not available:
        raise RuntimeError("No Windows E2E listener ports outside dynamic ranges")
    return max(available, key=len)


@lru_cache(maxsize=1)
def fixture_port_range():
    """Choose explicit listener ports outside the host's ephemeral range."""
    if sys.platform == "darwin":
        return macos_fixture_port_range()
    if sys.platform == "win32":
        return windows_fixture_port_range()
    # Linux normally allocates ephemeral ports from 32768. Respect a
    # customized Linux range without changing host sysctls.
    try:
        first, last = map(int, Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split())
    except (OSError, ValueError):
        return range(20000, 30000)
    if last < 20000 or first >= 30000:
        return range(20000, 30000)
    below = range(1024, first)
    above = range(last + 1, 65536)
    return max((below, above), key=len)


def reserve_port(stack, host, family, kind, port=0):
    if port:
        probe = stack.enter_context(socket.socket(family, kind))
        probe.bind((host, port))
        return port

    # A bind to port 0 only proves availability until the probe closes.
    # The OS can then assign that ephemeral port to an unrelated outbound
    # connection before a daemon starts (or restarts). Use explicit ports,
    # check both TCP and UDP (some peers use uTP/DHT on the same port), and
    # never assign a dynamic port twice across parallel workers.
    candidates = fixture_port_range()
    for candidate in random.sample(candidates, min(100, len(candidates))):
        with ExitStack() as probes, ExitStack() as lease:
            # The socket probes close before daemon startup. Another E2E
            # invocation must not allocate that number in the gap, including
            # while a daemon is stopped and will restart on its original port.
            if case_port_leases is not None and not acquire_port_lease(lease, candidate):
                continue
            try:
                for protocol in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                    probe = probes.enter_context(socket.socket(family, protocol))
                    if sys.platform == "win32":
                        probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                    probe.bind((host, candidate))
            except OSError as exc:
                # Windows excluded/reserved ports can reject ordinary binds
                # with WSAEACCES. Treat only this candidate as unavailable.
                if exc.errno != errno.EADDRINUSE and not (
                    sys.platform == "win32" and getattr(exc, "winerror", None) == 10013
                ):
                    raise
                continue
            if worker_ports is not None:
                with worker_ports.get_lock():
                    if worker_ports[candidate]:
                        continue
                    worker_ports[candidate] = 1
            stack.enter_context(probes.pop_all())
            if case_port_leases is not None:
                case_port_leases.enter_context(lease.pop_all())
            return candidate
    raise RuntimeError("Could not allocate a distinct E2E port")


class AdapterHTTPError(RuntimeError):
    """A status from a real management HTTP response (without its body)."""

    def __init__(self, role, method, path, status):
        self.status = status
        super().__init__(f"{role}: {method} {path}: HTTP {status}")


def mark_case_failed(endpoints):
    for endpoint in endpoints:
        # Optional diagnostics must not mask the original failure.
        with suppress(Exception):
            endpoint.mark_case_failed()


PEER_ACTIONS = frozenset({
    "create", "join", "connect", "ready", "rescan_read_only",
    "share_create", "share_join", "share_rescan", "share_remove", "share_ready", "share_link", "share_list",
    "device_identity", "master_create", "master_join", "job_send", "job_receive",
    "advanced_create", "advanced_join", "advanced_invite", "advanced_pending", "advanced_state",
    "advanced_set_member",
})


class PeerProxy:
    """Expose only the assisting capabilities, even for target-capable adapters."""

    __slots__ = ("__node", "spec")
    _surface = frozenset({
        "start", "stop", "close", "alive", "ready", "after_approval", "mark_case_failed",
        "role", "root", "share", "peer_port", "log", "config", "add", "connect", "rescan_read_only",
    })

    def __init__(self, node, spec):
        self.__node = node
        self.spec = spec

    def __getattr__(self, name):
        if name in self._surface:
            return getattr(self.__node, name)
        raise AttributeError(f"Peer interface does not expose {name}")

    def control(self, action, /, **fields):
        if action not in PEER_ACTIONS:
            raise ValueError(f"Not an assisting peer action: {action}")
        return self.__node.control(action, **fields)


@dataclass(frozen=True)
class PeerSpec:
    adapter: type
    options: dict

    def _make(self, *args, **kwargs):
        return self.adapter(*args, options=deepcopy(self.options), **kwargs)

    def make(self, *args, **kwargs):
        return PeerProxy(self._make(*args, **kwargs), self)


@dataclass(frozen=True)
class AdapterSpec(PeerSpec):
    """Target factory. PeerSpec intentionally has no CLI entry point."""

    def make(self, *args, **kwargs):
        node = self._make(*args, **kwargs)
        node.spec = self
        return node

    def cli(self, *args):
        return self.adapter.cli_command(deepcopy(self.options), *args)


def allocate_lan_port(*specs, host=LOOPBACK):
    """Agree on an available UDP port before starting either endpoint."""
    fixed = {port for spec in specs
             if (port := getattr(spec.adapter, "required_lan_port", None)) is not None}
    if len(fixed) > 1:
        raise ValueError("Adapters require different LAN discovery ports")
    port = next(iter(fixed), 0)
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with ExitStack() as stack:
        try:
            return reserve_port(stack, host, family, socket.SOCK_DGRAM, port)
        except OSError as exc:
            raise RuntimeError(f"LAN discovery UDP port unavailable: {host}:{port}") from exc



def cli_invocation(spec, *args):
    return spec.cli(*args)


class PeerAdapter:
    """Lifecycle, observations and semantic actions needed by an assisting client."""

    required_lan_port = None

    def __init__(self, role, root, peer_port, http_port, *,
                 options=None, api_key=None, config=None, serve_args=(), listen_host=LOOPBACK,
                 share_basename="share"):
        if (not isinstance(share_basename, str)
                or not re.fullmatch(r"[^\W\d_][\w &-]{0,63}", share_basename)
                or share_basename.endswith(" ")
                or share_basename.lower() in {"state", "baseline", "share-data"}
                or share_basename.lower().startswith("reference")):
            raise ValueError("Expected an isolated fixture share basename")
        self.options = dict(options or {})
        self.role = role
        self.root = Path(root).resolve()
        self.peer_port = peer_port
        self._http_port = http_port
        self.share = self.root / share_basename
        self._state = self.root / "state"
        self.log = self.root / "daemon.log"
        self.process = None
        self._api_key = api_key
        self.config = dict(config or {})
        self._serve_args = tuple(serve_args)
        self.listen_host = listen_host
        self.share.mkdir(parents=True, exist_ok=True)
        self._state.mkdir(exist_ok=True)

    def start(self, timeout):
        raise NotImplementedError("This adapter does not implement daemon startup")

    def alive(self):
        if self.process is None or self.process.poll() is not None:
            raise RuntimeError(f"{self.role} is not running")

    def stop(self):
        if self.process is not None and self.process.poll() is None:
            progress(f"STOP node {self.role} pid={self.process.pid}")
            forced = stop_endpoint(
                self.process, on_forced=lambda: progress(f"KILL node {self.role} after 8s"),
            )
            progress(f"STOPPED node {self.role} status={self.process.returncode}")
            if sys.platform == "win32" and (forced or self.process.returncode != 0):
                raise RuntimeError(f"{self.role} did not shut down gracefully on Windows")

    @classmethod
    def suite_context(cls, options):
        """Optional suite-scoped resources, entered once per class and options."""
        return nullcontext()

    def control(self, action, /, **fields):
        raise NotImplementedError(f"Adapter does not support {action}")

    def mark_case_failed(self):
        """Optional marker to retain local diagnostics during the next cleanup."""

    def ready(self):
        self.alive()
        return self.control("ready")

    def add(self, share_format, key=None):
        if key is None:
            return self.control("create", share_format=share_format)
        return self.control("join", share_format=share_format, key=key)

    def after_approval(self, timeout):
        """Optional member recovery before the common approval assertions."""

    def rescan_read_only(self, folder_id):
        self.control("rescan_read_only", id=folder_id)

    def connect(self, folder_id, other):
        self.control("connect", id=folder_id, peer_host=LOOPBACK, remote_port=other.peer_port)

class TargetAdapter(PeerAdapter):
    """Native management, storage and CLI of the implementation under test."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http_port = self._http_port
        self.api_key = self._api_key
        self.serve_args = self._serve_args
        self.http_password = secrets.token_urlsafe(24) if self.api_key is not None else None

    @property
    def state(self):
        """Internal storage path for adapters that expose an on-disk contract."""
        return self._state

    def start(self, timeout):
        progress(f"START node {self.role}")
        command = self.launch_command()
        with self.log.open("ab") as log:
            start_log = log.tell()
            self.process = start_endpoint(command, cwd=self.root, stdout=log, stderr=log,
                                          stdin=subprocess.DEVNULL)
        try:
            wait_for(f"{self.role} readiness", timeout, self.ready)
        except RuntimeError as error:
            if self.process.poll() is None:
                raise
            # Share only a bounded, recognized reason, not raw application
            # logs that can contain credentials or private adapter details.
            with self.log.open("rb") as log:
                end = log.seek(0, 2)
                log.seek(max(start_log, end - 8192))
                tail = log.read(8192).lower()
            if b"address already in use" in tail:
                detail = "loopback address already in use"
            elif b"permission denied" in tail:
                detail = "permission denied"
            elif b"missing peer id" in tail:
                detail = "missing persisted device ID"
            else:
                detail = "startup reason not recognized"
            raise RuntimeError(
                f"{error}; startup with sync port {self.peer_port}, management port {self.http_port}: {detail}"
            ) from None

    def launch_command(self):
        raise NotImplementedError("This adapter does not expose daemon launch arguments")

    @classmethod
    def cli_command(cls, options, *args):
        raise NotImplementedError("This adapter does not expose this CLI")

    def http(self, method, path, payload=None):
        response = self.control("http", method=method, path=path, payload=payload)
        if isinstance(response, dict):
            if "data" in response and "http_error" not in response:
                return response["data"]
            status = response.get("http_error")
            if "data" not in response and type(status) is int and 400 <= status <= 599:
                raise AdapterHTTPError(self.role, method, path, status)
        raise RuntimeError(f"{self.role}: adapter http did not return a valid response envelope")
