# SPDX-License-Identifier: MPL-2.0

"""Run and manage a persistent standard-share node."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext, suppress
from dataclasses import asdict, replace
from ipaddress import IPv4Address, IPv6Address, ip_address
import json
import base64
import ssl
import logging
import os
import sys
from pathlib import Path
import re
import secrets
import shutil
import socket
import socketserver
from threading import BoundedSemaphore, Event, RLock, Thread
import time
from time import localtime

from cryptography.exceptions import InvalidSignature

from .advanced import AdvancedKey
from .advanced_service import AdvancedShares
from .archive import DEFAULT_TTL, DAY_NS, retention_days
from .bandwidth import RateLimiter, TransferInterrupted
from .codec import decode, uint
from .dht import (
    DEFAULT_REFRESH_INTERVAL as DHT_REFRESH_INTERVAL,
    DhtNode, canonical_ip, dht_info_hash, expand_bootstrap_nodes, is_usable_peer_addr,
)
from .filesystem import destination, open_directory
from .diagnostics import Diagnostics
from .ignore import IgnoreRules
from .index import DIRECT_ROUTE_RECENT_SECONDS, Folder, disk_stamp
from .jobs import (
    DEFAULT_SHARE_FILE_TTL, JOB_STATE_ERROR, JOB_STATE_EXPIRED, JOB_STATE_FINISHED,
    JOB_STATE_SEEDING, JOB_STATE_VERSION, JOB_STATE_WAITING_COMMIT, JOB_STATE_WORKING,
    JOB_TYPE_MASTER_SHARE_FILES, JOB_TYPE_SLAVE_SHARE_FILES, MAX_SHARE_FILE_TTL,
    DeliveryError, TransferJobRecord, deliver_received_files, encode_job_link, is_job_folder_id,
    job_folder_id, job_id_from_folder_id, parse_job_link as parse_transfer_link, validate_job_registrations,
    source_files_modified, stage_source_paths, verify_downloaded_file,
)
from .lan import (
    MODE_BOTH, PORT as LAN_PORT, discover, local_ipv4_addresses, local_ipv6_addresses,
    network_snapshot, resolve_bind_interface, resolve_bind_interface6, validate_bind_interface,
)
from .native_master_records import (
    NativeFolderRecord, NativeDeviceFolderRecord, native_folder_id,
    read_native_inventory, publish_native_record, remove_native_record,
)
from .master import (
    MASTER_FOLDER_ID, build_device_info, build_folder_advertisement,
    generate_identity, local_folder_label, peer_id_base32, peer_id_from_base32,
    read_bencode_file, read_master_directory, write_bencode_atomic,
)
from .nat import DEFAULT_LEASE_DURATION, NATPMP_PORT, PortMapper, SSDP_MULTICAST
from .peer import accept_peer, sync_peer, sync_peer_connection
from .shutdown import install_handlers, wait_for_stop
from .protocol import (
    DEFAULT_COMPRESS_DELAY_SIZE, DEFAULT_COMPRESS_DELAY_TIME,
    LocalPeerError, SocketWire, StandardKey,
)
from .relay import RelayPool
from .schedule import effective_policy, rate, schedule_rules
from .share_links import encode_folder_link, normalize_link_url
from .store import FolderConfig, FileRecord, Store
from .socket_binding import bind_tcp_server, bind_peer_udp, dht_uses_peer_socket
from .tracker import (
    DEFAULT_CONFIG_REFRESH, DEFAULT_REFRESH_INTERVAL, TrackerClient,
    format_host_port, normalize_endpoints, parse_host_port, serialize_endpoints,
)
from .tree import is_sync_path
from .utp import UtpEndpoint
from .volume import windows_component_error
from .watch import create_directory_watcher


log = logging.getLogger(__name__)
DEFAULT_RESCAN_INTERVAL = 600.0
MAX_SYNC_INTERVAL = 3.0
OBSERVATION_TTL = 600
SELF_DIAL_TTL = 3600
MAX_SELF_ENDPOINTS = 256


class ManagementError(ValueError):
    def __init__(self, message, *, status=400, code=None):
        super().__init__(message)
        self.status = status
        self.code = code


def validate_default_sync_level(level):
    level = int(level)
    if level not in (0, 1, 2):
        raise ValueError("defaultsynclevel must be 0 (disconnected), 1 (selective), or 2 (synced)")
    return level


def validate_share_file_ttl(ttl):
    ttl = int(ttl)
    if ttl < 0 or ttl > MAX_SHARE_FILE_TTL:
        raise ValueError(f"share_file_ttl must be between 0 and {MAX_SHARE_FILE_TTL} seconds")
    return ttl


def endpoint(value, *, allow_zero=False):
    text = value.strip()
    if text.startswith("["):
        host, separator, raw = text[1:].partition("]:")
        if not separator or not host or not raw.isascii() or not raw.isdecimal():
            raise ValueError("Expected an IPv4 address, [IPv6], or hostname and a port")
        try:
            IPv6Address(host.split("%", 1)[0])
        except ValueError:
            raise ValueError("Expected a valid IPv6 address in brackets") from None
    else:
        host, separator, raw = text.rpartition(":")
        if not separator or not re.fullmatch(r"[a-zA-Z0-9._-]{1,253}", host) or not raw.isascii() or not raw.isdecimal():
            raise ValueError("Expected an IPv4 address, [IPv6], or hostname and a port")
    port = int(raw)
    if not int(not allow_zero) <= port <= 65535:
        raise ValueError("Port is out of range")
    return host, port


def host_list(hosts):
    if isinstance(hosts, str):
        hosts = hosts.split(",") if hosts else []
    return tuple(dict.fromkeys(format_host_port(address, port) for address, port in map(endpoint, hosts)))


def require_standard_tls_psk():
    if not getattr(ssl, "HAS_PSK", False):
        raise ValueError(
            "Rustle Sync daemon requires Python 3.13+ built with PSK-enabled OpenSSL "
            "(ssl.HAS_PSK must be True); install a PSK-capable Python build"
        )


class PeerHandler(socketserver.BaseRequestHandler):
    def handle(self):
        node = self.server.node
        options = {"max_time_diff": node.sync_max_time_diff,
                   "on_authenticated": node._on_incoming_authenticated, "on_closed": node._on_incoming_closed,
                   **node._tunnel_compression_kwargs()}
        try:
            with node.track_socket(self.request, timeout=30) as wire:
                # Peek only the record type; the TLS implementation consumes the entire ClientHello.
                self.request.settimeout(30)
                first = self.request.recv(1, socket.MSG_PEEK)
                if first == b"\x16":
                    self.accept_standard_tls(node, options)
                    return
                prefix = wire.read(4)
                if prefix == b"RESS":
                    wire.prefix = prefix
                    accept_peer(wire, node.get_share, node.peer_id, node.name.encode(),
                                invitations=node.advanced, **options)
                    return
                if prefix == b"\x13Bit":
                    return
                if uint(prefix) != 44:
                    raise ValueError("Invalid advanced TLS opening length")
                hello = decode(wire.read(44))
                folder = node.get_share(hello[b"share"]) if isinstance(hello, dict) else None
                if folder is None or not isinstance(folder.key, AdvancedKey):
                    raise ValueError("Unknown advanced share")
            with folder.key.wrap_tls(self.request, server_side=True) as connection:
                with node.track_socket(connection, timeout=30) as wire:
                    accept_peer(wire, node.get_share, node.peer_id, node.name.encode(),
                                secure_share=folder.key.share,
                                reject_revoked=folder.key.revoked or not folder.key.active(folder.key.user),
                                **options)
        except (EOFError, OSError, ValueError, KeyError, TypeError, OverflowError, InvalidSignature) as error:
            log.debug("Closed incoming peer connection: %s", error)


    def accept_standard_tls(self, node, options):
        # TLS-PSK is an independent A/B transport, never an advanced invitation.
        require_standard_tls_psk()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers("DHE-PSK-AES128-GCM-SHA256:DHE-PSK-AES256-GCM-SHA384")
        context.load_dh_params(str(Path(__file__).with_name("ffdhe2048.pem")))
        context.options |= ssl.OP_NO_TICKET | ssl.OP_NO_RENEGOTIATION
        selected = None

        def lookup(identity):
            nonlocal selected
            selected = None
            if not isinstance(identity, str) or len(identity) != 32:
                return b""
            try:
                share = base64.b32decode(identity)
            except (ValueError, TypeError):
                return b""
            if base64.b32encode(share).decode("ascii") != identity:
                return b""
            folder = node.get_share(share)
            if (folder is None or folder.config.service or not isinstance(folder.key, StandardKey)
                    or folder.key.kind not in ("A", "B")):
                return b""
            selected = folder
            return folder.key.password

        context.set_psk_server_callback(lookup)
        with context.wrap_socket(self.request, server_side=True, do_handshake_on_connect=False) as connection:
            with node.track_socket(connection, timeout=30) as wire:
                connection.settimeout(30)
                connection.do_handshake()
                if selected is None or node.get_share(selected.key.share) is not selected:
                    raise ValueError("Standard TLS-PSK share unavailable")
                def authenticated_folder(share):
                    return selected if share == selected.key.share and node.get_share(share) is selected else None
                accept_peer(wire, authenticated_folder, node.peer_id, node.name.encode(),
                            secure_share=selected.key.share, **options)


class PeerServer(socketserver.ThreadingTCPServer):
    daemon_threads = False
    allow_reuse_address = True

    def __init__(self, address, node, *, dual_wildcard=True):
        self.node = node
        self.dual_wildcard = dual_wildcard
        self._incoming = BoundedSemaphore(64)
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        super().__init__(address, PeerHandler)

    def server_bind(self):
        bind_tcp_server(self, dual_wildcard=self.dual_wildcard)

    def process_request(self, request, address):
        if self._incoming.acquire(blocking=False):
            try:
                super().process_request(request, address)
            except Exception:
                self._incoming.release()
                raise
        else:
            self.shutdown_request(request)

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self._incoming.release()


def _parse_protocols(value, default):
    if value is None:
        return default
    if isinstance(value, str):
        items = [part.strip().lower() for part in value.replace(",", ";").split(";") if part.strip()]
    elif isinstance(value, (list, tuple)):
        items = [str(part).strip().lower() for part in value if str(part).strip()]
    else:
        raise ValueError("Protocol list must be a semicolon-separated string or list")
    return tuple(dict.fromkeys(items))


class Node:
    def __init__(self, store, config, *, network_snapshot_provider=None, utp_socket=None):
        require_standard_tls_psk()
        self.store = store
        self.config = config
        mode = config.get("posix_fs_acl_mode", 0)
        if type(mode) is not int or mode not in (0, 1, 2):
            raise ValueError("posix_fs_acl_mode must be an integer from 0 to 2")
        self.posix_fs_acl_mode = mode
        self.link_url = normalize_link_url(config.get("link_url", config.get("link_domain")))
        self.lock = RLock()
        self.stopping = Event()
        self.changed = Event()
        self.lan_wakeup = Event()
        self.lan_reload = Event()
        self.sockets = {}
        self._active_incoming = {}
        self.network_reloads = 0
        self._network_snapshot_provider = network_snapshot_provider
        self.peer_id = store.peer_id()
        self.name = store.setting("device_name", config.get("device_name", socket.gethostname()))
        self.manual_paused = store.setting("paused", False)
        self.paused = self.manual_paused
        self.schedule_paused = False
        self.download = RateLimiter()
        self.upload = RateLimiter()
        saved_rates = store.setting("transfer_rates", {})
        self.rates = {field: rate(saved_rates.get(field, config.get(setting, 0))) or -1
                      for field, setting in (("dlrate", "download_limit"), ("ulrate", "upload_limit"))}
        schedule = store.setting("weekly_schedule", {"enabled": False, "rules": []})
        self.schedule_enabled = schedule["enabled"]
        self.rules = schedule_rules(schedule["rules"])
        self.default_path = store.setting("folders_storage_path", config.get("folders_storage_path", str(Path.cwd())))
        self.files_default_path = store.setting(
            "files_default_path", config.get("files_default_path", self.default_path),
        )
        self.files_default_show_always = bool(store.setting("files_default_show_always", True))
        self.share_file_ttl = int(store.setting("share_file_ttl", config.get("share_file_ttl", DEFAULT_SHARE_FILE_TTL)))
        if self.share_file_ttl < 0 or self.share_file_ttl > MAX_SHARE_FILE_TTL:
            raise ValueError(f"share_file_ttl must be between 0 and {MAX_SHARE_FILE_TTL} seconds")
        self.transfer_job_verify_downloaded_files = bool(config.get("transfer_job_verify_downloaded_files", True))
        self.sync_trash_ttl = retention_days(store.setting("sync_trash_ttl", config.get("sync_trash_ttl", DEFAULT_TTL)))
        self.archive_job = None
        self.next_archive_cleanup = 0
        self.interval = float(config.get("folder_rescan_interval", DEFAULT_RESCAN_INTERVAL))
        if not 0.1 <= self.interval <= 86400:
            raise ValueError("folder_rescan_interval must be between 0.1 and 86400 seconds")
        self.sync_interval = min(MAX_SYNC_INTERVAL, self.interval)
        use_watcher = config.get("enable_file_system_notifications", True)
        if not isinstance(use_watcher, bool):
            raise ValueError("enable_file_system_notifications must be a boolean")
        self.ignore_symlinks = config.get("ignore_symlinks", False)
        if not isinstance(self.ignore_symlinks, bool):
            raise ValueError("ignore_symlinks must be a boolean")
        self.sync_extended_attributes = config.get("sync_extended_attributes", True)
        if not isinstance(self.sync_extended_attributes, bool):
            raise ValueError("sync_extended_attributes must be a boolean")
        folder_defaults = config.get("folder_defaults", {})
        if not isinstance(folder_defaults, dict):
            raise ValueError("folder_defaults must be a JSON object")
        self.lan_discovery_mode = config.get(
            "lan_discovery_mode", folder_defaults.get("lan_discovery_mode", MODE_BOTH),
        )
        if type(self.lan_discovery_mode) is not int or not 0 <= self.lan_discovery_mode <= 3:
            raise ValueError("lan_discovery_mode must be an integer from 0 to 3")
        self.lan_port = config.get("lan_port", LAN_PORT)
        if type(self.lan_port) is not int or not 1 <= self.lan_port <= 65535:
            raise ValueError("lan_port must be a UDP port from 1 to 65535")
        self.bind_interface = config.get("bind_interface")
        if self.bind_interface is not None:
            if not isinstance(self.bind_interface, str) or not self.bind_interface.strip():
                raise ValueError("bind_interface must be a non-empty string")
            self.bind_interface = self.bind_interface.strip()
            validate_bind_interface(self.bind_interface)
        self.max_parallel_peers = config.get("max_parallel_peers", 10)
        if type(self.max_parallel_peers) is not int or not 1 <= self.max_parallel_peers <= 16:
            raise ValueError("max_parallel_peers must be an integer from 1 to 16")
        self.sync_max_time_diff = config.get("sync_max_time_diff", 0)
        if type(self.sync_max_time_diff) is not int or self.sync_max_time_diff < 0:
            raise ValueError("sync_max_time_diff must be a nonnegative integer")
        self.default_use_tracker = bool(folder_defaults.get("use_tracker", False))
        self.default_use_relay = bool(folder_defaults.get("use_relay", False))
        self.default_use_dht = bool(folder_defaults.get("use_dht", config.get("use_dht", False)))
        self.enable_dht = bool(config.get("enable_dht", True))
        raw_dht_port = config.get("dht_port")
        if raw_dht_port is not None:
            if type(raw_dht_port) is not int or not 0 <= raw_dht_port <= 65535:
                raise ValueError("dht_port must be a UDP port from 0 to 65535")
        self._configured_dht_port = raw_dht_port
        refresh = config.get("dht_refresh_interval")
        if refresh is None:
            refresh = DHT_REFRESH_INTERVAL
        if type(refresh) not in (int, float) or not 0.1 <= refresh <= 86400:
            raise ValueError("dht_refresh_interval must be between 0.1 and 86400 seconds")
        self.dht_refresh_interval = float(refresh)
        self.dht_query_timeout = float(config.get("dht_query_timeout", 2.0))
        if self.dht_query_timeout <= 0:
            raise ValueError("dht_query_timeout must be positive")
        self.tracker_mode = config.get("tracker_mode", "ha")
        if self.tracker_mode not in ("lb", "ha"):
            raise ValueError("tracker_mode must be 'lb' or 'ha'")
        self.tunnel_protocols = _parse_protocols(config.get("tunnel_protocols"), ("tcp", "utp", "relay"))
        self.tracker_protocols = _parse_protocols(config.get("tracker_protocols"), ("utp", "tcp"))
        self.tunnel_compress_stream = bool(config.get("tunnel_compress_stream", False))
        self.tunnel_compress_delay_size = int(config.get("tunnel_compress_delay_size", DEFAULT_COMPRESS_DELAY_SIZE))
        if self.tunnel_compress_delay_size < 1:
            raise ValueError("tunnel_compress_delay_size must be positive")
        self.tunnel_compress_delay_time = int(config.get("tunnel_compress_delay_time", DEFAULT_COMPRESS_DELAY_TIME))
        if self.tunnel_compress_delay_time < 0:
            raise ValueError("tunnel_compress_delay_time must be nonnegative")
        self.compression_stats = {
            "tx_frames": 0,
            "rx_frames": 0,
            "tx_raw_bytes": 0,
            "tx_wire_bytes": 0,
        }
        self.enable_utp = bool(config.get("enable_utp", True)) and (
            "utp" in self.tunnel_protocols or "utp" in self.tracker_protocols
        )
        self.sync_conf_url = config.get("sync_conf_url", config.get("config_url"))
        if self.sync_conf_url is not None and (not isinstance(self.sync_conf_url, str) or not self.sync_conf_url.strip()):
            raise ValueError("sync_conf_url must be a non-empty string")
        self.config_refresh_interval = float(config.get("config_refresh_interval", DEFAULT_CONFIG_REFRESH))
        if self.config_refresh_interval < 0:
            raise ValueError("config_refresh_interval must be nonnegative")
        self.tracker_refresh_interval = float(config.get("tracker_refresh_interval", DEFAULT_REFRESH_INTERVAL))
        if self.tracker_refresh_interval <= 0:
            raise ValueError("tracker_refresh_interval must be positive")
        self.relay_fallback_delay = float(config.get("relay_fallback_delay", 5.0))
        if self.relay_fallback_delay < 0:
            raise ValueError("relay_fallback_delay must be nonnegative")
        self.direct_upgrade_interval = float(config.get("direct_upgrade_interval", 10.0))
        if self.direct_upgrade_interval < 0:
            raise ValueError("direct_upgrade_interval must be nonnegative")
        self.use_upnp = bool(config.get("use_upnp", False))
        self.external_port = int(config.get("external_port", 0))
        if not 0 <= self.external_port <= 65535:
            raise ValueError("external_port must be a TCP port from 0 to 65535")
        self.upnp_lease_duration = int(config.get("upnp_lease_duration", DEFAULT_LEASE_DURATION))
        if self.upnp_lease_duration <= 0:
            raise ValueError("upnp_lease_duration must be positive")
        self.network_check_interval = float(config.get("network_check_interval", 5.0))
        if self.network_check_interval < 0:
            raise ValueError("network_check_interval must be nonnegative")
        self._network_snapshot = self._read_network_snapshot()
        self._next_network_check = (
            time.monotonic() + self.network_check_interval if self.network_check_interval > 0 else 0.0
        )
        folder_config = config.get("folder_config", {})
        if not isinstance(folder_config, dict):
            raise ValueError("folder_config must be a JSON object")
        trackers = normalize_endpoints(config.get("trackers", folder_config.get("trackers", ())))
        relays = normalize_endpoints(config.get("relays", folder_config.get("relays", ())))
        dht_conf_nodes = normalize_endpoints(folder_config.get("dht_nodes", ()))
        if self.sync_conf_url:
            cached_conf = self._load_sync_conf_cache(self.sync_conf_url)
            if not trackers and cached_conf.get("trackers"):
                trackers = cached_conf["trackers"]
            if not relays and cached_conf.get("relays"):
                relays = cached_conf["relays"]
            if not dht_conf_nodes and cached_conf.get("dht_nodes"):
                dht_conf_nodes = cached_conf["dht_nodes"]
            if "config_refresh_interval" not in config and cached_conf.get("refresh", 0) > 0:
                self.config_refresh_interval = float(cached_conf["refresh"])
        self._sync_conf_trackers = trackers
        self._sync_conf_relays = relays
        self._sync_conf_dht_nodes = dht_conf_nodes
        raw_dht_bootstrap = list(config.get("dht_bootstrap_nodes", ()))
        raw_dht_bootstrap.extend(target for ep in dht_conf_nodes for target in ep.targets())
        self._dht_bootstrap_nodes = expand_bootstrap_nodes(raw_dht_bootstrap)
        self.dht_node_id = bytes.fromhex(store.setting("dht_node_id", secrets.token_hex(20)))
        self.folders = {}
        self.advanced = AdvancedShares(self)
        self.master_folder = None
        self.transfer_jobs = {}
        self.job_folders = {}
        self.default_sync_level = int(store.setting("default_sync_level", 0))
        if self.default_sync_level not in (0, 1, 2):
            self.default_sync_level = 0
        # Validate the entire job and service registration set before opening
        # folders or doing startup writes/cleanup.
        for raw_job in store.jobs():
            rec = TransferJobRecord.from_disk(raw_job, store.directory)
            self.transfer_jobs[rec.id] = rec
        configs = {config.id: config for config in store.folders()}
        validate_job_registrations(self.transfer_jobs, configs)
        stale_job_folders = []
        for folder_cfg in configs.values():
            if not folder_cfg.key:
                folder_obj = self.advanced.load(folder_cfg)
                if folder_obj is not None:
                    self.folders[folder_cfg.id] = folder_obj
                continue
            folder_obj = Folder(
                folder_cfg, store, self.peer_id,
                posix_fs_acl_mode=self.posix_fs_acl_mode,
                ignore_symlinks=self.ignore_symlinks,
                sync_extended_attributes=self.sync_extended_attributes,
            )
            if folder_cfg.service and folder_cfg.id == MASTER_FOLDER_ID:
                self.master_folder = folder_obj
            elif folder_cfg.service and is_job_folder_id(folder_cfg.id):
                jid = job_id_from_folder_id(folder_cfg.id)
                if jid in self.transfer_jobs and self.transfer_jobs[jid].state in (JOB_STATE_WORKING, JOB_STATE_SEEDING):
                    self.job_folders[jid] = folder_obj
                else:
                    stale_job_folders.append(folder_cfg.id)
            else:
                self.folders[folder_cfg.id] = folder_obj
        # Do not mutate persisted state before validating the registered indexes.
        store.upgrade_folder_selections()
        store.set_setting("dht_node_id", self.dht_node_id.hex())
        for fid in stale_job_folders:
            store.remove_folder(fid)
        self.discoveries = {}
        self.discovery_peer_ids = {}
        self.tracker_peers = {}
        self.dht_peers = {}
        self._self_endpoints = {}
        self.next_scan = {}
        self.next_sync = {}
        self.jobs = {}
        self.directory_root = Path(config.get("directory_root", "/")).resolve()
        self.peer_server = None
        self.utp = None
        self.udp_port = 0
        self.dht = None
        self.dht_port = 0
        self.tracker = None
        self.relay_pool = None
        self.port_mapper = None
        self.threads = []
        self.diagnostics = Diagnostics(self)
        self.store.diagnostic_event = self.diagnostics.safe_record
        self._refresh_transfer_policy()
        removed = set()
        if self.master_folder is not None and self.master_folder.config.path:
            _, _, ads = read_master_directory(Path(self.master_folder.config.path))
            removed = self._removed_master_shares(ads)
            self._apply_master_removals(removed)
        for share in config.get("shared_folders", []):
            material = StandardKey(share["secret"])
            if material.share.hex() in removed:
                continue
            if not any(folder.key.share == material.share for folder in self.folders.values()):
                self.add_folder(share["dir"], material, hosts=share.get("known_hosts", []),
                                searchlan=share.get("search_lan", True),
                                searchdht=share.get("use_dht", share.get("search_dht", self.default_use_dht)),
                                usetracker=share.get("use_tracker", self.default_use_tracker),
                                relay=share.get("use_relay_server", self.default_use_relay),
                                override=share.get("overwrite_changes", material.is_ciphertext_only),
                                deletetotrash=share.get("use_sync_trash", True),
                                selective=share.get("selective_sync", False),
                                placeholders=share.get("enable_placeholders", False), force=True)
        if self.master_folder is None and (config.get("master_secret") or config.get("identity")):
            self.init_master_folder(
                secret=config.get("master_secret"),
                identity_name=config.get("identity"),
                hosts=config.get("master_hosts", ()),
                searchlan=config.get("master_search_lan", True),
                searchdht=config.get("master_use_dht", self.default_use_dht),
                usetracker=config.get("master_use_tracker", self.default_use_tracker),
                relay=config.get("master_use_relay", self.default_use_relay),
            )
        elif self.master_folder is not None:
            self._publish_local_master_records()
        listen_host = config.get("listening_address", "0.0.0.0")
        listen_port = int(config.get("listening_port", 0))
        enable_ipv6 = config.get("enable_ipv6", True)
        dual_wildcard = enable_ipv6 if os.name == "nt" else True
        if listen_host == "0.0.0.0" and enable_ipv6 and socket.has_ipv6:
            try:
                self.peer_server = PeerServer(("::", listen_port), self)
            except OSError:
                self.peer_server = PeerServer((listen_host, listen_port), self)
        else:
            self.peer_server = PeerServer((listen_host, listen_port), self, dual_wildcard=dual_wildcard)
        self.peer_port = self.peer_server.server_address[1]
        self.advertised_port = self.external_port or self.peer_port
        if self.enable_utp:
            utp_host = self.peer_server.server_address[0]
            try:
                self.utp = bind_peer_udp(
                    (utp_host, self.peer_port),
                    lambda address: UtpEndpoint(
                        address,
                        on_incoming=self.handle_utp_peer,
                        enable_ipv6=self.peer_server.address_family == socket.AF_INET6,
                        dual_wildcard=dual_wildcard,
                        udp_socket=utp_socket,
                    ),
                )
            except OSError as exc:
                log.warning("uTP UDP listener unavailable: %s", exc)
            if self.utp is not None:
                self.udp_port = self.utp.port
        if self.enable_dht:
            saved_dht_nodes = store.setting("dht_nodes", [])
            shared_udp = dht_uses_peer_socket(
                self.udp_port if self.utp is not None else None, self._configured_dht_port,
            )
            dht_kwargs = dict(
                node_id=self.dht_node_id,
                bootstrap_nodes=self._dht_bootstrap_nodes,
                shares_provider=self.dht_shares,
                on_peers=self.dht_discovered,
                on_external=self._observe_external,
                announce_port_provider=self._dht_announce_port,
                # BEP 5 implied_port advertises the source of the DHT datagram.
                implied_port=shared_udp and "utp" in self.tunnel_protocols and "tcp" not in self.tunnel_protocols,
                refresh_interval=self.dht_refresh_interval,
                query_timeout=self.dht_query_timeout,
                initial_nodes=saved_dht_nodes if isinstance(saved_dht_nodes, list) else (),
            )
            if shared_udp:
                self.dht = DhtNode(utp_endpoint=self.utp, **dht_kwargs)
            else:
                dht_host = self.peer_server.server_address[0]
                dht_bind_port = 0 if self._configured_dht_port is None else self._configured_dht_port
                try:
                    self.dht = DhtNode(bind_address=(dht_host, dht_bind_port), dual_wildcard=dual_wildcard, **dht_kwargs)
                except OSError as exc:
                    log.warning("DHT UDP listener unavailable: %s", exc)
            if self.dht is not None:
                self.dht_port = self.dht.port
        self.relay_pool = RelayPool(self.peer_id, relays, on_incoming=self.handle_relayed_peer)
        if trackers or self.sync_conf_url:
            self.tracker = TrackerClient(
                self.peer_id, self.advertised_port,
                shares_provider=self.tracker_shares,
                on_peers=self.tracker_discovered,
                trackers=trackers,
                mode=self.tracker_mode,
                sync_conf_url=self.sync_conf_url,
                config_refresh_interval=self.config_refresh_interval,
                on_config_update=self._on_sync_conf_update,
                refresh_interval=self.tracker_refresh_interval,
                local_addr_provider=self._local_tracker_addr,
                local_addrs_provider=self._local_tracker_addrs,
                udp_port=self.udp_port,
                utp_endpoint=self.utp if "utp" in self.tracker_protocols else None,
                protocols=self.tracker_protocols,
            )
        if self.use_upnp:
            ssdp_cfg = config.get("upnp_ssdp_address", SSDP_MULTICAST)
            ssdp_addr = endpoint(ssdp_cfg) if isinstance(ssdp_cfg, str) else tuple(ssdp_cfg)
            self.port_mapper = PortMapper(
                self.peer_port,
                external_port=self.external_port,
                lease_duration=self.upnp_lease_duration,
                local_ip_provider=self._local_nat_ipv4,
                on_mapping_change=self._on_nat_mapping_change,
                ssdp_addr=ssdp_addr,
                natpmp_gateway=config.get("natpmp_gateway"),
                natpmp_port=int(config.get("natpmp_port", NATPMP_PORT)),
                timeout=float(config.get("upnp_timeout", 2.0)),
            )
        self.workers = ThreadPoolExecutor(max_workers=4, thread_name_prefix="rustle-sync-sync")
        self.watcher = create_directory_watcher(use_watcher)

    def start(self):
        # Apply already-visible linked-folder tombstones before opening peer
        # sessions. This also resumes a pending native publication.
        self._reconcile_master_state()
        self.threads = [
            Thread(target=self.diagnostics.run, name="rustle-sync-diagnostics", daemon=True),
            Thread(target=self.peer_server.serve_forever, name="rustle-sync-peer", daemon=True),
            Thread(target=self.schedule, name="rustle-sync-scheduler", daemon=True),
        ]
        if self.config.get("lan_discovery", True):
            self.threads.append(Thread(target=discover, args=(self,), name="rustle-sync-lan", daemon=True))
        if self.tracker is not None:
            self.threads.append(Thread(target=self.tracker.run, name="rustle-sync-tracker", daemon=True))
        if self.dht is not None:
            self.dht.start()
        if self._has_relay_folder() and self.relay_pool.endpoints():
            self.relay_pool.register_all()
        if self.port_mapper is not None:
            self.port_mapper.start()
        if self.watcher is not None:
            self.threads.append(Thread(target=self.watcher.run, args=(self.stopping, self.files_changed),
                                       name="rustle-sync-files", daemon=True))
        for thread in self.threads:
            thread.start()

    def close(self):
        with self.advanced.approvals:
            self.stopping.set()
            self.advanced.approvals.notify_all()
        self.changed.set()
        if self.port_mapper is not None:
            self.port_mapper.close()
        if self.tracker is not None:
            self.tracker.stop()
        if self.dht is not None:
            with suppress(Exception):
                self.store.set_setting("dht_nodes", self.dht.routing.export_nodes())
            self.dht.stop()
        if self.relay_pool is not None:
            self.relay_pool.close()
        if self.threads:
            self.peer_server.shutdown()
        self.interrupt_peers()
        self.peer_server.server_close()
        for thread in self.threads:
            thread.join()
        self.workers.shutdown(wait=True, cancel_futures=True)
        if self.utp is not None:
            self.utp.close()
        if self.watcher is not None:
            self.watcher.close()

    @contextmanager
    def track_socket(self, connection, *, timeout=15):
        cancelled = Event()
        with self.lock:
            if self.stopping.is_set() or self.paused:
                raise TransferInterrupted("Synchronization is paused or stopping")
            self.sockets[connection] = cancelled
        try:
            yield SocketWire(connection, timeout, download=self.download, upload=self.upload, cancelled=cancelled)
        except (OSError, EOFError):
            if cancelled.is_set():
                raise TransferInterrupted("Peer transfer interrupted") from None
            raise
        finally:
            with self.lock:
                self.sockets.pop(connection)

    def interrupt_peers(self):
        with self.lock:
            for connection, cancelled in self.sockets.items():
                cancelled.set()
                with suppress(OSError):
                    connection.shutdown(socket.SHUT_RDWR)
            self.download.wake()
            self.upload.wake()

    def _all_folders(self):
        items = list(self.folders.values())
        if self.master_folder is not None:
            items.append(self.master_folder)
        items.extend(self.job_folders.values())
        return items

    def get_share(self, share):
        with self.lock:
            if self.paused:
                return None
            now_ts = time.time()
            for folder in self._all_folders():
                if not folder.config.path or folder.config.paused or folder.key.share != share:
                    continue
                if folder.config.service and is_job_folder_id(folder.config.id):
                    job = self.transfer_jobs.get(job_id_from_folder_id(folder.config.id))
                    if job is None or job.state not in (JOB_STATE_WORKING, JOB_STATE_SEEDING):
                        continue
                    if job.expiration > 0 and now_ts > job.expiration:
                        continue
                return folder
            return None

    def lan_shares(self):
        with self.lock:
            if self.paused:
                return []
            return [folder.key.share for folder in self._all_folders()
                    if folder.config.path and folder.config.searchlan and not folder.config.paused
                    and not getattr(folder.key, "revoked", False)] + self.advanced.discovery_shares(tracker=False)

    def tracker_shares(self):
        with self.lock:
            if self.paused:
                return []
            return [folder.key.share for folder in self._all_folders()
                    if folder.config.path and folder.config.usetracker and not folder.config.paused
                    and not getattr(folder.key, "revoked", False)] + self.advanced.discovery_shares(tracker=True)

    def dht_shares(self):
        with self.lock:
            if self.paused:
                return []
            return [folder.key.share for folder in self._all_folders()
                    if folder.config.path and folder.config.searchdht and not folder.config.paused]

    def _dht_announce_port(self):
        if "tcp" in self.tunnel_protocols:
            return self.advertised_port
        return self.udp_port if "utp" in self.tunnel_protocols else 0

    def _record_self_endpoint(self, address, *, external=False):
        if not is_usable_peer_addr(*address):
            return
        ip, port = address
        ip = str(canonical_ip(ip))
        with self.lock:
            expires = time.monotonic() + (OBSERVATION_TTL if external else SELF_DIAL_TTL)
            # A Tracker or DHT observation also identifies our advertised IP.
            # A rejected self dial only identifies the exact destination.
            ports = (port, self._dht_announce_port(), self.external_port) if external else (port,)
            for value in ports:
                if not value:
                    continue
                key = (ip, value)
                if key not in self._self_endpoints and len(self._self_endpoints) >= MAX_SELF_ENDPOINTS:
                    oldest = min(self._self_endpoints, key=self._self_endpoints.get)
                    del self._self_endpoints[oldest]
                self._self_endpoints[key] = max(self._self_endpoints.get(key, 0), expires)
                host = format_host_port(ip, value)
                for bucket in self.dht_peers.values():
                    bucket.pop(host, None)

    def _observe_external(self, address):
        self._record_self_endpoint(address, external=True)

    def _is_self_endpoint(self, address, now=None):
        if now is None:
            now = time.monotonic()
        host, port = parse_host_port(address)
        ip = canonical_ip(host)
        if self._self_endpoints.get((str(ip), port), 0) > now:
            return True
        mapping = self.port_mapper.mapping if self.port_mapper is not None else None
        mapped_ip = mapping is not None and mapping.external_ip == str(ip)
        if mapped_ip and port in (mapping.external_port, self.external_port, self._dht_announce_port()):
            return True
        utp_port = self.udp_port if "utp" in self.tunnel_protocols else 0
        if port not in (self.peer_port, self.external_port, utp_port):
            return False
        bound = canonical_ip(self.peer_server.server_address[0])
        if not bound.is_unspecified:
            return ip == bound
        return ip.is_loopback or any(item[0] == str(ip) for item in self._network_snapshot)

    def _dht_candidates(self, folder_id, now):
        # An external observation can arrive after the candidate was cached.
        peers = self.dht_peers.get(folder_id, {})
        for host, seen in list(peers.items()):
            if now - seen >= 1800 or self._is_self_endpoint(host, now):
                del peers[host]
        return peers

    def dht_discovered(self, info_hash, addresses):
        if not addresses:
            return
        with self.lock:
            if self.paused:
                return
            matching = [
                folder for folder in self._all_folders()
                if folder.config.path and folder.config.searchdht and not folder.config.paused
                and dht_info_hash(folder.key.share) == info_hash
            ]
            if not matching:
                return
            now = time.monotonic()
        for folder in matching:
            should_rescan = False
            reset_hosts = []
            with self.lock:
                peers = self._dht_candidates(folder.config.id, now)
                self.dht_peers[folder.config.id] = peers
                # The Tracker may identify a self endpoint between matching
                # the share and acquiring the lock to update its candidates.
                # Filter and insert in the same critical section.
                filtered = [addr for addr in dict.fromkeys(addresses)
                            if not self._is_self_endpoint(addr, now)]
                for addr in filtered:
                    prev = peers.get(addr, 0.0)
                    if len(peers) < 256 or addr in peers:
                        peers[addr] = now
                        if prev == 0.0:
                            reset_hosts.extend((addr, f"utp:{addr}"))
                            should_rescan = True
            # Repeated get_peers replies for the same live observation must
            # not cancel the connection failure backoff.
            if self._reset_host_backoff(folder, reset_hosts):
                should_rescan = True
            if self.utp is not None and "utp" in self.tunnel_protocols and "tcp" not in self.tunnel_protocols:
                for addr in filtered:
                    with self.lock:
                        if self._is_self_endpoint(addr):
                            continue
                    with suppress(ValueError):
                        u_host, u_port = parse_host_port(addr)
                        self.utp.punch(u_host, u_port)
            if should_rescan:
                self.rescan(folder.config.id)

    def _has_relay_folder(self):
        with self.lock:
            return any(
                folder.config.path and folder.config.relay and not folder.config.paused
                for folder in self._all_folders()
            )

    def _local_nat_ipv4(self):
        if self.bind_interface:
            with suppress(ValueError):
                ip = resolve_bind_interface(self.bind_interface)
                if ip:
                    return str(IPv4Address(ip))
        listen_ip = self.config.get("listening_address", "0.0.0.0")
        try:
            addr = ip_address(listen_ip)
            if addr.version == 4 and not addr.is_unspecified:
                return str(addr)
        except ValueError:
            pass
        return None

    def _on_nat_mapping_change(self, mapping):
        with self.lock:
            self.advertised_port = mapping.external_port if mapping is not None else (self.external_port or self.peer_port)
            adv_port = self.advertised_port
        if self.tracker is not None:
            self.tracker.listen_port = adv_port
            self.tracker.reload_network()
        if self.dht is not None:
            self.dht.reload_network()

    def _local_tracker_addr(self):
        port = self.advertised_port
        if self.bind_interface:
            with suppress(ValueError):
                ip = resolve_bind_interface(self.bind_interface)
                if ip:
                    return str(IPv4Address(ip)), port
            with suppress(ValueError):
                ip6 = resolve_bind_interface6(self.bind_interface)
                if ip6 is not None:
                    return ip6[0], port
        listen_ip = self.config.get("listening_address", "0.0.0.0")
        try:
            addr = ip_address(listen_ip.split("%", 1)[0])
            if not addr.is_unspecified:
                return str(addr), port
        except ValueError:
            pass
        return None

    def _local_tracker_addrs(self):
        extras = []
        mapping = self.port_mapper.mapping if self.port_mapper is not None else None
        if mapping is not None:
            extras.append((mapping.external_ip, mapping.external_port))
        if self._local_tracker_addr() is not None:
            return tuple(dict.fromkeys(extras))
        port = self.advertised_port
        addrs = [(ip, port) for ip in local_ipv4_addresses()]
        addrs.extend((ip6, port) for ip6 in local_ipv6_addresses())
        addrs.extend(extras)
        return tuple(dict.fromkeys(addrs))

    def _read_network_snapshot(self):
        try:
            if self._network_snapshot_provider is not None:
                return tuple(self._network_snapshot_provider())
            return network_snapshot(bind_interface=self.bind_interface)
        except Exception:
            log.debug("Could not inspect local network interfaces", exc_info=True)
            return ()

    def reload_network(self):
        """Reload LAN sockets, Tracker/Relay connections, and peer retry timers after a network change."""
        snapshot = self._read_network_snapshot()
        with self.lock:
            self._network_snapshot = snapshot
            self.network_reloads += 1
            folders = list(self.folders.values())
        for folder in folders:
            with folder.lock:
                folder.notify_sync()
                for peer in folder.peers.values():
                    peer.pop("retry_at", None)
                    peer.pop("failures", None)
                    peer.pop("direct_completed_at", None)
        self.lan_reload.set()
        self.lan_wakeup.set()
        if self.tracker is not None:
            self.tracker.reload_network()
        if self.dht is not None:
            self.dht.reload_network()
        if self.relay_pool is not None:
            self.relay_pool.reload_network(register=self._has_relay_folder())
        if self.port_mapper is not None:
            self.port_mapper.reload_network()
        self.rescan()
        log.info("Reloaded network discovery state (interfaces=%d)", len(snapshot))

    def _load_sync_conf_cache(self, url):
        cache = self.store.setting("sync_conf_cache", {})
        if not isinstance(cache, dict):
            return {}
        entry = cache.get(url)
        if not isinstance(entry, dict):
            return {}
        result = {}
        try:
            if "trackers" in entry:
                result["trackers"] = normalize_endpoints(entry["trackers"])
            if "relays" in entry:
                result["relays"] = normalize_endpoints(entry["relays"])
            if "dht_nodes" in entry:
                result["dht_nodes"] = normalize_endpoints(entry["dht_nodes"])
            if "refresh" in entry and isinstance(entry["refresh"], (int, float)) and entry["refresh"] > 0:
                result["refresh"] = int(entry["refresh"])
        except ValueError:
            return {}
        return result

    def _save_sync_conf_cache(self, url, trackers, relays, refresh=None, dht_nodes=()):
        with self.lock:
            cache = self.store.setting("sync_conf_cache", {})
            if not isinstance(cache, dict):
                cache = {}
            record = {
                "trackers": serialize_endpoints(trackers),
                "relays": serialize_endpoints(relays),
                "updated_at": int(time.time()),
            }
            if dht_nodes:
                record["dht_nodes"] = serialize_endpoints(dht_nodes)
            if refresh is not None and refresh > 0:
                record["refresh"] = int(refresh)
            cache = {**cache, url: record}
            self.store.set_setting("sync_conf_cache", cache)

    def _on_sync_conf_update(self, parsed):
        with self.lock:
            if "trackers" in parsed and parsed["trackers"]:
                self._sync_conf_trackers = parsed["trackers"]
            if "relays" in parsed and parsed["relays"]:
                self._sync_conf_relays = parsed["relays"]
            if "dht_nodes" in parsed and parsed["dht_nodes"]:
                self._sync_conf_dht_nodes = parsed["dht_nodes"]
            trackers = self._sync_conf_trackers
            relays = self._sync_conf_relays
            dht_nodes = self._sync_conf_dht_nodes
            refresh = parsed.get("refresh")
        if "relays" in parsed and self.relay_pool is not None:
            self.relay_pool.set_endpoints(relays, register=self._has_relay_folder())
        if "dht_nodes" in parsed and dht_nodes and self.dht is not None:
            targets = [target for ep in dht_nodes for target in ep.targets()]
            self.dht.add_bootstrap_nodes(targets)
        if self.sync_conf_url:
            self._save_sync_conf_cache(self.sync_conf_url, trackers, relays, refresh=refresh, dht_nodes=dht_nodes)
        self.rescan()

    def _close_tracked_sockets(self, sockets):
        for sock in sockets:
            with self.lock:
                cancelled = self.sockets.get(sock)
            if cancelled is not None:
                cancelled.set()
            with suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            with suppress(OSError):
                sock.close()

    def _on_incoming_authenticated(self, folder, pid_hex, transport, sock):
        key = (folder.config.id, pid_hex)
        to_close = []
        now = time.monotonic()
        is_direct = transport in ("tcp", "utp")
        with self.lock:
            entries = self._active_incoming.setdefault(key, [])
            if not is_direct:
                if any(kind in ("tcp", "utp") for kind, _ in entries):
                    return False
                entries.append((transport, sock))
            else:
                remaining = []
                for kind, existing in entries:
                    if kind == "relay":
                        to_close.append(existing)
                    else:
                        remaining.append((kind, existing))
                remaining.append((transport, sock))
                self._active_incoming[key] = remaining
                bucket = self.tracker_peers.get(folder.config.id, {})
                with suppress(ValueError):
                    pid_bytes = bytes.fromhex(pid_hex)
                    if pid_bytes in bucket:
                        bucket[pid_bytes]["direct_ok_at"] = now
        if is_direct:
            with folder.lock:
                folder.finish_contact(f"relay:{pid_hex}", False, folder.sync_revision, now)
                relay_entry = folder.peers.get(f"relay:{pid_hex}")
                if relay_entry and relay_entry.get("online"):
                    relay_entry["online"] = False
                    relay_entry["upgraded"] = True
                    relay_entry["lastseen"] = int(time.time())
            if to_close:
                self._close_tracked_sockets(to_close)
        return True

    def _on_incoming_closed(self, folder, pid_hex, transport, sock):
        key = (folder.config.id, pid_hex)
        now = time.monotonic()
        with self.lock:
            entries = self._active_incoming.get(key)
            if entries:
                remaining = [(kind, existing) for kind, existing in entries if existing is not sock]
                if remaining:
                    self._active_incoming[key] = remaining
                else:
                    self._active_incoming.pop(key, None)
            if transport in ("tcp", "utp"):
                bucket = self.tracker_peers.get(folder.config.id, {})
                with suppress(ValueError):
                    pid_bytes = bytes.fromhex(pid_hex)
                    if pid_bytes in bucket:
                        bucket[pid_bytes]["direct_ok_at"] = now

    def _retire_relayed_peer(self, folder, pid_hex, *, direct_host=None):
        """Close active relayed sessions for a peer once direct TCP succeeds."""
        key = (folder.config.id, pid_hex)
        to_close = []
        with self.lock:
            entries = self._active_incoming.get(key)
            if entries:
                remaining = []
                for kind, existing in entries:
                    if kind == "relay":
                        to_close.append(existing)
                    else:
                        remaining.append((kind, existing))
                if remaining:
                    self._active_incoming[key] = remaining
                else:
                    self._active_incoming.pop(key, None)
        with folder.lock:
            folder.finish_contact(f"relay:{pid_hex}", False, folder.sync_revision, time.monotonic())
            relay_entry = folder.peers.get(f"relay:{pid_hex}")
            if relay_entry and relay_entry.get("online"):
                relay_entry["online"] = False
                relay_entry["upgraded"] = True
                if direct_host:
                    relay_entry["upgraded_to"] = direct_host
                relay_entry["lastseen"] = int(time.time())
        if to_close:
            log.info("Upgraded peer %s on folder %s from relay to direct TCP", pid_hex, folder.config.id)
            self._close_tracked_sockets(to_close)

    def _reset_host_backoff(self, folder, hosts):
        cleared = False
        with folder.lock:
            for host in hosts:
                entry = folder.peers.get(host)
                if entry and (entry.get("retry_at", 0) > 0 or entry.get("failures", 0) > 0):
                    entry.pop("retry_at", None)
                    entry.pop("failures", None)
                    entry.pop("direct_completed_at", None)
                    cleared = True
        return cleared

    def tracker_discovered(self, share, peers, external_addr=None):
        if external_addr is not None:
            self._observe_external(external_addr)
        self.advanced.record_discovery(share, tuple(
            address for item in peers if item.peer_id != self.peer_id for address in item.candidate_hosts
        ), tracker=True)
        folder = self.get_share(share)
        if folder is None or not folder.config.usetracker:
            return
        now = time.monotonic()
        should_rescan = False
        reset_hosts = []
        punch_targets = []
        with self.lock:
            bucket = self.tracker_peers.setdefault(folder.config.id, {})
            bucket = {pid: info for pid, info in bucket.items() if now - info["seen"] < 600}
            self.tracker_peers[folder.config.id] = bucket
            for item in peers:
                if item.peer_id == self.peer_id:
                    continue
                hosts = item.candidate_hosts
                utp_hosts = item.utp_addresses
                existing = bucket.get(item.peer_id)
                if existing is None:
                    bucket[item.peer_id] = {
                        "hosts": hosts,
                        "utp_hosts": utp_hosts,
                        "seen": now,
                        "first_seen": now,
                        "direct_ok_at": 0.0,
                    }
                    reset_hosts.extend(hosts)
                    reset_hosts.extend(f"utp:{u}" for u in (*hosts, *utp_hosts))
                    punch_targets.extend(utp_hosts)
                    should_rescan = True
                else:
                    old_hosts = existing["hosts"]
                    old_utp = existing.get("utp_hosts", ())
                    merged = tuple(dict.fromkeys((*hosts, *old_hosts)))
                    merged_utp = tuple(dict.fromkeys((*utp_hosts, *old_utp)))
                    new_hosts = set(hosts) - set(old_hosts)
                    new_utp = (set(hosts) | set(utp_hosts)) - (set(old_hosts) | set(old_utp))
                    if new_hosts or new_utp:
                        should_rescan = True
                    existing["hosts"] = merged
                    existing["utp_hosts"] = merged_utp
                    existing["seen"] = now
                    # Liveness refreshes and ordering changes are not new
                    # reachability evidence. Only new routes reset retry state.
                    reset_hosts.extend(new_hosts)
                    reset_hosts.extend(f"utp:{u}" for u in new_utp)
                    punch_targets.extend(utp_hosts)
        if punch_targets and self.utp is not None and "utp" in self.tunnel_protocols:
            for target in dict.fromkeys(punch_targets):
                with suppress(ValueError):
                    u_host, u_port = parse_host_port(target)
                    self.utp.punch(u_host, u_port)
        if reset_hosts and self._reset_host_backoff(folder, reset_hosts):
            should_rescan = True
        if should_rescan:
            self.rescan(folder.config.id)

    def _tunnel_compression_kwargs(self):
        return {
            "compress_stream": self.tunnel_compress_stream,
            "compress_delay_size": self.tunnel_compress_delay_size,
            "compress_delay_time": self.tunnel_compress_delay_time,
            "on_tunnel_stats": self._record_tunnel_stats,
        }

    def _record_tunnel_stats(self, tunnel, *, incoming):
        self.diagnostics.tunnel_completed(tunnel, incoming=incoming)
        with self.lock:
            self.compression_stats["tx_frames"] += tunnel.compressed_tx_frames
            self.compression_stats["rx_frames"] += tunnel.compressed_rx_frames
            self.compression_stats["tx_raw_bytes"] += tunnel.compressed_tx_raw_bytes
            self.compression_stats["tx_wire_bytes"] += tunnel.compressed_tx_wire_bytes

    def handle_utp_peer(self, sock, peer_addr):
        if self.stopping.is_set() or not self.peer_server._incoming.acquire(blocking=False):
            with suppress(OSError):
                sock.close()
            return

        def worker():
            try:
                with sock, self.track_socket(sock, timeout=30) as wire:
                    accept_peer(
                        wire, self.get_share, self.peer_id, self.name.encode(),
                        max_time_diff=self.sync_max_time_diff,
                        peer_address=format_host_port(peer_addr[0], peer_addr[1]),
                        ifp=100,
                        transport="utp",
                        on_authenticated=self._on_incoming_authenticated,
                        on_closed=self._on_incoming_closed,
                        **self._tunnel_compression_kwargs(),
                    )
            except (EOFError, OSError, ValueError, KeyError, TypeError, OverflowError, InvalidSignature) as error:
                log.debug("Closed incoming uTP peer %s:%d: %s", peer_addr[0], peer_addr[1], error)
            finally:
                self.peer_server._incoming.release()

        Thread(target=worker, name=f"rustle-sync-utp-peer-{peer_addr[0]}:{peer_addr[1]}", daemon=True).start()

    def handle_relayed_peer(self, sock, remote_peer_id, relay_endpoint):
        if self.stopping.is_set() or not self.peer_server._incoming.acquire(blocking=False):
            with suppress(OSError):
                sock.close()
            return

        def worker():
            try:
                with sock, self.track_socket(sock, timeout=30) as wire:
                    accept_peer(
                        wire, self.get_share, self.peer_id, self.name.encode(),
                        max_time_diff=self.sync_max_time_diff,
                        peer_address=f"relay:{relay_endpoint.key}",
                        ifp=10000,
                        on_authenticated=self._on_incoming_authenticated,
                        on_closed=self._on_incoming_closed,
                        **self._tunnel_compression_kwargs(),
                    )
            except (EOFError, OSError, ValueError, KeyError, TypeError, OverflowError, InvalidSignature) as error:
                log.debug("Closed incoming relayed peer %s: %s", remote_peer_id.hex(), error)
            finally:
                self.peer_server._incoming.release()

        Thread(target=worker, name=f"rustle-sync-relayed-{remote_peer_id.hex()[:8]}", daemon=True).start()

    def discovered(self, share, address, *, peer_id=None):
        self.advanced.record_discovery(share, (address,), tracker=False)
        folder = self.get_share(share)
        if folder is not None and folder.config.searchlan:
            with self.lock:
                peers = self.discoveries.setdefault(folder.config.id, {})
                now = time.monotonic()
                previous = peers.get(address)
                previous_id = self.discovery_peer_ids.get(folder.config.id, {}).get(address)
                self.discoveries[folder.config.id] = {key: seen for key, seen in peers.items() if now - seen < 30}
                if len(self.discoveries[folder.config.id]) < 128 or address in peers:
                    self.discoveries[folder.config.id][address] = now
                current = self.discoveries[folder.config.id]
                ids = self.discovery_peer_ids.setdefault(folder.config.id, {})
                self.discovery_peer_ids[folder.config.id] = {
                    host: pid for host, pid in ids.items() if host in current and host != address
                }
                if address in current and peer_id is not None:
                    self.discovery_peer_ids[folder.config.id][address] = peer_id
                # Only a newly observed/reappearing address or changed known
                # identity is grounds to reset retry history. Keep a live route's
                # failure backoff despite repeated LAN broadcasts.
                fresh = address in current and (previous is None or now - previous >= 30
                                                 or (peer_id is not None and peer_id != previous_id))
            if fresh:
                self._reset_host_backoff(folder, (address, f"utp:{address}"))
                self.rescan(folder.config.id)

    def folder_peer_statuses(self, folder):
        rows = folder.peer_statuses(paused=self.paused)
        config = folder.config
        if self.paused or config.paused or not config.path:
            return rows
        now = time.monotonic()
        candidates = []
        with self.lock:
            if config.searchlan:
                lan_ids = self.discovery_peer_ids.get(config.id, {})
                candidates.extend((lan_ids.get(address), address, seen)
                                  for address, seen in self.discoveries.get(config.id, {}).items()
                                  if now - seen < 30)
            if config.usetracker:
                candidates.extend((pid, address, info["seen"])
                                  for pid, info in self.tracker_peers.get(config.id, {}).items()
                                  if now - info["seen"] < 600
                                  for address in (*info["hosts"], *info["utp_hosts"]))
            if config.searchdht:
                candidates.extend((None, address, seen)
                                  for address, seen in self._dht_candidates(config.id, now).items()
                                  if now - seen < 600)
        known = {row["id"] for row in rows}
        addresses = {a.removeprefix("utp:") for row in rows if (a := row.get("address"))}
        addresses.update(address for peer, address, _ in candidates if peer is not None)
        local = self.peer_id.hex()
        wall = time.time()
        added = {}
        for peer, address, seen in sorted(candidates, key=lambda entry: (-entry[2], entry[1])):
            if peer is None and address in addresses:
                continue
            ident = peer.hex() if peer is not None else f"addr:{address}"
            if ident == local or ident in known or ident in added:
                continue
            added[ident] = {"id": ident, "address": address, "name": None, "online": False,
                            "transport": None, "lastseen": max(0, int(wall - (now - seen))),
                            "discovered": True}
            if len(added) >= 4096:
                break
        return rows + [added[ident] for ident in sorted(added)]

    def schedule(self):
        while not self.stopping.is_set():
            self.changed.clear()
            now = time.monotonic()
            wait = min(1, self.sync_interval)
            should_reload_network = False
            if self.network_check_interval > 0:
                if now >= self._next_network_check:
                    self._next_network_check = now + self.network_check_interval
                    current_snapshot = self._read_network_snapshot()
                    with self.lock:
                        if current_snapshot != self._network_snapshot:
                            should_reload_network = True
                wait = min(wait, max(0.05, self._next_network_check - now))
            if should_reload_network:
                self.reload_network()
                continue
            with self.lock:
                self._refresh_transfer_policy()
                if (self.sync_trash_ttl and now >= self.next_archive_cleanup
                        and (self.archive_job is None or self.archive_job.done())):
                    self.next_archive_cleanup = now + 3600
                    self.archive_job = self.workers.submit(self.expire_archives)
                for fid, job in list(self.jobs.items()):
                    if job.done():
                        self.jobs.pop(fid)
                        if job.exception() is not None:
                            log.error("Folder worker failed", exc_info=job.exception())
                if not self.paused:
                    for fid in self.advanced.configs.keys() - self.folders.keys() - self.jobs.keys():
                        if self.advanced.state[fid].get(b"invite") and now >= self.next_sync.get(fid, 0):
                            self.next_sync[fid] = now + self.sync_interval
                            self.jobs[fid] = self.workers.submit(self.advanced.poll, fid)
                    active_pairs = list(self.folders.items())
                    if self.master_folder is not None:
                        active_pairs.append((MASTER_FOLDER_ID, self.master_folder))
                    for jfolder in self.job_folders.values():
                        active_pairs.append((jfolder.config.id, jfolder))
                    for fid, folder in active_pairs:
                        if not folder.config.path or folder.config.paused or fid in self.jobs:
                            continue
                        next_scan = self.next_scan.get(fid, 0)
                        next_sync = self.next_sync.get(fid, 0)
                        scan_due = now >= next_scan
                        sync_due = now >= next_sync
                        if not scan_due and not sync_due:
                            wait = min(wait, min(next_scan, next_sync) - now)
                            continue
                        if scan_due:
                            self.next_scan[fid] = now + self.interval
                        self.next_sync[fid] = now + self.sync_interval
                        self.jobs[fid] = self.workers.submit(self.sync_folder, folder, scan=scan_due)
                if self.job_folders:
                    wait = min(wait, 0.5)
            self._check_transfer_jobs()
            self.changed.wait(wait)

    def _incoming_direct(self, folder_id, peer_id):
        """Live authenticated sessions, not the UI's recent/online roster."""
        if peer_id is None:
            return False
        with self.lock:
            return any(kind in ("tcp", "utp") for kind, _ in
                       self._active_incoming.get((folder_id, peer_id), ()))

    def _direct_upgrade_delay(self, failures: int) -> float:
        if self.direct_upgrade_interval <= 0:
            return 0.0
        scaled = self.direct_upgrade_interval * (2 ** min(max(failures, 0), 5))
        return min(scaled, max(300.0, self.direct_upgrade_interval))

    def _direct_retry_due(self, previous, relayed):
        # Relay is a separate route, not evidence that this endpoint recovered.
        # Never shorten its failure deadline when a relay becomes available.
        due = previous.get("retry_at", 0)
        if relayed and previous.get("failures", 0) and "direct_completed_at" in previous:
            due = max(due, previous["direct_completed_at"]
                      + self._direct_upgrade_delay(previous["failures"]))
        return due

    def _direct_failure_state(self, previous, error, now):
        count = min(9, previous.get("failures", 0) + 1)
        return {**previous, "online": False, "error": error, "failures": count,
                "retry_at": now + min(300, 2 ** count), "direct_completed_at": now}

    def sync_folder(self, folder, *, scan=True):
        advanced = isinstance(folder.key, AdvancedKey)
        if advanced and (folder.key.revoked or not folder.key.active(folder.key.user)):
            return
        if scan:
            try:
                with folder.receive_lock:
                    config = folder.config
                    if not config.path or config.paused or self.paused or self.stopping.is_set():
                        return
                    watcher = self.watcher
                    try:
                        with watcher.scan(config.id) if watcher is not None else nullcontext() as watch:
                            folder.scan(watch)
                        if not self.paused and self.download.limit != 0:
                            folder.finish_cached()
                    finally:
                        if watcher is not None and (folder.config.path != config.path or folder.config.paused):
                            watcher.forget(config.id)
            except (OSError, ValueError) as error:
                with folder.lock:
                    folder.error = str(error)
                return
        else:
            config = folder.config
            if not config.path or config.paused or self.paused or self.stopping.is_set():
                return
        with self.lock:
            network_generation = self.network_reloads
            addresses = dict.fromkeys(config.hosts if config.usehosts else ())
            now = time.monotonic()
            lan_peer_ids = {}
            if config.searchlan:
                discovered = dict.fromkeys(host for host, seen in self.discoveries.get(config.id, {}).items()
                                           if now - seen < 30)
                addresses.update(discovered)
                lan_peer_ids = {host: pid for host, pid in self.discovery_peer_ids.get(config.id, {}).items()
                                if host in discovered}
            dht_only = set()
            if config.searchdht:
                dht = self._dht_candidates(config.id, now)
                dht_only = dht.keys() - addresses.keys()
                addresses.update(dict.fromkeys(dht))
            tracker_snapshot = {}
            host_owner = {}
            ambiguous_hosts = set()
            if config.usetracker:
                for pid, info in self.tracker_peers.get(config.id, {}).items():
                    if now - info["seen"] < 600:
                        tracker_snapshot[pid] = dict(info)
                        pid_hex = pid.hex()
                        for h in info["hosts"]:
                            if host_owner.setdefault(h, pid_hex) != pid_hex:
                                ambiguous_hosts.add(h)
                        addresses.update(dict.fromkeys(info["hosts"]))
                dht_only.difference_update(host_owner)
            # A current LAN announcement can also identify a candidate. Do not
            # suppress a manually configured/anonymous or ambiguous endpoint
            # on the strength of another device's advertised address alone.
            for host, pid in lan_peer_ids.items():
                pid_hex = pid.hex()
                if host_owner.setdefault(host, pid_hex) != pid_hex:
                    ambiguous_hosts.add(host)
            for host in ambiguous_hosts:
                host_owner.pop(host, None)
        eligible = []
        idle_direct = set()
        now = time.monotonic()
        allow_tcp = "tcp" in self.tunnel_protocols
        allow_utp = not advanced and "utp" in self.tunnel_protocols and self.utp is not None
        preferred_utp = set()
        with folder.lock:
            if allow_utp:
                for pid, info in tracker_snapshot.items():
                    pid_hex = pid.hex()
                    for host in (*info.get("utp_hosts", ()), *info["hosts"]):
                        prior = folder.peers.get(f"utp:{host}", {})
                        if prior.get("id") == pid_hex and prior.get("online") and prior.get("transport") == "utp":
                            preferred_utp.add(pid_hex)
                            break
            relayed_peer_ids = {
                peer["id"] for peer in folder.peers.values()
                if peer.get("id") and peer.get("online") and peer.get("transport") == "relay"
            }
            has_relayed_peer = bool(relayed_peer_ids)
            if allow_tcp:
                for host in addresses:
                    if host_owner.get(host) in preferred_utp:
                        continue
                    previous = folder.peers.get(host, {})
                    retry_at = self._direct_retry_due(
                        previous, (host_owner.get(host) or previous.get("id")) in relayed_peer_ids,
                    )
                    if retry_at <= now:
                        if not has_relayed_peer and folder.idle_contact_waiting(host, now) and previous.get("id"):
                            idle_direct.add(previous["id"])
                        else:
                            eligible.append(host)

        direct_peer_ids = set(idle_direct)
        outgoing_direct = {}
        tcp_failed_hosts = []
        groups = {}
        with folder.lock:
            for host in eligible:
                owner = host_owner.get(host)
                groups.setdefault((owner, None) if owner else (None, host), []).append(host)
            for (owner, _), hosts in groups.items():
                if owner:
                    hosts.sort(key=lambda h: not (
                        folder.peers.get(h, {}).get("id") == owner
                        and folder.peers[h].get("online")
                        and folder.peers[h].get("transport") == "tcp"
                    ))

        def live_direct(owner):
            if owner is None:
                return False
            if self._incoming_direct(config.id, owner):
                return True
            with folder.lock:
                return bool(outgoing_direct.get(owner)) or owner in direct_peer_ids

        def sync_one(host):
            if self.stopping.is_set() or self.paused or config != folder.config:
                return False, "", None
            address, port = endpoint(host)
            with folder.lock:
                previous = folder.peers.get(host, {})
                revision = folder.sync_revision
            try:
                # A direct session can authenticate while this candidate is
                # queued (including an independently configured known host).
                if live_direct(host_owner.get(host)):
                    self.diagnostics.count_direct("skipped")
                    return True, "", host_owner[host]
                # The worker may have snapshotted this address before a
                # Tracker observation pruned it. Recheck at the dial boundary
                # without holding the node lock across blocking network I/O.
                if host in dht_only:
                    with self.lock:
                        if self._is_self_endpoint(host):
                            self.diagnostics.count_direct("skipped")
                            return False, "", None

                authenticated = None

                def mark_tcp_authenticated(peer_id, endpoint=host):
                    nonlocal authenticated
                    with folder.lock:
                        authenticated = peer_id
                        outgoing_direct[peer_id] = outgoing_direct.get(peer_id, 0) + 1
                        folder.set_peer_endpoint(endpoint, {
                            "id": peer_id, "online": True, "lastseen": int(time.time()),
                            "transport": "tcp",
                        })

                try:
                    peer, idle = sync_peer(
                        folder, address, port, self.name.encode(),
                        track=self.track_socket, max_time_diff=self.sync_max_time_diff,
                        lan_peer_id=lan_peer_ids.get(host),
                        on_authenticated=mark_tcp_authenticated,
                        **self._tunnel_compression_kwargs(),
                    )
                    with folder.lock:
                        direct_peer_ids.add(peer)
                finally:
                    if authenticated is not None:
                        with folder.lock:
                            outgoing_direct[authenticated] -= 1
                            if not outgoing_direct[authenticated]:
                                del outgoing_direct[authenticated]
            except TransferInterrupted:
                self.diagnostics.count_direct("failures")
                return False, None, None
            except (EOFError, OSError, ValueError, KeyError, TypeError, InvalidSignature, OverflowError) as exc:
                if isinstance(exc, LocalPeerError):
                    self._record_self_endpoint(exc.endpoint)
                    if host in dht_only:
                        self.diagnostics.count_direct("failures")
                        return False, "", None
                err = str(exc) or type(exc).__name__
                completed = time.monotonic()
                with folder.lock:
                    folder.finish_contact(host, False, revision, completed)
                    if self.network_reloads == network_generation:
                        folder.peers[host] = self._direct_failure_state(previous, err, completed)
                self.diagnostics.count_direct("failures")
                log.debug("Peer %s: %s", host, err)
                candidate = lan_peer_ids.get(host)
                known = previous.get("id") or host_owner.get(host)
                if candidate is None and known:
                    candidate = bytes.fromhex(known)
                return False, "" if folder.redundant_peer_error(exc, candidate) else err, None
            with folder.lock:
                folder.finish_contact(host, idle, revision, time.monotonic())
                folder.set_peer_endpoint(host, {"id": peer, "online": True, "lastseen": int(time.time()),
                                                "transport": "tcp"})
                folder.last_sync = int(time.time())
            self.diagnostics.count_direct("reconciled")
            self._retire_relayed_peer(folder, peer, direct_host=host)
            return True, "", peer

        def sync_group(owner, hosts):
            # Independent peers remain parallel; alternative endpoints of
            # one known peer are tried only until a direct route succeeds.
            failures = []
            error = ""
            reached = None
            if owner and owner in idle_direct:
                return True, error, owner, failures
            for host in hosts:
                if self.stopping.is_set() or self.paused or config != folder.config:
                    break
                if live_direct(owner):
                    return True, error, owner, failures
                ok, err, pid_hex = sync_one(host)
                if err is None:
                    break
                if ok:
                    # The observed identity, not merely the Tracker claim,
                    # must match before suppressing other endpoints.
                    if owner is None or pid_hex == owner:
                        return True, error, pid_hex, failures
                    # The endpoint may have been reassigned. Still record
                    # the real peer and keep trying the advertised owner.
                    reached = pid_hex
                    continue
                failures.append(host)
                if err:
                    error = err
            return reached is not None, error, reached, failures

        error = ""
        connected = bool(idle_direct)
        work = [(owner, hosts) for (owner, _), hosts in groups.items()]
        if self.max_parallel_peers > 1 and len(work) > 1:
            with ThreadPoolExecutor(max_workers=min(self.max_parallel_peers, len(work)),
                                    thread_name_prefix="rustle-sync-peer-sync",
                                    initializer=self.diagnostics.count_outbound_worker) as pool:
                results = [pool.submit(sync_group, owner, hosts) for owner, hosts in work]
                results = [future.result() for future in results]
        else:
            results = [sync_group(owner, hosts) for owner, hosts in work]
        for ok, err, pid_hex, failures in results:
            tcp_failed_hosts.extend(failures)
            if ok:
                connected = True
                if pid_hex:
                    direct_peer_ids.add(pid_hex)
            elif err:
                error = err

        # Try direct uTP v1 (including Tracker utp_list NAT hole punching) for peers not yet synced via TCP.
        if (
            allow_utp
            and not self.stopping.is_set()
            and not self.paused
            and config == folder.config
        ):
            utp_candidates = []
            utp_owner = {}
            ambiguous_utp = set()
            for pid_bytes, info in tracker_snapshot.items():
                pid_hex = pid_bytes.hex()
                if pid_hex in direct_peer_ids:
                    continue
                if self._incoming_direct(config.id, pid_hex):
                    connected = True
                    direct_peer_ids.add(pid_hex)
                    continue
                for u_host in info.get("utp_hosts", ()):
                    utp_candidates.append(u_host)
                    if utp_owner.setdefault(u_host, pid_hex) != pid_hex:
                        ambiguous_utp.add(u_host)
            extra_utp = addresses if not allow_tcp else [
                *tcp_failed_hosts, *(h for h in addresses if host_owner.get(h) in preferred_utp),
            ]
            for host in extra_utp:
                if host in dht_only:
                    with self.lock:
                        if self._is_self_endpoint(host):
                            continue
                owner_pid = host_owner.get(host)
                if owner_pid and owner_pid in direct_peer_ids:
                    continue
                utp_candidates.append(host)
                if owner_pid and utp_owner.setdefault(host, owner_pid) != owner_pid:
                    ambiguous_utp.add(host)
            for host in ambiguous_utp:
                utp_owner.pop(host, None)
            now = time.monotonic()
            with folder.lock:
                utp_candidates = sorted(dict.fromkeys(utp_candidates), key=lambda h: not (
                    utp_owner.get(h) is not None
                    and folder.peers.get(f"utp:{h}", {}).get("id") == utp_owner[h]
                    and folder.peers[f"utp:{h}"].get("online")
                ))
            for target in utp_candidates:
                if self.stopping.is_set() or self.paused or config != folder.config:
                    break
                owner_pid = utp_owner.get(target)
                if owner_pid and owner_pid in direct_peer_ids:
                    continue
                if self._incoming_direct(config.id, owner_pid):
                    connected = True
                    continue
                utp_key = f"utp:{target}"
                with folder.lock:
                    previous = folder.peers.get(utp_key, {})
                    revision = folder.sync_revision
                    if not has_relayed_peer and folder.idle_contact_waiting(utp_key, now) and previous.get("id"):
                        idle_direct.add(previous["id"])
                        direct_peer_ids.add(previous["id"])
                        connected = True
                        continue
                    retry_at = self._direct_retry_due(
                        previous, (owner_pid or previous.get("id")) in relayed_peer_ids,
                    )
                if retry_at > now:
                    continue
                try:
                    u_host, u_port = parse_host_port(target)
                    # The uTP candidate list and retry checks also predate
                    # late self-address observations.
                    if target in dht_only and target not in utp_owner:
                        with self.lock:
                            if self._is_self_endpoint(target):
                                self.diagnostics.count_direct("skipped")
                                continue
                    utp_sock = self.utp.connect(u_host, u_port, timeout=3.0)
                    try:
                        u_addr = ip_address(u_host.split("%", 1)[0])
                    except ValueError:
                        infos = socket.getaddrinfo(u_host, u_port, type=socket.SOCK_DGRAM)
                        u_addr = ip_address(infos[0][4][0].split("%", 1)[0])
                    u_addr = getattr(u_addr, "ipv4_mapped", None) or u_addr
                    def mark_utp_authenticated(peer_id, endpoint=utp_key):
                        with folder.lock:
                            folder.set_peer_endpoint(endpoint, {
                                "id": peer_id, "online": True, "lastseen": int(time.time()),
                                "transport": "utp",
                            })

                    peer, idle = sync_peer_connection(
                        folder, utp_sock, u_addr, u_port, self.name.encode(),
                        track=self.track_socket, max_time_diff=self.sync_max_time_diff,
                        ifp=100, on_authenticated=mark_utp_authenticated,
                        **self._tunnel_compression_kwargs(),
                    )
                except TransferInterrupted:
                    self.diagnostics.count_direct("failures")
                    break
                except (EOFError, OSError, ValueError, KeyError, TypeError, InvalidSignature, OverflowError) as exc:
                    if isinstance(exc, LocalPeerError):
                        self._record_self_endpoint(exc.endpoint)
                        if target in dht_only:
                            self.diagnostics.count_direct("failures")
                            continue
                    err = str(exc) or type(exc).__name__
                    completed = time.monotonic()
                    with folder.lock:
                        folder.finish_contact(utp_key, False, revision, completed)
                        if self.network_reloads == network_generation:
                            folder.peers[utp_key] = {
                                **self._direct_failure_state(previous, err, completed), "transport": "utp",
                            }
                    self.diagnostics.count_direct("failures")
                    log.debug("uTP peer %s: %s", target, err)
                    known = previous.get("id") or utp_owner.get(target)
                    candidate = bytes.fromhex(known) if known else None
                    if not folder.redundant_peer_error(exc, candidate):
                        error = err
                    continue
                with folder.lock:
                    folder.finish_contact(utp_key, idle, revision, time.monotonic())
                    folder.set_peer_endpoint(utp_key, {
                        "id": peer, "online": True, "lastseen": int(time.time()), "transport": "utp",
                    })
                    folder.last_sync = int(time.time())
                self.diagnostics.count_direct("reconciled")
                self._retire_relayed_peer(folder, peer, direct_host=utp_key)
                direct_peer_ids.add(peer)
                connected = True

        now = time.monotonic()
        if direct_peer_ids - idle_direct:
            with self.lock:
                bucket = self.tracker_peers.get(config.id, {})
                for pid_hex in direct_peer_ids - idle_direct:
                    pid_bytes = bytes.fromhex(pid_hex)
                    if pid_bytes in bucket:
                        bucket[pid_bytes]["direct_ok_at"] = now

        if (
            not advanced
            and "relay" in self.tunnel_protocols
            and config.relay
            and self.relay_pool is not None
            and self.relay_pool.endpoints()
            and not self.stopping.is_set()
            and not self.paused
            and config == folder.config
        ):
            for pid_bytes, info in tracker_snapshot.items():
                if self.stopping.is_set() or self.paused or config != folder.config:
                    break
                pid_hex = pid_bytes.hex()
                if pid_hex in direct_peer_ids:
                    continue
                with self.lock:
                    incoming_active = bool(self._active_incoming.get((config.id, pid_hex)))
                if incoming_active:
                    connected = True
                    continue
                with self.lock:
                    live_info = self.tracker_peers.get(config.id, {}).get(pid_bytes, info)
                    first_seen = live_info["first_seen"]
                    direct_ok_at = live_info["direct_ok_at"]
                if direct_ok_at > 0:
                    # An intentionally sleeping direct peer must not be
                    # mistaken for a lost route. This is measured from a real
                    # authenticated observation, not refreshed by idle skips.
                    direct_grace = max(self.relay_fallback_delay, self.sync_interval * 3, DIRECT_ROUTE_RECENT_SECONDS)
                    if now - direct_ok_at < direct_grace:
                        continue
                elif now - first_seen < self.relay_fallback_delay:
                    continue
                relay_key = f"relay:{pid_hex}"
                with folder.lock:
                    previous = folder.peers.get(relay_key, {})
                    revision = folder.sync_revision
                    if folder.idle_contact_waiting(relay_key, now) and previous.get("id"):
                        connected = True
                        self.diagnostics.count_relay(False)
                        continue
                if previous.get("retry_at", 0) > now:
                    self.diagnostics.count_relay(False)
                    continue
                self.diagnostics.count_relay(True)
                try:
                    relayed_sock, relay_ep = self.relay_pool.connect(pid_bytes, timeout=10.0)
                    r_host, r_port = parse_host_port(relay_ep.key)
                    try:
                        r_addr = ip_address(r_host.split("%", 1)[0])
                    except ValueError:
                        infos = socket.getaddrinfo(r_host, r_port, type=socket.SOCK_STREAM)
                        r_addr = ip_address(infos[0][4][0].split("%", 1)[0])
                    r_addr = getattr(r_addr, "ipv4_mapped", None) or r_addr
                    def mark_relay_authenticated(peer_id, endpoint=relay_key, via=relay_ep.key):
                        with folder.lock:
                            folder.set_peer_endpoint(endpoint, {
                                "id": peer_id, "online": True, "lastseen": int(time.time()),
                                "via": via, "transport": "relay",
                            })

                    peer, idle = sync_peer_connection(
                        folder, relayed_sock, r_addr, r_port, self.name.encode(),
                        track=self.track_socket, max_time_diff=self.sync_max_time_diff,
                        ifp=10000, on_authenticated=mark_relay_authenticated,
                        **self._tunnel_compression_kwargs(),
                    )
                except TransferInterrupted:
                    break
                except (EOFError, OSError, ValueError, KeyError, TypeError, InvalidSignature, OverflowError) as exc:
                    err = str(exc) or type(exc).__name__
                    count = previous.get("failures", 0) + 1
                    with folder.lock:
                        folder.finish_contact(relay_key, False, revision, time.monotonic())
                        folder.peers[relay_key] = {
                            **previous, "online": False, "error": err, "failures": count,
                            "retry_at": time.monotonic() + min(60, 2 ** min(count, 6)),
                        }
                    log.debug("Relayed peer %s: %s", pid_hex, err)
                    if not folder.redundant_peer_error(exc, pid_bytes):
                        error = err
                    continue
                with folder.lock:
                    folder.finish_contact(relay_key, idle, revision, time.monotonic())
                    folder.set_peer_endpoint(relay_key, {
                        "id": peer, "online": True, "lastseen": int(time.time()),
                        "via": relay_ep.key, "transport": "relay",
                    })
                    folder.last_sync = int(time.time())
                connected = True

        with folder.lock:
            if connected or (not addresses and not tracker_snapshot):
                folder.error = folder.install_error_message() or next(iter(folder.name_conflicts.values()), "")
            elif error:
                folder.error = error
        if config.service and config.id == MASTER_FOLDER_ID:
            self._reconcile_master_state()
        elif config.service and is_job_folder_id(config.id):
            self._reconcile_job_folder(job_id_from_folder_id(config.id))

    def folder(self, fid):
        with self.lock:
            if fid not in self.folders:
                raise ManagementError("Unknown folder", status=404)
            return self.folders[fid]

    def set_archive_retention(self, days):
        with self.lock:
            self.store.set_setting("sync_trash_ttl", days)
            self.sync_trash_ttl = days
            self.next_archive_cleanup = 0
            self.changed.set()

    def expire_archives(self):
        with self.lock:
            folders = list(self.folders.values())
        for folder in folders:
            if self.stopping.is_set() or not self.sync_trash_ttl:
                return
            with folder.lock:
                days = self.sync_trash_ttl
                if not folder.config.path or not days:
                    continue
                before = time.time_ns() - days * DAY_NS
                if before < 0:
                    continue
                try:
                    folder.archive.expire(Path(folder.config.path), before)
                except OSError as error:
                    log.warning("Could not expire archives for %s: %s", folder.config.id, error)

    def archives(self, folder, **filters):
        with folder.lock:
            if folder.config.path is None:
                raise ManagementError("The folder is disconnected", status=409)
            root = Path(folder.config.path)
            folder.archive.import_existing(root, folder.disk_paths())
            return root, list(folder.archive.list(root, **filters))

    def restore_archive(self, folder, version, *, replace=False):
        with folder.receive_lock, folder.lock:
            if folder.key.signer is None:
                raise ManagementError("Restoring requires the read/write key", status=403)
            root, items = self.archives(folder, identifier=version)
            if not items:
                raise ManagementError("Archive version not found", status=404)
            item = items[0]
            if not folder.visible(item.path):
                raise ManagementError("The destination is excluded from synchronization", status=409)
            target = destination(root, item.path)
            expected = disk_stamp(target)
            if expected is not None and (len(expected) != 5 or not replace):
                raise ManagementError("The destination already exists", status=409)
            folder.restore_archive(root, item, expected)
        self.rescan(folder.config.id)
        return target

    def path(self, raw, *, existing=False):
        path = Path(raw).expanduser()
        if not path.is_absolute():
            raise ManagementError("Expected an absolute server path", code=100)
        path = path.resolve()
        if not path.is_relative_to(self.directory_root):
            raise ManagementError("Path is outside the configured directory root", status=403)
        if existing and not path.is_dir():
            raise ManagementError("Directory does not exist", code=100)
        return path

    def folder_path(self, raw, current=None):
        path = self.path(raw, existing=True)
        if path.is_relative_to(self.store.directory) or self.store.directory.is_relative_to(path):
            raise ManagementError("The shared folder overlaps daemon storage", code=202)
        configs = {**self.advanced.configs, **{fid: folder.config for fid, folder in self.folders.items()}}
        for config in configs.values():
            if not config.path or config.id == current:
                continue
            other = Path(config.path)
            if path.is_relative_to(other) or other.is_relative_to(path):
                raise ManagementError("Shared directories overlap", code=202)
        return path

    def available_folder_path(self, name, *, create=False):
        """Pick a new child of the default directory without claiming existing data."""
        validated = local_folder_label(name)
        if validated is None or validated != name:
            raise ManagementError("Invalid folder name")
        if sys.platform == "win32" and windows_component_error(name.encode("utf-8")):
            # Valid protocol labels may not have a local Windows equivalent.
            # A linked share remains disconnected rather than rewritten.
            return None
        with self.lock:
            base = self.path(self.default_path, existing=True)
            if base.is_relative_to(self.store.directory):
                return None
            configs = {**self.advanced.configs, **{fid: folder.config for fid, folder in self.folders.items()}}
            mounted = [Path(config.path) for config in configs.values() if config.path]
            if any(base.is_relative_to(path) for path in mounted):
                return None
            with open_directory(base, ()) as directory:
                for suffix in range(10000):
                    label = f"{name}-{suffix}" if suffix else name
                    target = base / label
                    if (os.path.lexists(target) or not target.resolve().is_relative_to(base)
                            or self.store.directory.is_relative_to(target)
                            or any(path.is_relative_to(target) for path in mounted)):
                        continue
                    if create:
                        try:
                            os.mkdir(label, mode=0o700, dir_fd=directory)
                        except FileExistsError:
                            continue
                    return target
            return None

    def suggested_folder_path(self, raw_name, *, existing=False):
        name = local_folder_label(raw_name)
        if name is None:
            raise ManagementError("Invalid folder name")
        if existing:
            # A reconnect hint must be usable as-is. Do not offer an
            # uncreated suffixed directory, a link, or an overlapping share.
            if sys.platform == "win32" and windows_component_error(name.encode("utf-8")):
                raise ManagementError("Invalid folder name")
            with self.lock:
                base = self.path(self.default_path, existing=True)
                candidate = base / name
                if not candidate.is_symlink() and candidate.is_dir():
                    try:
                        target = self.folder_path(candidate)
                    except ManagementError:
                        target = None
                    if target == candidate and target.parent == base:
                        return target
            raise ManagementError("No existing directory is available beneath the default folder path")
        result = self.available_folder_path(name)
        if result is None:
            raise ManagementError("No safe directory is available beneath the default folder path")
        return result

    def add_folder(self, raw, key, *, name=None, hosts=(), force=False, **settings):
        with self.lock:
            if key.is_ciphertext_only:
                if settings.get("selective"):
                    raise ManagementError("Selective sync is unavailable for ciphertext-only F shares", status=400)
                settings.setdefault("override", True)
            path = self.folder_path(raw)
            if self._master_share_removed(key):
                raise ManagementError("This share was removed from My Devices; use a new share key", status=409)
            if any(folder.key.share == key.share for folder in self.folders.values()):
                raise ManagementError("The share already exists", code=200)
            if not force and any(path.iterdir()):
                raise ManagementError("The shared directory is not empty", code=105 if key.signer else 106)
            fid = str(secrets.randbits(63))
            while fid in self.folders:
                fid = str(secrets.randbits(63))
            config = FolderConfig(fid, key.key.decode("ascii"), name or path.name, str(path), host_list(hosts), **settings)
            self.store.put_folder(config)
            folder = Folder(
                config, self.store, self.peer_id,
                posix_fs_acl_mode=self.posix_fs_acl_mode,
                ignore_symlinks=self.ignore_symlinks,
                sync_extended_attributes=self.sync_extended_attributes,
            )
            self.folders[fid] = folder
            if not config.paused and config.searchlan:
                self.lan_wakeup.set()
            if not config.paused and config.searchdht and self.dht is not None:
                self.dht.wakeup.set()
            if not config.paused and config.usetracker and self.tracker is not None:
                self.tracker.wakeup.set()
            if not config.paused and config.relay and self.relay_pool is not None and self.relay_pool.endpoints():
                self.relay_pool.register_all()
            self.rescan(fid)
            if self.master_folder is not None:
                self._publish_local_master_records()
                self.rescan(MASTER_FOLDER_ID)
            return folder

    def update_folder(self, fid, **settings):
        with self.lock:
            folder = self.folder(fid)
            if folder.key.is_ciphertext_only and settings.get("selective"):
                raise ManagementError("Selective sync is unavailable for ciphertext-only F shares", status=400)
            if settings.get("path") is not None:
                settings["path"] = str(self.folder_path(settings["path"], fid))
            if "hosts" in settings:
                settings["hosts"] = host_list(settings["hosts"])
            with folder.lock:
                previous = folder.config
                config = replace(previous, **settings)
                if (not previous.selective and config.selective and config.path is not None
                        and config.path == previous.path):
                    config = replace(config, selected=self._observed_selection(folder), excluded=())
                folder.configure(config)
            if self.watcher is not None and (config.path != previous.path or config.paused):
                self.watcher.forget(fid)
            if config.searchlan and not config.paused:
                self.lan_wakeup.set()
            if config.searchdht and not config.paused and self.dht is not None:
                self.dht.wakeup.set()
            if config.usetracker and not config.paused and self.tracker is not None:
                self.tracker.wakeup.set()
            if config.relay and not config.paused and self.relay_pool is not None and self.relay_pool.endpoints():
                self.relay_pool.register_all()
            self.rescan(fid)
            if self.master_folder is not None and (config.name != previous.name or config.path != previous.path
                                                    or config.selective != previous.selective):
                self._publish_local_master_records()
                self.rescan(MASTER_FOLDER_ID)
            return folder

    def set_default_sync_level(self, level):
        level = validate_default_sync_level(level)
        with self.lock:
            self.default_sync_level = level
            self.store.set_setting("default_sync_level", level)
            if self.master_folder is not None:
                self._publish_local_master_records()
                self.rescan(MASTER_FOLDER_ID)
        return level

    def _add_disconnected_folder(self, key, *, name, hosts=(), searchlan=True, searchdht=None, usetracker=None, relay=None, native_group=None, native_id=None):
        with self.lock:
            if any(folder.key.share == key.share for folder in self.folders.values()):
                return None
            if self._master_share_removed(key):
                return None
            fid = str(secrets.randbits(63))
            while fid in self.folders:
                fid = str(secrets.randbits(63))
            config = FolderConfig(
                fid, key.key.decode("ascii"), name, None, host_list(hosts),
                searchlan=bool(searchlan),
                searchdht=self.default_use_dht if searchdht is None else bool(searchdht),
                usetracker=self.default_use_tracker if usetracker is None else bool(usetracker),
                relay=self.default_use_relay if relay is None else bool(relay),
                override=key.is_ciphertext_only, native_group=native_group, native_id=native_id,
            )
            self.store.put_folder(config)
            folder = Folder(
                config, self.store, self.peer_id,
                posix_fs_acl_mode=self.posix_fs_acl_mode,
                ignore_symlinks=self.ignore_symlinks,
                sync_extended_attributes=self.sync_extended_attributes,
            )
            self.folders[fid] = folder
            return folder

    def _publish_native_master_records(self, master, root, self_b32):
        if read_bencode_file(root / "identity.dat") is None:
            return False
        group = master.key.share.hex()
        inventory = read_native_inventory(root, self_b32)
        _, _, legacy = read_master_directory(root)
        by_share = {}
        for record, _ in inventory.values():
            by_share.setdefault(StandardKey(record.secret).share, []).append(record)
        changed = False
        for folder in list(self.folders.values()):
            cfg = folder.config
            if not cfg.key or folder.key.is_master:
                continue
            if cfg.native_group is None and cfg.native_id is None and cfg.path:
                if (by_share.get(folder.key.share)
                        or any(peer != self_b32 for peer, _ in legacy.get(folder.key.share.hex(), ()))):
                    continue
                try:
                    ident = native_folder_id(cfg.id)
                except ValueError:
                    continue
                if ident in inventory:
                    continue
                cfg = replace(cfg, native_group=group, native_id=ident, native_pending=True)
                folder.configure(cfg)
            if cfg.native_group != group or cfg.native_id is None:
                continue
            record = inventory.get(cfg.native_id, (None, None))[0]
            if record is None:
                if not cfg.native_pending or not cfg.path:
                    continue
                record = NativeFolderRecord(cfg.native_id, int(time.time()), cfg.name.encode("utf-8"),
                                            cfg.key.encode("ascii"), False)
                create = True
            else:
                if record.removed or record.secret != cfg.key.encode("ascii"):
                    continue
                create = False
            old_mode = inventory.get(record.ident, (None, None))[1]
            mode = (1 if cfg.selective else 2) if cfg.path else (old_mode.mode if old_mode else 2)
            if not cfg.path and old_mode is None and not cfg.native_pending:
                continue
            device = NativeDeviceFolderRecord(record.ident, bool(cfg.path), mode)
            changed |= publish_native_record(root, self_b32, record, device, create=create)
            if cfg.native_pending:
                folder.configure(replace(cfg, native_pending=False))
        return changed

    def _reconcile_native_master_records(self, master, root, self_b32, removed):
        if read_bencode_file(root / "identity.dat") is None:
            return set()
        inventory = read_native_inventory(root, self_b32)
        grouped = {}
        for record, device in inventory.values():
            key = StandardKey(record.secret)
            grouped.setdefault(key.share.hex(), []).append((record, device, key))
        group = master.key.share.hex()
        for folder in list(self.folders.values()):
            cfg = folder.config
            if cfg.native_group != group or cfg.native_id is None:
                continue
            record, _ = inventory.get(cfg.native_id, (None, None))
            if record is None or not record.removed or record.secret != cfg.key.encode("ascii"):
                continue
            if len(grouped.get(folder.key.share.hex(), ())) == 1:
                self._write_legacy_removal(root, self_b32, folder)
            self._forget_master_shared_folder(folder)
        for share_hex, records in grouped.items():
            if len(records) != 1 or share_hex in removed:
                continue
            record, device, key = records[0]
            if record.removed or (device is not None and not device.added):
                continue
            if any(f.key.share == key.share for f in self.folders.values()):
                continue
            try:
                name = local_folder_label(record.name.decode("utf-8"))
            except UnicodeError:
                name = None
            name = name or share_hex[:12]
            mode = device.mode if device is not None else self.default_sync_level
            cfg = master.config
            options = dict(name=name, hosts=cfg.hosts, searchlan=cfg.searchlan,
                           searchdht=cfg.searchdht, usetracker=cfg.usetracker, relay=cfg.relay,
                           native_group=group, native_id=record.ident)
            try:
                target = self.available_folder_path(name, create=True) if mode else None
            except (ManagementError, OSError, ValueError):
                target = None
            if target is not None:
                try:
                    self.add_folder(str(target), key, force=False,
                                    selective=mode == 1 and not key.is_ciphertext_only, **options)
                    continue
                except (ManagementError, OSError, ValueError):
                    pass
            self._add_disconnected_folder(key, **options)
        return set(grouped)

    def _publish_local_master_records(self):
        with self.lock:
            master = self.master_folder
            if master is None or not master.config.path:
                return False
            root = Path(master.config.path)
            self_b32 = peer_id_base32(self.peer_id)
            dev_dir = root / "devices" / self_b32
            folders_dir = dev_dir / "folders"
            folders_dir.mkdir(parents=True, exist_ok=True)
            user_folders = list(self.folders.values())
            dev_name = self.name
            def_mode = self.default_sync_level
            storage_path = self.default_path
        changed = False
        used_bytes = 0
        for uf in user_folders:
            with uf.lock:
                for rec in uf.records.values():
                    main = rec.entry[b"main"]
                    if main.get(b"state") == 1 and main.get(b"type") == 1:
                        used_bytes += main.get(b"size", 0)
        info = build_device_info(
            self.peer_id, dev_name, def_mode=def_mode,
            storage_path=storage_path, used_by_sync=used_bytes,
        )
        if write_bencode_atomic(
            dev_dir / "info.dat", info,
            ignore_keys=(b"last_seen", b"free_space", b"total_space", b"used_by_sync"),
        ):
            changed = True
        with self.lock:
            if self.master_folder is not master:
                return changed
            try:
                changed |= self._publish_native_master_records(master, root, self_b32)
            except (OSError, ValueError) as exc:
                log.debug("Linked group publication skipped: %s", type(exc).__name__)
            for uf in self.folders.values():
                cfg = uf.config
                if not cfg.path or not cfg.key or uf.key.is_master:
                    continue
                path = folders_dir / f"{uf.key.share.hex()}.dat"
                previous = read_bencode_file(path)
                if previous and previous.get(b"deleted") == 1:
                    continue
                ad = build_folder_advertisement(cfg.name, cfg.key)
                if cfg.native_group == master.key.share.hex() and cfg.native_id is not None:
                    ad[b"native_id"] = cfg.native_id
                if write_bencode_atomic(path, ad, ignore_keys=(b"time",)):
                    changed = True
        return changed

    @staticmethod
    def _removed_master_shares(folder_ads):
        removed = set()
        for share_hex, ads in folder_ads.items():
            for _, ad in ads:
                if ad.get(b"deleted") != 1:
                    continue
                try:
                    key = StandardKey(ad[b"secret"])
                except (ValueError, TypeError):
                    continue
                if not key.is_master and key.share.hex() == share_hex:
                    removed.add(share_hex)
                    break
        return removed

    def _master_share_removed(self, key):
        master = self.master_folder
        if master is None or not master.config.path:
            return False
        _, _, ads = read_master_directory(Path(master.config.path))
        return key.share.hex() in self._removed_master_shares(ads)

    def _apply_master_removals(self, removed):
        group = self.master_folder.key.share.hex() if self.master_folder else None
        for folder in list(self.folders.values()):
            if (folder.config.key and folder.key.share.hex() in removed
                    and folder.config.native_group != group):
                self._forget_master_shared_folder(folder)

    def _forget_master_shared_folder(self, folder):
        """Stop and forget a folder without deleting its local data."""
        fid = folder.config.id
        folder.configure(replace(folder.config, path=None, paused=True))
        if self.watcher is not None:
            self.watcher.forget(fid)
        self.store.remove_folder(fid)
        self.folders.pop(fid, None)
        for mapping in (self.next_scan, self.next_sync, self.discoveries, self.discovery_peer_ids,
                        self.tracker_peers, self.dht_peers):
            mapping.pop(fid, None)

    @staticmethod
    def _write_legacy_removal(root, peer, folder):
        path = root / "devices" / peer / "folders" / f"{folder.key.share.hex()}.dat"
        write_bencode_atomic(path, build_folder_advertisement(
            folder.config.name, folder.config.key, deleted=True,
        ), ignore_keys=(b"time",))

    def remove_folder_from_master(self, fid):
        with self.lock:
            master = self.master_folder
            if master is None or not master.config.path:
                raise ManagementError("My Devices is not linked", status=409)
            folder = self.folder(fid)
            if not folder.config.key or folder.key.is_master:
                raise ManagementError("Only ordinary shares can be removed from My Devices", status=400)
            root = Path(master.config.path)
            peer = peer_id_base32(self.peer_id)
            group = master.key.share.hex()
            try:
                inventory = read_native_inventory(root, peer)
                matching = [r for r, _ in inventory.values()
                            if StandardKey(r.secret).share == folder.key.share]
                if folder.config.native_group == group:
                    if not matching and folder.config.native_pending and folder.config.native_id not in inventory:
                        pass
                    elif len(matching) == 1 and matching[0].ident == folder.config.native_id and matching[0].secret == folder.config.key.encode("ascii"):
                        remove_native_record(root, matching[0])
                    else:
                        raise ValueError("Conflicting linked folder mapping")
                elif matching:
                    raise ValueError("Ambiguous linked folder mapping")
            except (OSError, ValueError) as exc:
                raise ManagementError("Cannot verify the linked folder ID for global removal", status=409) from exc
            self._write_legacy_removal(root, peer, folder)
            self._forget_master_shared_folder(folder)
            self.rescan(MASTER_FOLDER_ID)
            return {"id": fid, "removed": True}

    def _reconcile_master_state(self):
        with self.lock:
            master = self.master_folder
            if master is None or not master.config.path:
                return
            root = Path(master.config.path)
            master_cfg = master.config
            self_b32 = peer_id_base32(self.peer_id)
        try:
            _, _, folder_ads = read_master_directory(root)
            removed = self._removed_master_shares(folder_ads)
            with self.lock:
                if self.master_folder is not master:
                    return
                self._apply_master_removals(removed)
                native_shares = self._reconcile_native_master_records(master, root, self_b32, removed)
                self._publish_local_master_records()
        except (OSError, ValueError) as exc:
            log.debug("Master folder reconciliation skipped: %s", exc)
            return
        for share_hex, entries in folder_ads.items():
            if share_hex in removed or share_hex in native_shares:
                continue
            remote_entries = [(dev, rec) for dev, rec in entries if dev != self_b32]
            if not remote_entries:
                continue
            remote_entries.sort(key=lambda item: int(item[1].get(b"time", 0)), reverse=True)
            _, latest = remote_entries[0]
            if latest.get(b"deleted") or b"native_id" in latest:
                # A native-bound advertisement can arrive before the global
                # record. Wait for the authoritative ID, never create a second.
                continue
            try:
                key = StandardKey(latest[b"secret"])
            except (ValueError, TypeError):
                continue
            if key.is_master or key.share.hex() != share_hex:
                continue
            raw_name = latest.get(b"name", b"")
            try:
                folder_name = local_folder_label(raw_name.decode("utf-8"))
            except (AttributeError, UnicodeError):
                folder_name = None
            folder_name = folder_name or share_hex[:12]
            with self.lock:
                if self.master_folder is not master:
                    return
                if any(f.key.share == key.share for f in self.folders.values()) or self._master_share_removed(key):
                    continue
                mode = self.default_sync_level
                options = dict(name=folder_name, hosts=master_cfg.hosts,
                               searchlan=master_cfg.searchlan, searchdht=master_cfg.searchdht,
                               usetracker=master_cfg.usetracker, relay=master_cfg.relay)
                try:
                    target = self.available_folder_path(folder_name, create=True) if mode else None
                except (ManagementError, OSError, ValueError) as exc:
                    log.warning("Could not reserve a directory for linked share %s: %s", folder_name, exc)
                    target = None
                if target is None:
                    self._add_disconnected_folder(key, **options)
                else:
                    try:
                        self.add_folder(str(target), key, force=False,
                                        selective=(mode == 1) and not key.is_ciphertext_only, **options)
                    except (ManagementError, OSError, ValueError) as exc:
                        log.warning("Could not auto-add linked share %s: %s", folder_name, exc)
                        self._add_disconnected_folder(key, **options)

    def init_master_folder(
        self, secret=None, *, identity_name=None, hosts=(), searchlan=True,
        searchdht=None, usetracker=None, relay=None, defaultsynclevel=None,
    ):
        with self.lock:
            if defaultsynclevel is not None:
                self.set_default_sync_level(defaultsynclevel)
            if secret:
                key = StandardKey(secret)
                if not key.is_master:
                    raise ValueError("Master identity linking requires an M share key")
                joining = True
            else:
                key = StandardKey.generate(master=True)
                joining = False
            if self.master_folder is not None:
                if self.master_folder.key.share == key.share:
                    return self.master_status()
                self.disconnect_master_folder()
            master_dir = self.store.directory / f".SyncUser{int(time.time())}"
            if master_dir.exists():
                master_dir = self.store.directory / f".SyncUser{int(time.time())}_{secrets.token_hex(4)}"
            master_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            if not joining:
                ident = generate_identity(identity_name or self.name)
                write_bencode_atomic(master_dir / "identity.dat", ident)
            config = FolderConfig(
                MASTER_FOLDER_ID, key.key.decode("ascii"),
                (identity_name or self.name).strip() or "Identity",
                str(master_dir), host_list(hosts),
                deletetotrash=False,
                searchlan=bool(searchlan),
                searchdht=self.default_use_dht if searchdht is None else bool(searchdht),
                usetracker=self.default_use_tracker if usetracker is None else bool(usetracker),
                relay=self.default_use_relay if relay is None else bool(relay),
                service=True,
            )
            self.store.put_folder(config, reset_index=True)
            self.master_folder = Folder(
                config, self.store, self.peer_id,
                ignore_symlinks=True, sync_extended_attributes=False,
            )
            self._publish_local_master_records()
            if config.searchlan:
                self.lan_wakeup.set()
            if config.searchdht and self.dht is not None:
                self.dht.wakeup.set()
            if config.usetracker and self.tracker is not None:
                self.tracker.wakeup.set()
            if config.relay and self.relay_pool is not None and self.relay_pool.endpoints():
                self.relay_pool.register_all()
            self.rescan(MASTER_FOLDER_ID)
            return self.master_status()

    def update_master_folder(
        self, *, hosts=None, searchlan=None, searchdht=None, usetracker=None, relay=None,
        defaultsynclevel=None, identity_name=None,
    ):
        with self.lock:
            if defaultsynclevel is not None:
                self.set_default_sync_level(defaultsynclevel)
            master = self.master_folder
            if master is None:
                raise ManagementError("Master identity folder is not configured", status=404)
            updates = {}
            if hosts is not None:
                updates["hosts"] = host_list(hosts)
            if searchlan is not None:
                updates["searchlan"] = bool(searchlan)
            if searchdht is not None:
                updates["searchdht"] = bool(searchdht)
            if usetracker is not None:
                updates["usetracker"] = bool(usetracker)
            if relay is not None:
                updates["relay"] = bool(relay)
            if identity_name is not None:
                clean = identity_name.strip()
                if not 1 <= len(clean) <= 255:
                    raise ValueError("Invalid identity name")
                updates["name"] = clean
                if master.config.path:
                    id_path = Path(master.config.path) / "identity.dat"
                    ident = read_bencode_file(id_path)
                    if ident is not None:
                        ident[b"name"] = clean.encode("utf-8")
                        write_bencode_atomic(id_path, ident)
            if updates:
                new_cfg = replace(master.config, **updates)
                master.configure(new_cfg)
                if new_cfg.searchlan:
                    self.lan_wakeup.set()
                if new_cfg.searchdht and self.dht is not None:
                    self.dht.wakeup.set()
                if new_cfg.usetracker and self.tracker is not None:
                    self.tracker.wakeup.set()
                if new_cfg.relay and self.relay_pool is not None and self.relay_pool.endpoints():
                    self.relay_pool.register_all()
            self.rescan(MASTER_FOLDER_ID)
            return self.master_status()

    def disconnect_master_folder(self):
        with self.lock:
            master = self.master_folder
            if master is None:
                return {"active": False, "status": -1, "defaultsynclevel": self.default_sync_level}
            if self.watcher is not None:
                self.watcher.forget(MASTER_FOLDER_ID)
            self.master_folder = None
            self.next_scan.pop(MASTER_FOLDER_ID, None)
            self.next_sync.pop(MASTER_FOLDER_ID, None)
            self.discoveries.pop(MASTER_FOLDER_ID, None)
            self.discovery_peer_ids.pop(MASTER_FOLDER_ID, None)
            self.tracker_peers.pop(MASTER_FOLDER_ID, None)
            self.dht_peers.pop(MASTER_FOLDER_ID, None)
            self.store.remove_folder(MASTER_FOLDER_ID)
            return {"active": False, "status": -1, "defaultsynclevel": self.default_sync_level}

    def master_status(self):
        with self.lock:
            master = self.master_folder
            def_level = self.default_sync_level
            if master is None:
                return {
                    "active": False, "status": -1, "isconnectedmodeinitialized": False,
                    "defaultsynclevel": def_level, "devices_count": 0, "peers_online": 0,
                }
            cfg = master.config
            key = master.key
            with master.lock:
                online_peers = sum(bool(p.get("online")) for p in master.peers.values())
                err = master.error or 0
        root = Path(cfg.path) if cfg.path else None
        identity, devices, _ = read_master_directory(root) if root and root.is_dir() else (None, {}, {})
        identity_name = ""
        if identity is not None and isinstance(identity.get(b"name"), bytes):
            identity_name = identity[b"name"].decode("utf-8", "replace")
        connected = identity is not None
        return {
            "active": True,
            "status": 2 if connected else 0,
            "isconnectedmodeinitialized": connected,
            "identity_name": identity_name,
            "secret": key.key.decode("ascii"),
            "rosecret": key.read_key,
            "encryptsecret": key.encrypt_key,
            "type": key.kind,
            "defaultsynclevel": def_level,
            "path": cfg.path or "",
            "known_hosts": list(cfg.hosts),
            "searchlan": cfg.searchlan,
            "searchdht": cfg.searchdht,
            "usetracker": cfg.usetracker,
            "relay": cfg.relay,
            "peers_online": online_peers,
            "devices_count": len(devices),
            "error": err,
        }

    def master_devices(self):
        with self.lock:
            master = self.master_folder
            if master is None or not master.config.path:
                return []
            root = Path(master.config.path)
            self_b32 = peer_id_base32(self.peer_id)
            with master.lock:
                online_b32 = set()
                for peer in master.peers.values():
                    if peer.get("online") and peer.get("id"):
                        with suppress(ValueError):
                            online_b32.add(peer_id_base32(bytes.fromhex(peer["id"])))
        _, devices, _ = read_master_directory(root)
        result = []
        for pid_b32, info in sorted(devices.items()):
            is_self = pid_b32 == self_b32
            name = info.get(b"name", b"").decode("utf-8", "replace") if isinstance(info.get(b"name"), bytes) else pid_b32
            result.append({
                "id": pid_b32,
                "name": name,
                "defaultsynclevel": int(info.get(b"def_mode", 0)),
                "devicetype": int(info.get(b"type", 2)),
                "syncversion": int(info.get(b"cur_version", 0)),
                "self": is_self,
                "online": is_self or (pid_b32 in online_b32),
                "lastseen": int(info.get(b"last_seen", 0)),
                "totalspace": int(info.get(b"total_space", 0)),
                "freespace": int(info.get(b"free_space", 0)),
                "usedbysync": int(info.get(b"used_by_sync", 0)),
                "disconnected": bool(info.get(b"disconnected", 0)),
            })
        return result

    def rename_master_device(self, peer_b32, new_name):
        peer_id_from_base32(peer_b32)
        clean = new_name.strip()
        if not 1 <= len(clean) <= 255:
            raise ValueError("Invalid device name")
        target_b32 = peer_b32.strip().upper()
        with self.lock:
            master = self.master_folder
            if master is None or not master.config.path:
                raise ManagementError("Master identity folder is not configured", status=404)
            root = Path(master.config.path)
            self_b32 = peer_id_base32(self.peer_id)
            if target_b32 == self_b32:
                self.store.set_setting("device_name", clean)
                self.name = clean
                self._publish_local_master_records()
            else:
                info_path = root / "devices" / target_b32 / "info.dat"
                info = read_bencode_file(info_path)
                if info is None:
                    raise ManagementError("Unknown linked device", status=404)
                info[b"name"] = clean.encode("utf-8")
                write_bencode_atomic(info_path, info)
            self.rescan(MASTER_FOLDER_ID)
        return next((d for d in self.master_devices() if d["id"] == target_b32), None)

    def _save_job(self, job, *, folder=None):
        self.store.put_job(job.id, job.to_dict(), folder=folder)
        self.transfer_jobs[job.id] = job
        return job

    def _get_job_record(self, job_id):
        with self.lock:
            job = self.transfer_jobs.get(str(job_id))
            if job is None:
                raise ManagementError("Unknown transfer job", status=404)
            return job

    def _forget_job_folder(self, job_id):
        # Caller holds self.lock.
        jfid = job_folder_id(job_id)
        folder = self.job_folders.pop(job_id, None)
        if self.watcher is not None:
            self.watcher.forget(jfid)
        self.next_scan.pop(jfid, None)
        self.next_sync.pop(jfid, None)
        self.discoveries.pop(jfid, None)
        self.discovery_peer_ids.pop(jfid, None)
        self.tracker_peers.pop(jfid, None)
        self.dht_peers.pop(jfid, None)
        return folder

    @staticmethod
    def _cleanup_job_staging(job):
        if job is not None and job.staging_path:
            with suppress(OSError):
                shutil.rmtree(job.staging_path)

    def _detach_job_folder(self, job_id, *, cleanup_staging=False):
        jfid = job_folder_id(job_id)
        with self.lock:
            folder = self._forget_job_folder(job_id)
            job = self.transfer_jobs.get(job_id)
        if folder is not None:
            with folder.receive_lock:
                with folder.lock:
                    folder.config = replace(folder.config, path=None, paused=True)
                self.store.remove_folder(jfid)
        else:
            self.store.remove_folder(jfid)
        if cleanup_staging:
            self._cleanup_job_staging(job)
        return folder

    def _publish_terminal_job(self, job, folder):
        # Caller holds self.lock and, when present, folder.receive_lock.
        # Persist the terminal state and registration removal together; do
        # not expose FINISHED to management while live progress can still
        # override the completed byte count or an active session can resume.
        self.store.put_job(job.id, job.to_dict(), detach_folder=True)
        if folder is not None:
            with folder.lock:
                folder.config = replace(folder.config, path=None, paused=True)
        self._forget_job_folder(job.id)
        self.transfer_jobs[job.id] = job

    def _expire_job(self, job_id, reason=""):
        with self.lock:
            folder = self.job_folders.get(job_id)
        # Reconciliation also takes the receive lock before taking the node
        # lock. An in-flight delivery must finish (or be expired) before the
        # terminal job state is visible, not deliver to a detached folder.
        with folder.receive_lock if folder is not None else nullcontext():
            with self.lock:
                job = self.transfer_jobs.get(job_id)
                if (job is None or job.state in (JOB_STATE_FINISHED, JOB_STATE_EXPIRED)
                        or self.job_folders.get(job_id) is not folder):
                    return
                updated = replace(job, state=JOB_STATE_EXPIRED, error=reason or job.error)
                self._publish_terminal_job(updated, folder)
        self._cleanup_job_staging(job)

    def _reconcile_job_folder(self, job_id):
        with self.lock:
            job = self.transfer_jobs.get(job_id)
            folder = self.job_folders.get(job_id)
        if job is None or folder is None:
            return
        now_ts = time.time()
        if job.expiration > 0 and now_ts > job.expiration:
            self._expire_job(job_id, "Transfer link expired")
            return
        if job.master:
            reason = source_files_modified(job.sources)
            if reason:
                self._expire_job(job_id, reason)
            return
        if job.state != JOB_STATE_WORKING:
            return
        finished_now = False
        with folder.receive_lock:
            with self.lock:
                cur = self.transfer_jobs.get(job_id)
                if cur is None or cur.state != JOB_STATE_WORKING or self.job_folders.get(job_id) is not folder:
                    return
                job = cur
            with folder.lock:
                if not folder.config.path:
                    return
                live_files = []
                all_ready = True
                for wire_p, rec in folder.records.items():
                    logical = folder.logical_main(rec.entry[b"main"])
                    if logical.get(b"state") != 1 or logical.get(b"type") != 1:
                        continue
                    disk_p = tuple(logical[b"path"])
                    size = int(logical.get(b"size", 0))
                    expected_hash = logical.get(b"hash")
                    if rec.stamp is None or wire_p in folder.partials:
                        all_ready = False
                        break
                    live_files.append((disk_p, size, expected_hash, rec.stamp))
                recv_root = Path(folder.config.path)
            if not live_files or not all_ready:
                return
            if job.total_files > 0 and len(live_files) < job.total_files:
                return
            try:
                if job.total_files <= 0:
                    raise ValueError("Transfer link must include a positive file count ('fc')")
                if len(live_files) != job.total_files:
                    raise ValueError("Transfer files do not match the advertised file count")
                if job.total_size > 0 and sum(size for _, size, _, _ in live_files) != job.total_size:
                    raise ValueError("Transfer files do not match the advertised total size")
                if self.transfer_job_verify_downloaded_files:
                    for disk_p, _, expected_hash, stamp in live_files:
                        if not verify_downloaded_file(recv_root, disk_p, expected_hash, folder.key, stamp=stamp):
                            raise ValueError("Transfer file failed verification before delivery")
                delivered = deliver_received_files(
                    recv_root,
                    Path(job.dest_path),
                    [(disk_p, size) for disk_p, size, _, _ in live_files],
                    fingerprints={disk_p: stamp for disk_p, _, _, stamp in live_files},
                )
            except (OSError, ValueError) as exc:
                with self.lock:
                    cur = self.transfer_jobs.get(job_id)
                    if cur is not None and cur.state == JOB_STATE_WORKING:
                        completed = exc.delivered if isinstance(exc, DeliveryError) else ()
                        updated = replace(cur, state=JOB_STATE_ERROR, error=str(exc), delivered_files=completed)
                        self._publish_terminal_job(updated, folder)
            else:
                with self.lock:
                    cur = self.transfer_jobs.get(job_id)
                    if cur is not None and cur.state == JOB_STATE_WORKING:
                        total_bytes = sum(item["size"] for item in delivered)
                        updated = replace(
                            cur,
                            state=JOB_STATE_FINISHED,
                            finish_time=int(time.time()),
                            total_size=total_bytes or cur.total_size,
                            total_files=len(delivered) or cur.total_files,
                            delivered_files=delivered,
                            error="",
                        )
                        self._publish_terminal_job(updated, folder)
                        finished_now = True
        if finished_now:
            self._cleanup_job_staging(job)

    def _check_transfer_jobs(self):
        with self.lock:
            active_ids = [
                jid for jid, job in self.transfer_jobs.items()
                if job.state in (JOB_STATE_WORKING, JOB_STATE_SEEDING)
            ]
        for jid in active_ids:
            self._reconcile_job_folder(jid)

    def _job_view(self, job):
        with self.lock:
            folder = self.job_folders.get(job.id)
        peers_online = 0
        progress = 100 if job.state == JOB_STATE_FINISHED else 0
        downloaded_bytes = job.total_size if job.state == JOB_STATE_FINISHED else 0
        error = job.error
        if folder is not None:
            with folder.lock:
                peers_online = sum(bool(p.get("online")) for p in folder.peers.values())
                if not error and folder.error:
                    error = folder.error
                if not job.master:
                    live_total = 0
                    live_done = 0
                    for wire_p, rec in folder.records.items():
                        logical = folder.logical_main(rec.entry[b"main"])
                        if logical.get(b"state") != 1 or logical.get(b"type") != 1:
                            continue
                        sz = int(logical.get(b"size", 0))
                        live_total += sz
                        if rec.stamp is not None and wire_p not in folder.partials:
                            live_done += sz
                    denom = live_total or job.total_size
                    downloaded_bytes = live_done
                    if denom > 0:
                        progress = min(99, int(live_done * 100 // denom))
                elif job.state == JOB_STATE_SEEDING:
                    progress = 100
        return {
            "id": job.id,
            "name": job.name,
            "master": job.master,
            "type": job.job_type,
            "state": job.state,
            "state_version": JOB_STATE_VERSION,
            "path": job.dest_path,
            "ttl": job.ttl,
            "expiration": job.expiration,
            "expired": job.state == JOB_STATE_EXPIRED or (job.expiration > 0 and time.time() > job.expiration),
            "created_at": job.created_at,
            "finish_time": job.finish_time,
            "size": job.total_size,
            "downloaded": downloaded_bytes,
            "files_count": job.total_files,
            "progress": progress,
            "tree_hash": job.tree_hash,
            "link": job.link,
            "peers_online": peers_online,
            "known_hosts": list(job.hosts),
            "usehosts": job.usehosts,
            "searchlan": job.searchlan,
            "searchdht": job.searchdht,
            "usetracker": job.usetracker,
            "relay": job.relay,
            "delivered_files": list(job.delivered_files),
            "error": error or 0,
        }

    def file_job_path(self):
        with self.lock:
            return {"path": self.files_default_path, "show_always": self.files_default_show_always}

    def set_file_job_path(self, raw_path, *, show_always=None):
        directory = str(self.path(raw_path, existing=True))
        with self.lock:
            self.files_default_path = directory
            self.store.set_setting("files_default_path", directory)
            if show_always is not None:
                self.set_file_job_prompt(show_always)
            return self.file_job_path()

    def set_file_job_prompt(self, show_always):
        with self.lock:
            self.store.set_setting("files_default_show_always", show_always)
            self.files_default_show_always = show_always

    def set_share_file_ttl(self, ttl):
        ttl = validate_share_file_ttl(ttl)
        with self.lock:
            self.share_file_ttl = ttl
            self.store.set_setting("share_file_ttl", ttl)
            return ttl

    def add_master_job(
        self, *, name=None, hosts=(), searchlan=True, searchdht=None,
        usetracker=None, relay=None, ttl=None, version=4,
    ):
        ttl_val = self.share_file_ttl if ttl is None else int(ttl)
        if ttl_val < 0 or ttl_val > MAX_SHARE_FILE_TTL:
            raise ValueError(f"ttl must be between 0 and {MAX_SHARE_FILE_TTL} seconds")
        key = StandardKey.generate(version=version)
        with self.lock:
            jid = str(secrets.randbits(63))
            while jid in self.transfer_jobs:
                jid = str(secrets.randbits(63))
            staging = str(self.store.directory / ".TransferJobs" / jid / "staging")
            now_ts = int(time.time())
            job = TransferJobRecord(
                id=jid,
                master=True,
                job_type=JOB_TYPE_MASTER_SHARE_FILES,
                state=JOB_STATE_WAITING_COMMIT,
                name=(name or "").strip(),
                key=key.key.decode("ascii"),
                dest_path="",
                staging_path=staging,
                created_at=now_ts,
                ttl=ttl_val,
                expiration=(now_ts + ttl_val) if ttl_val > 0 else 0,
                hosts=host_list(hosts),
                searchlan=bool(searchlan),
                searchdht=self.default_use_dht if searchdht is None else bool(searchdht),
                usetracker=self.default_use_tracker if usetracker is None else bool(usetracker),
                relay=self.default_use_relay if relay is None else bool(relay),
            )
            self._save_job(job)
            return self._job_view(job)

    def add_path_to_job(self, job_id, raw_path):
        target = self.path(raw_path)
        if not target.exists():
            raise ManagementError("Source file or directory does not exist", status=404)
        if target.is_relative_to(self.store.directory) or self.store.directory.is_relative_to(target):
            raise ManagementError("Source path overlaps daemon storage", code=202)
        with self.lock:
            job = self._get_job_record(job_id)
            if not job.master:
                raise ManagementError("Only sender jobs can attach source files", status=400)
            if job.state != JOB_STATE_WAITING_COMMIT:
                raise ManagementError("Cannot add paths after the transfer job has been committed", status=409)
            src_str = str(target)
            if any(item["src_path"] == src_str for item in job.sources):
                return {"id": job.id, "result": True, "path": src_str, "files_count": len(job.sources)}
            size = target.stat().st_size if target.is_file() else 0
            entry = {
                "src_path": src_str,
                "tree_path": target.name,
                "is_dir": target.is_dir(),
                "size": size,
                "files": [],
            }
            sources = (*job.sources, entry)
            job_name = job.name
            if not job_name:
                job_name = target.name
            elif len(sources) > 1 and job_name == job.sources[0]["tree_path"]:
                job_name = f"{job.sources[0]['tree_path']} (+{len(sources) - 1})"
            dest_path = job.dest_path or str(target.parent)
            updated = replace(job, sources=sources, name=job_name, dest_path=dest_path)
            self._save_job(updated)
            return {"id": updated.id, "result": True, "path": src_str, "files_count": len(sources)}

    def commit_master_job(self, job_id, *, way="app-menu", bulk=None, hosts=None):
        with self.lock:
            job = self._get_job_record(job_id)
            if not job.master:
                raise ManagementError("Only sender jobs can be committed", status=400)
            if job.state == JOB_STATE_SEEDING and job.link:
                return self._job_view(job)
            if job.state != JOB_STATE_WAITING_COMMIT:
                raise ManagementError("Transfer job is not awaiting commit", status=409)
            sources = job.sources
            staging_dir = Path(job.staging_path)
        updated_sources, total_size, total_files, tree_hash = stage_source_paths(sources, staging_dir)
        key = StandardKey(job.key)
        now_ts = int(time.time())
        expiration = (now_ts + job.ttl) if job.ttl > 0 else 0
        link_hosts = host_list(hosts) if hosts is not None else job.hosts
        name = job.name or (updated_sources[0]["tree_path"] if len(updated_sources) == 1 else f"{len(updated_sources)} files")
        link = encode_job_link(
            name=name,
            secret=key.read_key,
            job_id=job.id,
            size=total_size,
            expiration=expiration,
            files_count=total_files,
            hosts=link_hosts,
            job_type=job.job_type,
            link_domain=self.link_url,
        )
        jfid = job_folder_id(job.id)
        fcfg = FolderConfig(
            jfid,
            job.key,
            name,
            str(staging_dir),
            job.hosts,
            usehosts=job.usehosts,
            deletetotrash=False,
            searchlan=job.searchlan,
            searchdht=job.searchdht,
            usetracker=job.usetracker,
            relay=job.relay,
            service=True,
        )
        with self.lock:
            updated = replace(
                job,
                state=JOB_STATE_SEEDING,
                name=name,
                expiration=expiration,
                total_size=total_size,
                total_files=total_files,
                tree_hash=tree_hash,
                sources=updated_sources,
                link=link,
                error="",
            )
            self._save_job(updated, folder=fcfg)
            jfolder = Folder(
                fcfg, self.store, self.peer_id,
                ignore_symlinks=True, sync_extended_attributes=False,
            )
            jfolder.scan()
            self.job_folders[job.id] = jfolder
            if fcfg.searchlan:
                self.lan_wakeup.set()
            if fcfg.searchdht and self.dht is not None:
                self.dht.wakeup.set()
            if fcfg.usetracker and self.tracker is not None:
                self.tracker.wakeup.set()
            if fcfg.relay and self.relay_pool is not None and self.relay_pool.endpoints():
                self.relay_pool.register_all()
            self.rescan(jfid)
            return self._job_view(updated)

    def set_job_ttl(self, job_id, ttl):
        ttl_val = int(ttl)
        if ttl_val < 0 or ttl_val > MAX_SHARE_FILE_TTL:
            raise ValueError(f"ttl must be between 0 and {MAX_SHARE_FILE_TTL} seconds")
        with self.lock:
            job = self._get_job_record(job_id)
            if not job.master:
                raise ManagementError("Only sender jobs can change TTL", status=400)
            if job.state in (JOB_STATE_EXPIRED, JOB_STATE_FINISHED):
                raise ManagementError("Cannot update TTL on a finished or expired job", status=409)
            now_ts = int(time.time())
            expiration = (now_ts + ttl_val) if ttl_val > 0 else 0
            link = job.link
            if job.state == JOB_STATE_SEEDING:
                key = StandardKey(job.key)
                link_hosts = parse_transfer_link(job.link)["hosts"] if job.link else job.hosts
                link = encode_job_link(
                    name=job.name,
                    secret=key.read_key,
                    job_id=job.id,
                    size=job.total_size,
                    expiration=expiration,
                    files_count=job.total_files,
                    hosts=link_hosts,
                    job_type=job.job_type,
                    link_domain=self.link_url,
                )
            updated = replace(job, ttl=ttl_val, expiration=expiration, link=link)
            self._save_job(updated)
            return self._job_view(updated)

    def create_folder_link(self, fid, *, readonly=True, hosts=()):
        if fid in self.advanced.configs:
            if not readonly or hosts:
                raise ManagementError("Advanced links require owner approval and do not carry addresses", status=400)
            return {"link": self.advanced.invite(fid)["invite"], "readonly": True}
        if not self.link_url:
            raise ManagementError("Configure link_url to create a browser link", status=409)
        folder = self.folder(fid)
        with folder.lock:
            if not folder.config.path or folder.key.is_master or folder.key.is_ciphertext_only:
                raise ManagementError("This folder cannot be shared by link", status=400)
            if not readonly and folder.key.signer is None:
                raise ManagementError("Only a write key can create a read/write link", status=403)
            key = folder.key.read_key if readonly else folder.key.key.decode("ascii")
            return {"link": encode_folder_link(self.link_url, folder.config.name, key, hosts=host_list(hosts)),
                    "readonly": readonly}

    def create_job_link(self, job_id, *, name=None, hosts=None):
        with self.lock:
            job = self._get_job_record(job_id)
            if not job.master:
                raise ManagementError("Only sender jobs can generate share links", status=400)
            if job.state != JOB_STATE_SEEDING:
                raise ManagementError("Transfer job must be committed and active to generate a link", status=409)
            if job.expiration > 0 and time.time() > job.expiration:
                self._expire_job(job.id, "Transfer link expired")
                raise ManagementError("Transfer job has expired", status=410)
            key = StandardKey(job.key)
            final_name = (name or job.name).strip() or job.name
            if hosts is not None:
                link_hosts = host_list(hosts)
            elif job.link:
                link_hosts = parse_transfer_link(job.link)["hosts"]
            else:
                link_hosts = job.hosts
            link = encode_job_link(
                name=final_name,
                secret=key.read_key,
                job_id=job.id,
                size=job.total_size,
                expiration=job.expiration,
                files_count=job.total_files,
                hosts=link_hosts,
                job_type=job.job_type,
                link_domain=self.link_url,
            )
            updated = replace(job, name=final_name, link=link)
            self._save_job(updated)
            return {"id": updated.id, "name": final_name, "link": link, "ttl": updated.ttl, "expiration": updated.expiration}

    def parse_job_link(self, raw_link):
        info = parse_transfer_link(raw_link)
        with self.lock:
            default_path = self.files_default_path
            show_always = self.files_default_show_always
        return {
            **info,
            "hosts": list(info["hosts"]),
            "default_path": default_path,
            "show_always": show_always,
        }

    def add_slave_job(
        self, raw_link, dest_path=None, *, hosts=(), searchlan=True,
        searchdht=None, usetracker=None, relay=None,
    ):
        info = parse_transfer_link(raw_link)
        if info["expired"]:
            raise ManagementError("Transfer link has expired", status=410)
        if info["files_count"] <= 0:
            raise ManagementError("Transfer link must include a positive file count ('fc')", status=400)
        target_dir = self.path(dest_path or self.files_default_path)
        if target_dir.is_relative_to(self.store.directory) or self.store.directory.is_relative_to(target_dir):
            raise ManagementError("Destination path overlaps daemon storage", code=202)
        with open_directory(target_dir.anchor, target_dir.parts[1:], create=True):
            pass
        merged_hosts = host_list((*info["hosts"], *host_list(hosts)))
        with self.lock:
            jid = str(secrets.randbits(63))
            while jid in self.transfer_jobs:
                jid = str(secrets.randbits(63))
            recv_dir = self.store.directory / ".TransferJobs" / jid / "recv"
            recv_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            now_ts = int(time.time())
            ttl = max(0, info["expiration"] - now_ts) if info["expiration"] > 0 else 0
            jfid = job_folder_id(jid)
            fcfg = FolderConfig(
                jfid,
                info["secret"],
                info["name"],
                str(recv_dir),
                merged_hosts,
                usehosts=True,
                deletetotrash=False,
                override=True,
                searchlan=bool(searchlan),
                searchdht=self.default_use_dht if searchdht is None else bool(searchdht),
                usetracker=self.default_use_tracker if usetracker is None else bool(usetracker),
                relay=self.default_use_relay if relay is None else bool(relay),
                service=True,
            )
            job = TransferJobRecord(
                id=jid,
                master=False,
                job_type=JOB_TYPE_SLAVE_SHARE_FILES,
                state=JOB_STATE_WORKING,
                name=info["name"],
                key=info["secret"],
                dest_path=str(target_dir),
                staging_path=str(recv_dir),
                created_at=now_ts,
                ttl=ttl,
                expiration=info["expiration"],
                total_size=info["size"],
                total_files=info["files_count"],
                hosts=merged_hosts,
                searchlan=fcfg.searchlan,
                searchdht=fcfg.searchdht,
                usetracker=fcfg.usetracker,
                relay=fcfg.relay,
                link=raw_link.strip(),
            )
            self._save_job(job, folder=fcfg)
            jfolder = Folder(
                fcfg, self.store, self.peer_id,
                ignore_symlinks=True, sync_extended_attributes=False,
            )
            self.job_folders[jid] = jfolder
            if fcfg.searchlan:
                self.lan_wakeup.set()
            if fcfg.searchdht and self.dht is not None:
                self.dht.wakeup.set()
            if fcfg.usetracker and self.tracker is not None:
                self.tracker.wakeup.set()
            if fcfg.relay and self.relay_pool is not None and self.relay_pool.endpoints():
                self.relay_pool.register_all()
            self.rescan(jfid)
            return self._job_view(job)

    def list_jobs(self):
        self._check_transfer_jobs()
        with self.lock:
            records = sorted(self.transfer_jobs.values(), key=lambda j: j.created_at, reverse=True)
        return [self._job_view(job) for job in records]

    def get_job(self, job_id):
        self._check_transfer_jobs()
        return self._job_view(self._get_job_record(job_id))

    def job_files(self, job_id):
        job = self._get_job_record(job_id)
        if job.master:
            return [
                {"path": item["src_path"], "name": item["tree_path"], "size": item["size"], "is_dir": item["is_dir"]}
                for item in job.sources
            ]
        if job.delivered_files:
            return [
                {"path": item["dest_path"], "name": item["tree_path"], "size": item["size"], "is_dir": False}
                for item in job.delivered_files
            ]
        with self.lock:
            folder = self.job_folders.get(job.id)
        if folder is None:
            return []
        result = []
        with folder.lock:
            for rec in folder.records.values():
                logical = folder.logical_main(rec.entry[b"main"])
                if logical.get(b"state") != 1 or logical.get(b"type") != 1:
                    continue
                rel = "/".join(os.fsdecode(p) for p in logical[b"path"])
                result.append({"path": rel, "name": rel, "size": int(logical.get(b"size", 0)), "is_dir": False})
        return result

    def job_prefs(self, job_id):
        job = self._get_job_record(job_id)
        return {
            "relay": job.relay,
            "usetracker": job.usetracker,
            "searchlan": job.searchlan,
            "searchdht": job.searchdht,
            "usehosts": job.usehosts,
        }

    def set_job_prefs(self, job_id, **settings):
        allowed = {"relay", "usetracker", "searchlan", "searchdht", "usehosts"}
        updates = {k: bool(v) for k, v in settings.items() if k in allowed}
        with self.lock:
            job = self._get_job_record(job_id)
            updated = replace(job, **updates)
            self._save_job(updated)
            folder = self.job_folders.get(job_id)
            if folder is not None and updates:
                new_cfg = replace(folder.config, **updates)
                folder.configure(new_cfg)
                if new_cfg.searchlan:
                    self.lan_wakeup.set()
                if new_cfg.searchdht and self.dht is not None:
                    self.dht.wakeup.set()
                if new_cfg.usetracker and self.tracker is not None:
                    self.tracker.wakeup.set()
                if new_cfg.relay and self.relay_pool is not None and self.relay_pool.endpoints():
                    self.relay_pool.register_all()
                self.rescan(new_cfg.id)
        return self.job_prefs(job_id)

    def job_known_hosts(self, job_id):
        return list(self._get_job_record(job_id).hosts)

    def set_job_known_hosts(self, job_id, hosts):
        cleaned = host_list(hosts)
        with self.lock:
            job = self._get_job_record(job_id)
            updated = replace(job, hosts=cleaned)
            self._save_job(updated)
            folder = self.job_folders.get(job_id)
            if folder is not None:
                folder.configure(replace(folder.config, hosts=cleaned))
                self.rescan(folder.config.id)
        return list(cleaned)

    def remove_job(self, job_id):
        with self.lock:
            job = self._get_job_record(job_id)
            self.transfer_jobs.pop(job.id, None)
            self.store.remove_job(job.id)
        self._detach_job_folder(job.id, cleanup_staging=False)
        job_root = self.store.directory / ".TransferJobs" / job.id
        if job_root.exists():
            with suppress(OSError):
                shutil.rmtree(job_root)
        return {"id": job.id}

    def rescan(self, fid=None):
        with self.lock:
            if fid is None:
                for folder_id in self.folders:
                    self.next_scan[folder_id] = 0
                if self.master_folder is not None:
                    self.next_scan[MASTER_FOLDER_ID] = 0
                for jfolder in self.job_folders.values():
                    self.next_scan[jfolder.config.id] = 0
            else:
                self.next_scan[fid] = 0
            self.changed.set()

    def files_changed(self, folders):
        with self.lock:
            deadline = time.monotonic() + 0.25
            for fid in folders:
                self.next_scan[fid] = min(self.next_scan.get(fid, 0), deadline)
            self.changed.set()

    def set_pause(self, paused):
        with self.lock:
            self.store.set_setting("paused", paused)
            self.manual_paused = paused
            self._refresh_transfer_policy()
            if not self.paused:
                self.next_scan.clear()
                self.next_sync.clear()
            self.changed.set()

    def pause_status(self):
        with self.lock:
            sources = [number for number, active in ((1, self.manual_paused), (4, self.schedule_paused)) if active]
            return {"paused": self.paused, "sources": sources}

    def set_rates(self, **rates):
        with self.lock:
            updated = {**self.rates, **rates}
            self.store.set_setting("transfer_rates", updated)
            self.rates = updated
            self._refresh_transfer_policy()

    def weekly_schedule(self):
        with self.lock:
            return self.schedule_enabled, [asdict(rule) for rule in self.rules]

    def set_weekly_schedule(self, enabled, values):
        rules = schedule_rules(values)
        with self.lock:
            self.store.set_setting("weekly_schedule", {"enabled": enabled, "rules": [asdict(rule) for rule in rules]})
            self.schedule_enabled = enabled
            self.rules = rules
            self._refresh_transfer_policy()

    def _refresh_transfer_policy(self):
        policy = effective_policy(
            self.schedule_enabled, self.rules, localtime, self.rates["dlrate"],
            self.rates["ulrate"], self.manual_paused,
        )
        download, upload = policy.download, policy.upload
        self.schedule_paused = policy.schedule_paused
        paused = policy.paused
        directions_changed = (download == 0, upload == 0) != (self.download.limit == 0, self.upload.limit == 0)
        if not self.paused and (paused or directions_changed):
            self.interrupt_peers()
        if not paused and (self.paused or directions_changed):
            for folder in self._all_folders():
                folder.notify_sync()
            self.next_scan.clear()
            self.next_sync.clear()
            self.changed.set()
        self.paused = paused
        self.download.set_limit(download)
        self.upload.set_limit(upload)

    def select_file(self, fid, raw, selected, *, remove=False):
        folder = self.folder(fid)
        if folder.key.is_ciphertext_only:
            raise ManagementError("Selective sync is unavailable for ciphertext-only F shares", status=400)
        name = raw.strip("/")
        relative = tuple(os.fsencode(part) for part in name.split("/"))
        if not is_sync_path(relative):
            raise ValueError("Invalid path in share")
        with folder.receive_lock, folder.lock:
            config = folder.config
            if config.path is None or not config.selective:
                raise ManagementError("File selection requires a connected selective folder")
            if remove and selected:
                raise ManagementError("Removal requires download=false")
            if remove and folder.key.signer is None:
                raise ManagementError("Deleting for all peers requires the read/write key", status=403)
            include = set(config.selected)
            exclude = set(config.excluded)
            if selected:
                include.add(name)
                exclude.discard(name)
            else:
                include = {item for item in include if item != name and not item.startswith(name + "/")}
                exclude.add(name)
                if not remove:
                    self.evict(folder, relative)
            updated = replace(config, selected=tuple(sorted(include)), excluded=tuple(sorted(exclude)))
            if remove:
                folder.remove_selected_file(relative, updated)
            else:
                folder.configure(updated)
        self.rescan(fid)

    def evict(self, folder, prefix=()):
        config = folder.config
        root = Path(config.path)
        # A paused folder has not scanned a newly edited IgnoreList.
        # Consult current rules before removing any local copy.
        rules = IgnoreRules.read(root)
        # The callers hold receive_lock before lock, so no scheduled scan or
        # incoming file can interleave with the local eviction.
        records = folder.records
        attributes = {}
        for attr_path, record in records.items():
            if record.entry[b"main"][b"type"] == 5 and record.stamp is not None:
                attributes.setdefault(attr_path[:-1], {})[attr_path] = FileRecord(record.entry)
        for wire_p, record in records.items():
            logical = folder.logical_main(record.entry[b"main"])
            disk_p = tuple(logical[b"path"])
            if (disk_p[:len(prefix)] != prefix or record.stamp is None or logical[b"type"] != 1
                    or logical[b"state"] != 1 or not folder.visible(disk_p)
                    or rules.excludes(disk_p)):
                continue
            target = destination(root, disk_p)
            if disk_stamp(target) != record.stamp:
                continue
            if config.deletetotrash:
                folder.archive_file(root, disk_p, record.stamp, "evict")
                if disk_stamp(target) != record.stamp:
                    raise OSError("File changed while archiving its current version")
            # Persist the absence of a local observation before unlinking.
            # An I/O failure or a crash after unlink must never leave a
            # fingerprint that a later scan could mistake for a deletion.
            # Attributes must lose their observations in the same commit.
            folder.commit({wire_p: FileRecord(record.entry), **attributes.get(wire_p, {})})
            if disk_stamp(target) != record.stamp:
                raise OSError("File changed before local eviction")
            target.unlink()

    @staticmethod
    def _observed_selection(folder):
        """Select already downloaded, live regular files, not future children."""
        selected = []
        for record in folder.records.values():
            if record.stamp is None:
                continue
            logical = folder.logical_main(record.entry[b"main"])
            disk_p = tuple(logical[b"path"])
            if logical[b"type"] == 1 and logical[b"state"] == 1 and folder.visible(disk_p):
                selected.append(os.fsdecode(b"/".join(disk_p)))
        return tuple(sorted(selected))

    def set_selective(self, fid, enabled, *, clear=False):
        folder = self.folder(fid)
        if enabled and folder.key.is_ciphertext_only:
            raise ManagementError("Selective sync is unavailable for ciphertext-only F shares", status=400)
        with folder.receive_lock, folder.lock:
            config = folder.config
            if config.path is None:
                raise ManagementError("The folder is disconnected")
            selected = config.selected
            if enabled and clear:
                self.evict(folder)
                selected = ()
            elif enabled and not config.selective:
                selected = self._observed_selection(folder)
                config = replace(config, excluded=())
            folder.configure(replace(config, selective=enabled, selected=selected))
        self.rescan(fid)


def serve_main(args):
    from .http_api import ManagementServer
    from .startup_config import read_config, validate_startup_config

    config = {}
    if args.config:
        config = read_config(args.config)
        validate_startup_config(config)
    web = dict(config.get("webui", {}))
    if args.http is not None:
        web["listen"] = args.http
    if args.listen is not None:
        config["listening_address"], config["listening_port"] = endpoint(args.listen, allow_zero=True)
    if args.interval is not None:
        config["folder_rescan_interval"] = args.interval
    if args.max_parallel_peers is not None:
        config["max_parallel_peers"] = args.max_parallel_peers
    if args.link_url is not None:
        config["link_url"] = args.link_url
    elif args.link_domain is not None:
        config["link_url"] = args.link_domain
    require_standard_tls_psk()
    store = Store(args.storage or config.get("storage_path", ".rustle-sync"),
                  protection=getattr(args, "storage_protection", "auto"))
    node = None
    try:
        node = Node(store, config)
        with ManagementServer(endpoint(web.get("listen", "127.0.0.1:8888"), allow_zero=True), node, web) as http:
            stop_requested = install_handlers()
            node.start()
            worker = Thread(target=http.serve_forever, name="rustle-sync-http", daemon=True)
            worker.start()
            print(f"Management HTTP {format_host_port(http.server_address[0], http.server_address[1])}", flush=True)
            print(f"Peer TCP {format_host_port(node.peer_server.server_address[0], node.peer_port)}", flush=True)
            wait_for_stop(node.stopping, stop_requested)
            http.shutdown()
            worker.join()
    finally:
        if node is not None:
            node.close()
        store.close()
