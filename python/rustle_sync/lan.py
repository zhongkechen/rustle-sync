# SPDX-License-Identifier: MPL-2.0

"""IPv4 and IPv6 LAN announcements for standard shares."""

from contextlib import contextmanager, suppress
import ctypes
import ipaddress
import logging
from pathlib import Path
import select
import socket
import struct
import sys
import time

if sys.platform != "win32":
    import fcntl
else:
    from . import windows_adapters

from .codec import decode, encode
from .nat import route_snapshot


PREFIX = b"RESSN\x00"
GROUP = "239.192.0.0"
GROUP6 = "ff08::f:5f:1c:6f"
PORT = 3838
MODE_DISABLED = 0
MODE_MULTICAST = 1
MODE_BROADCAST = 2
MODE_BOTH = 3
log = logging.getLogger(__name__)


class _DarwinSockAddr(ctypes.Structure):
    _fields_ = [
        ("sa_len", ctypes.c_uint8),
        ("sa_family", ctypes.c_uint8),
        ("sa_data", ctypes.c_char * 14),
    ]


class _DarwinSockAddrIn(ctypes.Structure):
    _fields_ = [
        ("sin_len", ctypes.c_uint8),
        ("sin_family", ctypes.c_uint8),
        ("sin_port", ctypes.c_uint16),
        ("sin_addr", ctypes.c_ubyte * 4),
        ("sin_zero", ctypes.c_char * 8),
    ]


class _DarwinSockAddrIn6(ctypes.Structure):
    _fields_ = [
        ("sin6_len", ctypes.c_uint8),
        ("sin6_family", ctypes.c_uint8),
        ("sin6_port", ctypes.c_uint16),
        ("sin6_flowinfo", ctypes.c_uint32),
        ("sin6_addr", ctypes.c_ubyte * 16),
        ("sin6_scope_id", ctypes.c_uint32),
    ]


class _DarwinIfAddrs(ctypes.Structure):
    pass


_DarwinIfAddrs._fields_ = [
    ("ifa_next", ctypes.POINTER(_DarwinIfAddrs)),
    ("ifa_name", ctypes.c_char_p),
    ("ifa_flags", ctypes.c_uint),
    ("ifa_addr", ctypes.POINTER(_DarwinSockAddr)),
    ("ifa_netmask", ctypes.POINTER(_DarwinSockAddr)),
    ("ifa_dstaddr", ctypes.POINTER(_DarwinSockAddr)),
    ("ifa_data", ctypes.c_void_p),
]

_DARWIN_IFF_UP = 0x1
_DARWIN_IFF_BROADCAST = 0x2


def _darwin_ifaddrs():
    """Return `(ipv4_entries, ipv6_entries)` using macOS `getifaddrs`."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.getifaddrs.argtypes = (ctypes.POINTER(ctypes.POINTER(_DarwinIfAddrs)),)
    libc.getifaddrs.restype = ctypes.c_int
    libc.freeifaddrs.argtypes = (ctypes.POINTER(_DarwinIfAddrs),)
    libc.freeifaddrs.restype = None

    head = ctypes.POINTER(_DarwinIfAddrs)()
    if libc.getifaddrs(ctypes.byref(head)) != 0:
        return [], []
    ipv4 = []
    ipv6 = []
    try:
        current = head
        while current:
            item = current.contents
            current = item.ifa_next
            if not (item.ifa_flags & _DARWIN_IFF_UP) or not item.ifa_name or not item.ifa_addr:
                continue
            name = item.ifa_name.decode("ascii", errors="ignore")
            family = item.ifa_addr.contents.sa_family
            if family == socket.AF_INET:
                addr_in = ctypes.cast(item.ifa_addr, ctypes.POINTER(_DarwinSockAddrIn)).contents
                addr_bytes = bytes(addr_in.sin_addr)
                bcast_bytes = None
                if (item.ifa_flags & _DARWIN_IFF_BROADCAST) and item.ifa_dstaddr:
                    if item.ifa_dstaddr.contents.sa_family == socket.AF_INET:
                        dst = ctypes.cast(item.ifa_dstaddr, ctypes.POINTER(_DarwinSockAddrIn)).contents
                        bcast_bytes = bytes(dst.sin_addr)
                ipv4.append((name, addr_bytes, bcast_bytes))
            elif family == socket.AF_INET6:
                addr_in6 = ctypes.cast(item.ifa_addr, ctypes.POINTER(_DarwinSockAddrIn6)).contents
                raw = bytearray(addr_in6.sin6_addr)
                # macOS embeds the KAME scope index in bytes 2..4 of link-local/interface-local IPv6.
                if raw[0] == 0xFE and (raw[1] & 0xC0) == 0x80:
                    raw[2] = 0
                    raw[3] = 0
                try:
                    if_index = socket.if_nametoindex(name)
                except OSError:
                    continue
                ipv6.append((ipaddress.IPv6Address(bytes(raw)), if_index, name))
    finally:
        libc.freeifaddrs(head)
    return ipv4, ipv6


def _iface_addr(sock, ifname, request):
    try:
        result = fcntl.ioctl(sock.fileno(), request, struct.pack("256s", ifname.encode()[:15]))
    except OSError:
        return None
    return result[20:24]


def _is_usable_ipv4(address_bytes, *, allow_loopback=False):
    addr = ipaddress.IPv4Address(address_bytes)
    if addr.is_link_local:  # Exclude IPv4 link-local addresses from the LAN candidate list.
        return False
    if addr.is_loopback and not allow_loopback:
        return False
    return not addr.is_unspecified


def _is_usable_ipv6(addr: ipaddress.IPv6Address, *, allow_loopback=False):
    if addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        # Exclude IPv6 link-local, multicast, and unspecified addresses.
        return False
    if addr.is_loopback and not allow_loopback:
        return False
    return True


def _proc_if_inet6(path: str | Path = "/proc/net/if_inet6"):
    """Yield `(IPv6Address, if_index, if_name)` tuples from Linux /proc/net/if_inet6."""
    try:
        lines = Path(path).read_text(encoding="ascii", errors="ignore").splitlines()
    except OSError:
        return
    for line in lines:
        parts = line.split()
        if len(parts) < 6 or len(parts[0]) != 32:
            continue
        try:
            addr = ipaddress.IPv6Address(bytes.fromhex(parts[0]))
            if_index = int(parts[1], 16)
        except ValueError:
            continue
        yield addr, if_index, parts[5]


def _system_ipv6_interfaces():
    if sys.platform == "win32":
        try:
            return [(a.address, a.index, a.name) for a in windows_adapters.addresses() if a.address.version == 6]
        except OSError:
            return []
    if sys.platform == "darwin":
        _, ipv6 = _darwin_ifaddrs()
        return ipv6
    return list(_proc_if_inet6())


def _loopback_if_index():
    for name in ("lo", "lo0"):
        with suppress(OSError):
            return socket.if_nametoindex(name)
    return None


def resolve_bind_interface(bind_interface, sock=None):
    """Resolve `bind_interface` (IPv4 literal or interface name) to packed 4-byte IPv4."""
    if not bind_interface:
        return None
    if sys.platform == "win32":
        try:
            selected = windows_adapters.select(windows_adapters.addresses(), bind_interface, False)
        except OSError:
            selected = None
        if selected is None:
            raise ValueError(f"Unknown or ambiguous IPv4 interface: {bind_interface!r}")
        return selected.address.packed
    try:
        return ipaddress.IPv4Address(bind_interface).packed
    except ValueError:
        pass
    if sys.platform == "darwin":
        if bind_interface in ("lo", "lo0"):
            return socket.inet_aton("127.0.0.1")
        ipv4, _ = _darwin_ifaddrs()
        for name, addr_bytes, _ in ipv4:
            if name == bind_interface:
                return addr_bytes
        raise ValueError(f"Unknown or unconfigured IPv4 interface: {bind_interface!r}")
    owned = sock is None
    if owned:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        addr = _iface_addr(sock, bind_interface, 0x8915)  # SIOCGIFADDR
        if addr is None:
            raise ValueError(f"Unknown or unconfigured IPv4 interface: {bind_interface!r}")
        return addr
    finally:
        if owned:
            sock.close()


def resolve_bind_interface6(bind_interface):
    """Resolve `bind_interface` (IPv6 literal or interface name) to `(ipv6_str, if_index)`."""
    if not bind_interface:
        return None
    if sys.platform == "win32":
        try:
            selected = windows_adapters.select(windows_adapters.addresses(), bind_interface, True)
        except OSError:
            selected = None
        return (str(selected.address), selected.index) if selected is not None else None
    clean = bind_interface.strip().strip("[]")
    scope_name = None
    if "%" in clean:
        clean, scope_name = clean.split("%", 1)
    try:
        target = ipaddress.IPv6Address(clean)
    except ValueError:
        target = None

    if target is not None:
        if scope_name:
            try:
                return str(target), socket.if_nametoindex(scope_name)
            except OSError:
                pass
        for addr, if_index, _ in _system_ipv6_interfaces():
            if addr == target:
                return str(target), if_index
        if target.is_loopback:
            idx = _loopback_if_index()
            if idx is not None:
                return str(target), idx
        raise ValueError(f"Unknown or unconfigured IPv6 address: {bind_interface!r}")

    allow_lo = clean in ("lo", "lo0")
    for addr, if_index, if_name in _system_ipv6_interfaces():
        if (if_name == clean or (allow_lo and addr.is_loopback)) and _is_usable_ipv6(addr, allow_loopback=allow_lo):
            return str(addr), if_index
    return None


def validate_bind_interface(bind_interface):
    """Validate `bind_interface` as an IPv4 literal, IPv6 literal, or configured interface name."""
    if not bind_interface:
        return
    if sys.platform == "win32":
        try:
            addresses = windows_adapters.addresses()
        except OSError as exc:
            raise ValueError("Unable to enumerate Windows network interfaces") from exc
        if any(windows_adapters.select(addresses, bind_interface, ipv6) for ipv6 in (False, True)):
            return
        raise ValueError(f"Unknown or ambiguous network interface: {bind_interface!r}")
    clean = bind_interface.strip().strip("[]")
    try:
        ipaddress.IPv4Address(clean)
        return
    except ValueError:
        pass
    try:
        ipaddress.IPv6Address(clean.split("%", 1)[0])
        resolve_bind_interface6(clean)
        return
    except ValueError:
        pass
    try:
        resolve_bind_interface(clean)
        return
    except ValueError:
        pass
    if resolve_bind_interface6(clean) is not None:
        return
    raise ValueError(f"Unknown or unconfigured network interface: {bind_interface!r}")


def interfaces(sock, *, bind_interface=None):
    """Return `(ipv4_bytes, broadcast_str)` pairs for LAN discovery interfaces."""
    if sys.platform == "win32":
        try:
            addresses = windows_adapters.addresses()
        except OSError:
            return []
        if bind_interface:
            selected = windows_adapters.select(addresses, bind_interface, False)
            addresses = [selected] if selected is not None else []
        else:
            addresses = [a for a in addresses if a.address.version == 4 and _is_usable_ipv4(a.address.packed)]
        entries = []
        for a in addresses:
            broadcast = a.broadcast()
            entries.append((a.address.packed, str(broadcast or ipaddress.IPv4Address("255.255.255.255"))))
        return list(dict.fromkeys(entries))
    if sys.platform == "darwin":
        ipv4, _ = _darwin_ifaddrs()
        if bind_interface:
            try:
                bound = resolve_bind_interface(bind_interface, sock)
            except ValueError:
                return []
            if ipaddress.IPv4Address(bound).is_loopback:
                return [(bound, "127.255.255.255")]
            bcast = None
            for _, addr_bytes, raw_bcast in ipv4:
                if addr_bytes == bound:
                    if raw_bcast and raw_bcast != bytes(4):
                        bcast = socket.inet_ntoa(raw_bcast)
                    break
            return [(bound, bcast or "255.255.255.255")]

        entries = []
        seen = set()
        for _, addr_bytes, raw_bcast in ipv4:
            if addr_bytes in seen or not _is_usable_ipv4(addr_bytes):
                continue
            seen.add(addr_bytes)
            bcast = socket.inet_ntoa(raw_bcast) if raw_bcast and raw_bcast != bytes(4) else "255.255.255.255"
            entries.append((addr_bytes, bcast))
        return entries or [(socket.inet_aton("127.0.0.1"), "127.255.255.255")]

    if bind_interface:
        try:
            bound = resolve_bind_interface(bind_interface, sock)
        except ValueError:
            return []
        if ipaddress.IPv4Address(bound).is_loopback:
            # Broadcast reaches every reuse-port listener on the local LAN port.
            return [(bound, "127.255.255.255")]
        bcast = None
        for _, name in socket.if_nameindex():
            if _iface_addr(sock, name, 0x8915) == bound:
                raw_bcast = _iface_addr(sock, name, 0x8919)  # SIOCGIFBRDADDR
                if raw_bcast and raw_bcast != bytes(4):
                    bcast = socket.inet_ntoa(raw_bcast)
                break
        return [(bound, bcast or "255.255.255.255")]

    entries = []
    seen = set()
    for _, name in socket.if_nameindex():
        address = _iface_addr(sock, name, 0x8915)
        if address is None or address in seen or not _is_usable_ipv4(address):
            continue
        seen.add(address)
        raw_bcast = _iface_addr(sock, name, 0x8919)
        bcast = socket.inet_ntoa(raw_bcast) if raw_bcast and raw_bcast != bytes(4) else "255.255.255.255"
        entries.append((address, bcast))
    return entries or [(socket.inet_aton("127.0.0.1"), "127.255.255.255")]


def interfaces6(*, bind_interface=None):
    """Return `(ipv6_str, if_index)` pairs for IPv6 LAN multicast discovery."""
    if bind_interface:
        try:
            ipaddress.IPv4Address(bind_interface.strip())
            return []  # Explicit IPv4 literal disables IPv6 LAN socket.
        except ValueError:
            pass
        try:
            resolved = resolve_bind_interface6(bind_interface)
        except ValueError:
            return []
        return [resolved] if resolved is not None else []

    entries = []
    seen_ifaces = set()
    for addr, if_index, _ in _system_ipv6_interfaces():
        if if_index in seen_ifaces or not _is_usable_ipv6(addr):
            continue
        seen_ifaces.add(if_index)
        entries.append((str(addr), if_index))
    return entries


def network_snapshot(bind_interface=None):
    """Return a deterministic sorted tuple describing active IPv4 and IPv6 LAN interfaces."""
    items = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for addr, bcast in interfaces(sock, bind_interface=bind_interface):
                items.append((socket.inet_ntoa(addr), bcast))
    except (OSError, ValueError):
        pass
    for addr6, if_index in interfaces6(bind_interface=bind_interface):
        items.append((addr6, f"if6:{if_index}"))
    if bind_interface is None:
        route = route_snapshot()
        if route is not None:
            items.append(("route", "|".join(route)))
    return tuple(sorted(items))


def local_ipv4_addresses(bind_interface=None):
    """Return active usable local IPv4 address strings."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            entries = interfaces(sock, bind_interface=bind_interface)
    except (OSError, ValueError):
        return ()
    return tuple(dict.fromkeys(socket.inet_ntoa(addr) for addr, _ in entries))


def local_ipv6_addresses(bind_interface=None):
    """Return active usable local IPv6 address strings."""
    return tuple(dict.fromkeys(addr for addr, _ in interfaces6(bind_interface=bind_interface)))


def build_ping(peer_id, port, shares):
    return PREFIX + encode({b"m": b"ping", b"peer": peer_id, b"port": port, b"shares": list(shares)})


def parse_ping(data, local_peer_id):
    if not data.startswith(PREFIX):
        return None
    try:
        announcement = decode(data[len(PREFIX):])
        peer, port = announcement[b"peer"], announcement[b"port"]
        if (announcement.get(b"m") != b"ping" or not isinstance(peer, bytes) or len(peer) != 20
                or peer == local_peer_id or not isinstance(port, int) or not 1 <= port <= 65535):
            return None
        raw_shares = announcement.get(b"shares")
        if raw_shares is None:
            single = announcement.get(b"share")
            raw_shares = [single] if single is not None else []
        shares = [share for share in raw_shares if isinstance(share, bytes) and len(share) in (20, 32)]
        return peer, port, shares
    except (ValueError, TypeError, KeyError):
        return None


def _open_ipv4_lan_socket(port, group, bind_if, use_multicast, use_broadcast):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            with suppress(OSError):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        ifaces = interfaces(sock, bind_interface=bind_if)
        if not ifaces:
            sock.close()
            return None, [], []
        if use_broadcast:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        if use_multicast:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 3)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
        sock.bind(("", port))
        multicast = []
        if use_multicast:
            for if_addr, _ in ifaces:
                try:
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + if_addr)
                    multicast.append(if_addr)
                except OSError:
                    log.debug("Could not join the IPv4 LAN multicast group", exc_info=True)
        broadcasts = list(dict.fromkeys([bcast for _, bcast in ifaces] + (
            [] if bind_if and ipaddress.IPv4Address(ifaces[0][0]).is_loopback else ["255.255.255.255"]
        )))
        return sock, multicast, broadcasts
    except Exception:
        sock.close()
        raise


def _open_ipv6_lan_socket(port, group6, bind_if, use_multicast):
    if not use_multicast or not socket.has_ipv6:
        return None, []
    ifaces6 = interfaces6(bind_interface=bind_if)
    if not ifaces6:
        return None, []
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            with suppress(OSError):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        with suppress(OSError):
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 3)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 1)
        sock.bind(("::", port))
        multicast6 = []
        packed_group = socket.inet_pton(socket.AF_INET6, group6)
        for addr6_str, if_index in ifaces6:
            is_lo = ipaddress.IPv6Address(addr6_str).is_loopback
            try:
                mreq = packed_group + struct.pack("@I", if_index)
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)
                multicast6.append((if_index, is_lo, True))
            except OSError as error:
                log.debug("IPv6 LAN multicast join unavailable on if=%d: errno=%s", if_index, error.errno)
                if is_lo:
                    # Joining the group is not required for the loopback
                    # unicast path.
                    multicast6.append((if_index, is_lo, False))
        if not multicast6:
            sock.close()
            return None, []
        return sock, multicast6
    except OSError:
        sock.close()
        return None, []


@contextmanager
def _loopback_sender(listener):
    try:
        sender = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    except OSError:
        yield listener
        return
    with sender:
        try:
            sender.bind(("::1", 0))
        except OSError:
            yield listener
        else:
            yield sender


def _announce_ipv6(sock, group, port, interfaces, data, reported):
    def send(destination, kind, index=None):
        try:
            if index is not None:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, struct.pack("@I", index))
                sock.sendto(data, destination)
            else:
                # A fixed UDP flow may always reach our own SO_REUSEPORT
                # listener. The peer TCP port is carried in the ping.
                with _loopback_sender(sock) as sender:
                    sender.sendto(data, destination)
            error = None
        except OSError as exc:
            error = exc
        observation = (destination, error is None)
        if observation not in reported:
            reported.add(observation)
            if error is None:
                log.debug("IPv6 LAN %s send accepted (delivery unconfirmed)", kind)
            else:
                log.debug("IPv6 LAN %s send unavailable: errno=%s", kind, error.errno)

    for index, loopback, joined in interfaces:
        if joined:
            send((group, port, 0, index), "multicast", index)
        if loopback:
            # A successful multicast send does not imply local delivery.
            # Reuse-port unicast can reach only one listener; that peer can
            # initiate the authenticated bidirectional TCP session.
            send(("::1", port), "loopback unicast fallback")


def discover(node):
    mode = getattr(node, "lan_discovery_mode", MODE_BOTH)
    if mode == MODE_DISABLED:
        return
    port = getattr(node, "lan_port", PORT)
    group = getattr(node, "lan_group", GROUP)
    group6 = getattr(node, "lan_group6", GROUP6)
    bind_if = getattr(node, "bind_interface", None)
    use_multicast = bool(mode & MODE_MULTICAST)
    use_broadcast = bool(mode & MODE_BROADCAST)
    wakeup = getattr(node, "lan_wakeup", None)
    reload_event = getattr(node, "lan_reload", None)
    while not node.stopping.is_set():
        if reload_event is not None:
            reload_event.clear()
        sock4 = None
        sock6 = None
        try:
            listener = ipaddress.ip_address(node.peer_server.server_address[0].split("%", 1)[0])
            # Match the listener family, including a dual-stack IPv6 wildcard.
            # A concrete IPv6 listener cannot accept IPv4 discoveries.
            multicast4, broadcasts, multicast6 = [], [], []
            if listener.version == 4 or listener.is_unspecified:
                sock4, multicast4, broadcasts = _open_ipv4_lan_socket(port, group, bind_if, use_multicast, use_broadcast)
            if listener.version == 6:
                sock6, multicast6 = _open_ipv6_lan_socket(port, group6, bind_if, use_multicast)
            reported6 = set()
            active = [s for s in (sock4, sock6) if s is not None]
            if not active:
                if reload_event is None:
                    return
                node.stopping.wait(1.0)
                continue
            next_announce = 0
            while not node.stopping.is_set():
                if reload_event is not None and reload_event.is_set():
                    log.debug("Reloading LAN discovery sockets after network change")
                    break
                now = time.monotonic()
                forced = wakeup is not None and wakeup.is_set()
                if forced:
                    wakeup.clear()
                if forced or now >= next_announce:
                    shares = node.lan_shares()
                    for index in range(0, len(shares), 39):
                        data = build_ping(node.peer_id, node.peer_port, shares[index:index + 39])
                        if sock4 is not None and use_multicast:
                            for if_addr in multicast4:
                                try:
                                    sock4.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, if_addr)
                                    sock4.sendto(data, (group, port))
                                except OSError:
                                    log.debug("Could not send an IPv4 multicast announcement", exc_info=True)
                        if sock4 is not None and use_broadcast:
                            for target in broadcasts:
                                try:
                                    sock4.sendto(data, (target, port))
                                except OSError:
                                    log.debug("Could not send a LAN broadcast announcement", exc_info=True)
                        if sock6 is not None and use_multicast:
                            _announce_ipv6(sock6, group6, port, multicast6, data, reported6)
                    next_announce = now + 3
                try:
                    readable, _, _ = select.select(active, [], [], 0.5)
                except (OSError, ValueError):
                    break
                for ready in readable:
                    try:
                        data, sender = ready.recvfrom(2048)
                    except OSError:
                        continue
                    parsed = parse_ping(data, node.peer_id)
                    if parsed is None:
                        continue
                    peer, peer_port, shares = parsed
                    raw_ip = sender[0].split("%", 1)[0]
                    try:
                        ip_obj = ipaddress.ip_address(raw_ip)
                        ip_obj = getattr(ip_obj, "ipv4_mapped", None) or ip_obj
                        formatted = f"[{ip_obj}]:{peer_port}" if ip_obj.version == 6 else f"{ip_obj}:{peer_port}"
                    except ValueError:
                        continue
                    for share in shares:
                        node.discovered(share, formatted, peer_id=peer)
        except ValueError as error:
            log.warning("LAN discovery unavailable: %s", error)
            return
        except OSError as error:
            log.warning("LAN discovery unavailable: %s", error)
            if reload_event is None:
                return
            node.stopping.wait(1.0)
        finally:
            if sock4 is not None:
                with suppress(OSError):
                    sock4.close()
            if sock6 is not None:
                with suppress(OSError):
                    sock6.close()
