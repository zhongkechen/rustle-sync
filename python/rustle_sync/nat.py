# SPDX-License-Identifier: MPL-2.0

"""UPnP IGD and NAT-PMP (RFC 6886) automatic port mapping."""

from contextlib import suppress
import ctypes
from dataclasses import dataclass
from ipaddress import IPv4Address
import logging
from pathlib import Path
import socket
import struct
import sys
from threading import Event, RLock, Thread
import time
from urllib.parse import urljoin, urlparse
import urllib.request
import xml.etree.ElementTree as ET

from . import __version__


log = logging.getLogger(__name__)

SSDP_MULTICAST = ("239.255.255.250", 1900)
NATPMP_PORT = 5351
DEFAULT_LEASE_DURATION = 3600
IGD_SERVICES = (
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
)
SSDP_TARGETS = (
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
)


@dataclass(frozen=True)
class PortMapping:
    protocol: str  # "upnp" or "natpmp"
    external_ip: str
    external_port: int
    internal_ip: str
    internal_port: int
    lease_duration: int
    gateway: str
    expires_at: float
    service_type: str = ""
    control_url: str = ""


def _local_ip_for_target(target_ip: str, target_port: int = 80) -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((target_ip, target_port))
            return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"


_CF_STRING_ENCODING_UTF8 = 0x08000100
_DARWIN_SC_LIBS = None


def _darwin_sc_libs():
    global _DARWIN_SC_LIBS
    if _DARWIN_SC_LIBS is not None:
        return _DARWIN_SC_LIBS
    cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    sc = ctypes.CDLL("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration")
    cf.CFStringCreateWithBytes.argtypes = (
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_ssize_t, ctypes.c_uint32, ctypes.c_uint8,
    )
    cf.CFStringCreateWithBytes.restype = ctypes.c_void_p
    cf.CFGetTypeID.argtypes = (ctypes.c_void_p,)
    cf.CFGetTypeID.restype = ctypes.c_size_t
    cf.CFDictionaryGetTypeID.argtypes = ()
    cf.CFDictionaryGetTypeID.restype = ctypes.c_size_t
    cf.CFStringGetTypeID.argtypes = ()
    cf.CFStringGetTypeID.restype = ctypes.c_size_t
    cf.CFDictionaryGetValue.argtypes = (ctypes.c_void_p, ctypes.c_void_p)
    cf.CFDictionaryGetValue.restype = ctypes.c_void_p
    cf.CFStringGetCString.argtypes = (ctypes.c_void_p, ctypes.c_char_p, ctypes.c_ssize_t, ctypes.c_uint32)
    cf.CFStringGetCString.restype = ctypes.c_uint8
    cf.CFRelease.argtypes = (ctypes.c_void_p,)
    cf.CFRelease.restype = None
    sc.SCDynamicStoreCopyValue.argtypes = (ctypes.c_void_p, ctypes.c_void_p)
    sc.SCDynamicStoreCopyValue.restype = ctypes.c_void_p
    _DARWIN_SC_LIBS = (cf, sc)
    return _DARWIN_SC_LIBS


def _darwin_ipv4_route_state():
    """Return `(router_ip, primary_interface, primary_service)` via macOS SystemConfiguration."""
    try:
        cf, sc = _darwin_sc_libs()
    except OSError:
        return None
    raw_key = b"State:/Network/Global/IPv4"
    cf_key = cf.CFStringCreateWithBytes(None, raw_key, len(raw_key), _CF_STRING_ENCODING_UTF8, 0)
    if not cf_key:
        return None
    value = sc.SCDynamicStoreCopyValue(None, cf_key)
    cf.CFRelease(cf_key)
    if not value:
        return None
    try:
        if cf.CFGetTypeID(value) != cf.CFDictionaryGetTypeID():
            return None

        def read_str(field_name: bytes) -> str | None:
            fkey = cf.CFStringCreateWithBytes(None, field_name, len(field_name), _CF_STRING_ENCODING_UTF8, 0)
            if not fkey:
                return None
            raw_val = cf.CFDictionaryGetValue(value, fkey)
            cf.CFRelease(fkey)
            if not raw_val or cf.CFGetTypeID(raw_val) != cf.CFStringGetTypeID():
                return None
            buf = ctypes.create_string_buffer(256)
            if not cf.CFStringGetCString(raw_val, buf, len(buf), _CF_STRING_ENCODING_UTF8):
                return None
            return buf.value.decode("utf-8", errors="ignore")

        router = read_str(b"Router")
        if router is not None:
            try:
                router = str(IPv4Address(router))
            except ValueError:
                router = None
        return (router, read_str(b"PrimaryInterface"), read_str(b"PrimaryService"))
    finally:
        cf.CFRelease(value)


def route_snapshot() -> tuple[str, ...] | None:
    """Return a compact snapshot of default IPv4 routing state without spawning subprocesses."""
    if sys.platform == "darwin":
        state = _darwin_ipv4_route_state()
        if state is None:
            return None
        return tuple(part or "" for part in state)
    gw = default_gateway_ipv4()
    return (gw,) if gw is not None else None


def default_gateway_ipv4(route_table: str | Path = "/proc/net/route") -> str | None:
    """Return the default IPv4 gateway from Linux /proc/net/route or macOS SystemConfiguration, or None."""
    if sys.platform == "win32" and str(route_table) == "/proc/net/route":
        from .windows_adapters import default_gateway
        gateway = default_gateway()
        return str(gateway) if gateway is not None else None
    if sys.platform == "darwin" and str(route_table) == "/proc/net/route":
        state = _darwin_ipv4_route_state()
        return state[0] if state is not None else None
    try:
        lines = Path(route_table).read_text(encoding="ascii", errors="ignore").splitlines()
    except OSError:
        return None
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        dest, gw, flags_hex = parts[1], parts[2], parts[3]
        try:
            flags = int(flags_hex, 16)
        except ValueError:
            continue
        if dest == "00000000" and (flags & 0x2) and len(gw) == 8:
            try:
                # /proc/net/route stores IPv4 as a 32-bit hex integer in host byte order.
                return str(IPv4Address(struct.pack("=I", int(gw, 16))))
            except (ValueError, struct.error):
                continue
    return None


def _parse_ssdp_location(raw: bytes) -> str | None:
    text = raw.decode("iso-8859-1", errors="ignore")
    for line in text.splitlines()[1:]:
        key, sep, value = line.partition(":")
        if sep and key.strip().lower() == "location":
            loc = value.strip()
            if loc.startswith(("http://", "https://")):
                return loc
    return None


def _xml_local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def parse_igd_description(location_url: str, xml_bytes: bytes) -> tuple[str, str] | None:
    """Parse a UPnP IGD device description XML and return `(service_type, control_url)`."""
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return None
    found: dict[str, str] = {}
    for elem in root.iter():
        if _xml_local_name(elem.tag) != "service":
            continue
        stype = ""
        ctrl = ""
        for child in elem:
            name = _xml_local_name(child.tag)
            if name == "serviceType" and child.text:
                stype = child.text.strip()
            elif name == "controlURL" and child.text:
                ctrl = child.text.strip()
        if stype in IGD_SERVICES and ctrl:
            found[stype] = urljoin(location_url, ctrl)
    for preferred in IGD_SERVICES:
        if preferred in found:
            return preferred, found[preferred]
    return None


def discover_upnp_igd(
    *, timeout: float = 2.0, ssdp_addr: tuple[str, int] = SSDP_MULTICAST,
    local_ip: str | None = None,
) -> tuple[str, str, str] | None:
    """Discover a UPnP IGD control endpoint and return `(service_type, control_url, gateway_host)`."""
    locations: list[str] = []
    seen: set[str] = set()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(min(0.5, max(0.1, timeout)))
        if local_ip:
            with suppress(OSError):
                sock.bind((local_ip, 0))
            with suppress(OSError):
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
        with suppress(OSError):
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        mx = max(1, int(timeout))
        for target in SSDP_TARGETS:
            packet = (
                "M-SEARCH * HTTP/1.1\r\n"
                f"HOST: {ssdp_addr[0]}:{ssdp_addr[1]}\r\n"
                'MAN: "ssdp:discover"\r\n'
                f"MX: {mx}\r\n"
                f"ST: {target}\r\n"
                "\r\n"
            ).encode("ascii")
            with suppress(OSError):
                sock.sendto(packet, ssdp_addr)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(min(0.5, remaining))
            try:
                data, _ = sock.recvfrom(4096)
            except TimeoutError:
                if locations:
                    break
                continue
            except OSError:
                break
            loc = _parse_ssdp_location(data)
            if loc and loc not in seen:
                seen.add(loc)
                locations.append(loc)

    for location in locations:
        try:
            req = urllib.request.Request(location, headers={"User-Agent": f"rustle-sync/{__version__} UPnP/1.1"})
            with urllib.request.urlopen(req, timeout=max(2.0, timeout)) as resp:
                if getattr(resp, "status", 200) != 200:
                    continue
                body = resp.read(256 * 1024)
            parsed = parse_igd_description(location, body)
            if parsed is not None:
                service_type, control_url = parsed
                host = urlparse(control_url).hostname or urlparse(location).hostname or ""
                return service_type, control_url, host
        except (OSError, ValueError):
            continue
    return None


def _xml_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def _upnp_soap_call(control_url: str, service_type: str, action: str, arguments: dict[str, str], *, timeout: float = 5.0) -> bytes:
    args_xml = "".join(f"<{k}>{_xml_escape(str(v))}</{k}>" for k, v in arguments.items())
    envelope = (
        '<?xml version="1.0"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        "<s:Body>"
        f'<u:{action} xmlns:u="{_xml_escape(service_type)}">{args_xml}</u:{action}>'
        "</s:Body>"
        "</s:Envelope>"
    ).encode("utf-8")
    req = urllib.request.Request(
        control_url,
        data=envelope,
        headers={
            "Content-Type": 'text/xml; charset="utf-8"',
            "SOAPAction": f'"{service_type}#{action}"',
            "Connection": "close",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if getattr(resp, "status", 200) != 200:
            raise OSError(f"UPnP SOAP {action} returned HTTP {resp.status}")
        return resp.read(65536)


def upnp_get_external_ip(control_url: str, service_type: str, *, timeout: float = 5.0) -> str:
    body = _upnp_soap_call(control_url, service_type, "GetExternalIPAddress", {}, timeout=timeout)
    root = ET.fromstring(body)
    for elem in root.iter():
        if _xml_local_name(elem.tag) == "NewExternalIPAddress" and elem.text:
            ip = elem.text.strip()
            IPv4Address(ip)
            return ip
    raise ValueError("UPnP GetExternalIPAddress response missing NewExternalIPAddress")


def upnp_add_port_mapping(
    control_url: str, service_type: str, internal_ip: str, internal_port: int, external_port: int, *,
    protocol: str = "TCP", lease_duration: int = DEFAULT_LEASE_DURATION,
    description: str = "rustle-sync", timeout: float = 5.0,
) -> None:
    _upnp_soap_call(
        control_url,
        service_type,
        "AddPortMapping",
        {
            "NewRemoteHost": "",
            "NewExternalPort": str(external_port),
            "NewProtocol": protocol.upper(),
            "NewInternalPort": str(internal_port),
            "NewInternalClient": internal_ip,
            "NewEnabled": "1",
            "NewPortMappingDescription": description,
            "NewLeaseDuration": str(lease_duration),
        },
        timeout=timeout,
    )


def upnp_delete_port_mapping(
    control_url: str, service_type: str, external_port: int, *,
    protocol: str = "TCP", timeout: float = 5.0,
) -> None:
    _upnp_soap_call(
        control_url,
        service_type,
        "DeletePortMapping",
        {
            "NewRemoteHost": "",
            "NewExternalPort": str(external_port),
            "NewProtocol": protocol.upper(),
        },
        timeout=timeout,
    )


def _natpmp_exchange(gateway: str, payload: bytes, expected_opcode: int, expected_len: int, *, port: int = NATPMP_PORT, timeout: float = 2.0) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(payload, (gateway, port))
        response, _ = sock.recvfrom(64)
    if len(response) < expected_len:
        raise ValueError(f"Short NAT-PMP response: {len(response)} bytes")
    version, opcode, result_code = struct.unpack("!BBH", response[:4])
    if version != 0 or opcode != expected_opcode:
        raise ValueError(f"Unexpected NAT-PMP header: version={version} opcode={opcode}")
    if result_code != 0:
        raise OSError(f"NAT-PMP gateway returned error code {result_code}")
    return response


def natpmp_get_external_ip(gateway: str, *, port: int = NATPMP_PORT, timeout: float = 2.0) -> str:
    resp = _natpmp_exchange(gateway, struct.pack("!BB", 0, 0), 128, 12, port=port, timeout=timeout)
    return str(IPv4Address(resp[8:12]))


def natpmp_add_port_mapping(
    gateway: str, internal_port: int, external_port: int, *,
    protocol: str = "TCP", lease_duration: int = DEFAULT_LEASE_DURATION,
    port: int = NATPMP_PORT, timeout: float = 2.0,
) -> tuple[int, int]:
    op = 2 if protocol.upper() == "TCP" else 1
    req = struct.pack("!BBHHHI", 0, op, 0, internal_port, external_port, lease_duration)
    resp = _natpmp_exchange(gateway, req, 128 + op, 16, port=port, timeout=timeout)
    _, _, _, _, mapped_internal, mapped_external, lifetime = struct.unpack("!BBHIHHI", resp[:16])
    if mapped_internal != internal_port:
        raise ValueError(f"NAT-PMP returned mismatched internal port {mapped_internal}")
    return mapped_external, lifetime


def natpmp_delete_port_mapping(
    gateway: str, internal_port: int, *,
    protocol: str = "TCP", port: int = NATPMP_PORT, timeout: float = 2.0,
) -> None:
    op = 2 if protocol.upper() == "TCP" else 1
    req = struct.pack("!BBHHHI", 0, op, 0, internal_port, 0, 0)
    _natpmp_exchange(gateway, req, 128 + op, 16, port=port, timeout=timeout)


def map_port_once(
    internal_port: int,
    *,
    external_port: int = 0,
    lease_duration: int = DEFAULT_LEASE_DURATION,
    local_ip: str | None = None,
    ssdp_addr: tuple[str, int] = SSDP_MULTICAST,
    natpmp_gateway: str | None = None,
    natpmp_port: int = NATPMP_PORT,
    timeout: float = 2.0,
    description: str = "rustle-sync",
) -> PortMapping | None:
    """Attempt UPnP IGD first, then NAT-PMP, returning an active PortMapping or None."""
    desired_ext = external_port if external_port > 0 else internal_port

    # 1. Try UPnP IGD
    try:
        discovered = discover_upnp_igd(timeout=timeout, ssdp_addr=ssdp_addr, local_ip=local_ip)
    except OSError:
        discovered = None
    if discovered is not None:
        service_type, control_url, gateway_host = discovered
        client_ip = local_ip or _local_ip_for_target(gateway_host or "8.8.8.8", 80)
        try:
            upnp_add_port_mapping(
                control_url, service_type, client_ip, internal_port, desired_ext,
                protocol="TCP", lease_duration=lease_duration, description=description,
                timeout=max(3.0, timeout),
            )
            ext_ip = upnp_get_external_ip(control_url, service_type, timeout=max(3.0, timeout))
            now = time.monotonic()
            return PortMapping(
                protocol="upnp",
                external_ip=ext_ip,
                external_port=desired_ext,
                internal_ip=client_ip,
                internal_port=internal_port,
                lease_duration=lease_duration,
                gateway=gateway_host,
                expires_at=now + lease_duration,
                service_type=service_type,
                control_url=control_url,
            )
        except (OSError, ValueError, ET.ParseError) as exc:
            log.debug("UPnP IGD mapping failed via %s: %s", control_url, exc)

    # 2. Fallback to NAT-PMP (RFC 6886)
    gateway = natpmp_gateway if natpmp_gateway is not None else default_gateway_ipv4()
    if gateway:
        client_ip = local_ip or _local_ip_for_target(gateway, natpmp_port)
        try:
            ext_ip = natpmp_get_external_ip(gateway, port=natpmp_port, timeout=timeout)
            mapped_ext, lifetime = natpmp_add_port_mapping(
                gateway, internal_port, desired_ext,
                protocol="TCP", lease_duration=lease_duration,
                port=natpmp_port, timeout=timeout,
            )
            if mapped_ext > 0:
                now = time.monotonic()
                eff_lease = lifetime if lifetime > 0 else lease_duration
                return PortMapping(
                    protocol="natpmp",
                    external_ip=ext_ip,
                    external_port=mapped_ext,
                    internal_ip=client_ip,
                    internal_port=internal_port,
                    lease_duration=eff_lease,
                    gateway=gateway,
                    expires_at=now + eff_lease,
                )
        except (OSError, ValueError) as exc:
            log.debug("NAT-PMP mapping failed via %s:%d: %s", gateway, natpmp_port, exc)

    return None


def unmap_port(mapping: PortMapping, *, natpmp_port: int = NATPMP_PORT, timeout: float = 2.0) -> None:
    """Release an existing UPnP IGD or NAT-PMP port mapping."""
    try:
        if mapping.protocol == "upnp" and mapping.control_url and mapping.service_type:
            upnp_delete_port_mapping(
                mapping.control_url, mapping.service_type, mapping.external_port,
                protocol="TCP", timeout=timeout,
            )
        elif mapping.protocol == "natpmp" and mapping.gateway:
            natpmp_delete_port_mapping(
                mapping.gateway, mapping.internal_port,
                protocol="TCP", port=natpmp_port, timeout=timeout,
            )
    except (OSError, ValueError) as exc:
        log.debug("Could not release %s port mapping: %s", mapping.protocol, exc)


class PortMapper:
    """Background UPnP IGD / NAT-PMP port mapping manager with renewal and cleanup."""

    def __init__(
        self,
        internal_port: int,
        *,
        external_port: int = 0,
        lease_duration: int = DEFAULT_LEASE_DURATION,
        retry_interval: float = 300.0,
        local_ip_provider=None,
        on_mapping_change=None,
        ssdp_addr: tuple[str, int] = SSDP_MULTICAST,
        natpmp_gateway: str | None = None,
        natpmp_port: int = NATPMP_PORT,
        timeout: float = 2.0,
    ):
        self.internal_port = int(internal_port)
        self.external_port = int(external_port)
        self.lease_duration = int(lease_duration)
        self.retry_interval = float(retry_interval)
        self.local_ip_provider = local_ip_provider
        self.on_mapping_change = on_mapping_change
        self.ssdp_addr = ssdp_addr
        self.natpmp_gateway = natpmp_gateway
        self.natpmp_port = int(natpmp_port)
        self.timeout = float(timeout)

        self._lock = RLock()
        self._mapping: PortMapping | None = None
        self.stopping = Event()
        self.wakeup = Event()
        self._thread: Thread | None = None

    @property
    def mapping(self) -> PortMapping | None:
        with self._lock:
            return self._mapping

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = Thread(target=self.run, name="rustle-sync-nat", daemon=True)
        self._thread.start()

    def reload_network(self) -> None:
        self.wakeup.set()

    def _refresh_once(self) -> PortMapping | None:
        local_ip = self.local_ip_provider() if self.local_ip_provider is not None else None
        new_mapping = map_port_once(
            self.internal_port,
            external_port=self.external_port,
            lease_duration=self.lease_duration,
            local_ip=local_ip,
            ssdp_addr=self.ssdp_addr,
            natpmp_gateway=self.natpmp_gateway,
            natpmp_port=self.natpmp_port,
            timeout=self.timeout,
        )
        with self._lock:
            previous = self._mapping
            self._mapping = new_mapping
        changed = (
            (previous is None) != (new_mapping is None)
            or (
                previous is not None and new_mapping is not None and (
                    previous.external_ip != new_mapping.external_ip
                    or previous.external_port != new_mapping.external_port
                    or previous.protocol != new_mapping.protocol
                )
            )
        )
        if new_mapping is not None and changed:
            log.info(
                "Mapped port via %s: %s:%d -> %s:%d (lease=%ds)",
                new_mapping.protocol.upper(), new_mapping.external_ip, new_mapping.external_port,
                new_mapping.internal_ip, new_mapping.internal_port, new_mapping.lease_duration,
            )
        if changed and self.on_mapping_change is not None:
            try:
                self.on_mapping_change(new_mapping)
            except Exception:
                log.exception("Port mapping callback failed")
        return new_mapping

    def run(self) -> None:
        while not self.stopping.is_set():
            self.wakeup.clear()
            mapping = self._refresh_once()
            if self.stopping.is_set():
                break
            if mapping is not None:
                wait = max(30.0, mapping.lease_duration * 0.5)
            else:
                wait = max(5.0, self.retry_interval)
            self.wakeup.wait(wait)

    def close(self) -> None:
        self.stopping.set()
        self.wakeup.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=5.0)
        with self._lock:
            current = self._mapping
            self._mapping = None
        if current is not None:
            unmap_port(current, natpmp_port=self.natpmp_port, timeout=min(2.0, self.timeout))
