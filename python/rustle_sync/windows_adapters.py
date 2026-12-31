# SPDX-License-Identifier: MPL-2.0

"""Read-only Windows adapter/IPv4 default-route inventory (IP Helper)."""

import ctypes as C
import ipaddress as ip
from typing import NamedTuple


class Address(NamedTuple):
    address: ip.IPv4Address | ip.IPv6Address
    prefix: int
    index: int
    scope: int
    name: str
    id: str

    def broadcast(self):
        if self.address.version != 4 or not 0 < self.prefix < 31:
            return None
        return ip.ip_network((self.address, self.prefix), strict=False).broadcast_address


class Route(NamedTuple):
    metric: int
    index: int
    gateway: ip.IPv4Address


def _sort_key(a):
    return a.address.version, int(a.address), *a[1:]


def select(addresses, value, ipv6):
    """Match exact friendly name/GUID or local address, refusing ambiguity."""
    value = value.strip().removeprefix("[").removesuffix("]")
    raw, separator, scope = value.partition("%")
    try:
        target = ip.ip_address(raw)
    except ValueError:
        target = None
    if separator and (target is None or target.version != 6):
        return None

    def match(a):
        if (a.address.version == 6) != ipv6 or a.address.is_unspecified:
            return False
        if target is None:
            return value in (a.name, a.id)
        if a.address != target:
            return False
        if not separator:
            return True
        return scope in (a.name, a.id) or (
            scope.isascii() and scope.isdecimal() and int(scope) == a.index
        )

    matches = sorted((a for a in addresses if match(a)), key=_sort_key)
    if not matches or any(a.index != matches[0].index for a in matches):
        return None
    return matches[0]


def gateway(routes, addresses, explicit=None, index=None):
    """Explicit NAT-PMP gateway overrides discovery; never guesses a route."""
    if explicit is not None:
        return explicit
    active = {a.index for a in addresses if a.address.version == 4
              and not (a.address.is_unspecified or a.address.is_loopback)}
    candidates = [r for r in routes if r.index in active
                  and (index is None or index == r.index)
                  and not (r.gateway.is_unspecified or r.gateway.is_loopback
                           or r.gateway.is_multicast)]
    return min(candidates).gateway if candidates else None


# Fixed-width Win32 types, including on the portable test platform.
_U32 = C.c_uint32
_P = C.c_void_p


class _SocketAddress(C.Structure):
    _fields_ = [("pointer", _P), ("length", C.c_int32)]


class _Unicast(C.Structure):
    pass


_Unicast._fields_ = [
    ("alignment", C.c_uint64), ("next", C.POINTER(_Unicast)),
    ("address", _SocketAddress), ("prefix_origin", _U32), ("suffix_origin", _U32),
    ("dad_state", _U32), ("valid_lifetime", _U32), ("preferred_lifetime", _U32),
    ("lease_lifetime", _U32), ("prefix", C.c_uint8),
]


class _Adapter(C.Structure):
    pass


_Adapter._fields_ = [
    ("length", _U32), ("index", _U32), ("next", C.POINTER(_Adapter)),
    ("adapter_name", C.c_char_p), ("unicast", C.POINTER(_Unicast)),
    ("anycast", _P), ("multicast", _P), ("dns", _P), ("dns_suffix", _P),
    ("description", _P), ("friendly_name", C.c_wchar_p),
    ("physical_address", C.c_uint8 * 8), ("physical_address_length", _U32),
    ("flags", _U32), ("mtu", _U32), ("if_type", _U32), ("oper_status", _U32),
    ("ipv6_index", _U32),
]


def _query(function, size, overflow):
    for _ in range(4):
        if not 0 < size <= 16 * 1024 * 1024:
            break
        buffer = (C.c_uint64 * ((size + 7) // 8))()
        needed = _U32(size)
        status = function(buffer, C.byref(needed))
        if status == 0:
            return buffer
        if status != overflow:
            raise OSError(status, "Windows IP Helper inventory failed")
        size = needed.value
    raise OSError("Windows network inventory size changed")


def _socket_address(a):
    if not a.pointer or a.length < 2:
        return None
    family = C.c_uint16.from_address(a.pointer).value
    # Native sockaddr family constants (AF_INET6 differs from POSIX).
    if family == 2 and a.length >= 16:
        return ip.IPv4Address(C.string_at(a.pointer + 4, 4)), 0
    if family == 23 and a.length >= 28:
        return (ip.IPv6Address(C.string_at(a.pointer + 8, 16)),
                _U32.from_address(a.pointer + 24).value)
    return None


def addresses():
    api = C.WinDLL("iphlpapi.dll")
    call = api.GetAdaptersAddresses
    call.argtypes = [_U32, _U32, _P, _P, C.POINTER(_U32)]
    call.restype = _U32
    buffer = _query(lambda ptr, size: call(0, 2 | 4 | 8, None, ptr, size), 15000, 111)
    output = set()
    current = C.cast(buffer, C.POINTER(_Adapter))
    # The returned pointer chain belongs to buffer; all data copied before return.
    while current:
        adapter = current.contents
        current = adapter.next
        if adapter.oper_status != 1 or not adapter.friendly_name or not adapter.adapter_name:
            continue
        item = adapter.unicast
        while item:
            value = item.contents
            item = value.next
            if value.dad_state != 4:  # IpDadStatePreferred
                continue
            parsed = _socket_address(value.address)
            if parsed is None:
                continue
            address, scope = parsed
            index = adapter.ipv6_index if address.version == 6 else adapter.index
            if not index or address.is_unspecified or value.prefix > address.max_prefixlen:
                continue
            if address.version == 6 and address.is_link_local and not scope:
                scope = index
            output.add(Address(address, value.prefix, index, scope,
                               adapter.friendly_name, adapter.adapter_name.decode("ascii")))
    return sorted(output, key=_sort_key)


def routes():
    api = C.WinDLL("iphlpapi.dll")
    call = api.GetIpForwardTable
    call.argtypes = [_P, C.POINTER(_U32), C.c_int32]
    call.restype = _U32
    buffer = _query(lambda ptr, size: call(ptr, size, 0), 16384, 122)
    # MIB_IPFORWARDROW contains fourteen fixed-width DWORDs.
    row_size = 14 * 4
    count = _U32.from_buffer(buffer).value
    if count > (C.sizeof(buffer) - 4) // row_size:
        raise OSError("invalid Windows route table size")
    result = set()
    for i in range(count):
        row = (_U32 * 14).from_buffer(buffer, 4 + i * row_size)
        if row[0] == row[1] == 0 and row[5] == 4:
            result.add(Route(row[9], row[4], ip.IPv4Address(C.string_at(C.addressof(row) + 12, 4))))
    return sorted(result)


def default_gateway():
    try:
        return gateway(routes(), addresses())
    except OSError:
        return None
