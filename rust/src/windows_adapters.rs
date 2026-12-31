// SPDX-License-Identifier: MPL-2.0

//! Read-only Windows adapter and default IPv4 route inventory.
//! Kept independent of the daemon so native Windows tests exercise the real API.
use std::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Address {
    pub ip: IpAddr,
    pub prefix: u8,
    pub index: u32,
    pub scope: u32,
    pub name: String,
    pub id: String,
}

impl Address {
    pub(crate) fn broadcast(&self) -> Option<Ipv4Addr> {
        let IpAddr::V4(ip) = self.ip else { return None };
        if self.prefix == 0 || self.prefix >= 31 {
            return None;
        }
        Some(Ipv4Addr::from(u32::from(ip) | (u32::MAX >> self.prefix)))
    }
}

/// Exact friendly name/GUID, or configured address (optionally IPv6-scoped).
/// Ambiguous names and unscoped addresses on multiple adapters fail closed.
/// Multiple addresses on one adapter select the smallest numeric address.
pub(crate) fn select(addresses: &[Address], value: &str, ipv6: bool) -> Option<Address> {
    let value = value.trim().trim_start_matches('[').trim_end_matches(']');
    let (raw, scope) = value
        .split_once('%')
        .map_or((value, None), |(a, s)| (a, Some(s)));
    let ip = raw.parse::<IpAddr>().ok();
    if scope.is_some() && !matches!(ip, Some(IpAddr::V6(_))) {
        return None;
    }
    let mut matches: Vec<_> = addresses
        .iter()
        .filter(|a| {
            a.ip.is_ipv6() == ipv6
                && !a.ip.is_unspecified()
                && match ip {
                    Some(ip) => {
                        a.ip == ip
                            && scope.is_none_or(|s| {
                                (s.bytes().all(|b| b.is_ascii_digit())
                                    && s.parse::<u32>().ok() == Some(a.index))
                                    || s == a.name
                                    || s == a.id
                            })
                    }
                    None => value == a.name || value == a.id,
                }
        })
        .collect();
    matches.sort();
    let first = matches.first()?;
    matches
        .iter()
        .all(|a| a.index == first.index)
        .then(|| (*first).clone())
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Route {
    pub metric: u32,
    pub index: u32,
    pub gateway: Ipv4Addr,
}

pub(crate) fn gateway(
    routes: &[Route],
    addresses: &[Address],
    explicit: Option<Ipv4Addr>,
    index: Option<u32>,
) -> Option<Ipv4Addr> {
    explicit.or_else(|| routes.iter().filter(|r| {
        !r.gateway.is_unspecified() && !r.gateway.is_loopback() && !r.gateway.is_multicast()
            && index.is_none_or(|index| index == r.index)
            && addresses.iter().any(|a| a.index == r.index && matches!(a.ip, IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified()))
    }).min().map(|r| r.gateway))
}

#[cfg(windows)]
pub(crate) mod native {
    use super::*;
    use std::{ffi::CStr, io, mem, ptr};
    use windows_sys::Win32::{
        NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
        Networking::WinSock::*,
    };

    const MAX_BYTES: u32 = 16 * 1024 * 1024;

    // Aligned allocation for API-owned linked records; retry boundedly when
    // the required size changes concurrently with enumeration.
    fn query(
        mut size: u32,
        overflow: u32,
        call: impl Fn(*mut u8, &mut u32) -> u32,
    ) -> io::Result<Vec<u64>> {
        for _ in 0..4 {
            if size == 0 || size > MAX_BYTES {
                break;
            }
            let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
            let result = call(buffer.as_mut_ptr().cast(), &mut size);
            if result == 0 {
                return Ok(buffer);
            }
            if result != overflow {
                return Err(io::Error::from_raw_os_error(result as i32));
            }
        }
        Err(io::Error::other("Windows network inventory size changed"))
    }

    unsafe fn socket_address(a: SOCKET_ADDRESS) -> Option<(IpAddr, u32)> {
        if a.lpSockaddr.is_null() || a.iSockaddrLength < 2 {
            return None;
        }
        match (*a.lpSockaddr).sa_family {
            AF_INET if a.iSockaddrLength as usize >= mem::size_of::<SOCKADDR_IN>() => {
                let a = &*a.lpSockaddr.cast::<SOCKADDR_IN>();
                Some((
                    Ipv4Addr::from(a.sin_addr.S_un.S_addr.to_ne_bytes()).into(),
                    0,
                ))
            }
            AF_INET6 if a.iSockaddrLength as usize >= mem::size_of::<SOCKADDR_IN6>() => {
                let a = &*a.lpSockaddr.cast::<SOCKADDR_IN6>();
                Some((
                    std::net::Ipv6Addr::from(a.sin6_addr.u.Byte).into(),
                    a.Anonymous.sin6_scope_id,
                ))
            }
            _ => None,
        }
    }

    pub(crate) fn addresses() -> io::Result<Vec<Address>> {
        let buffer = query(15_000, 111, |buf, size| unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                ptr::null(),
                buf.cast(),
                size,
            )
        })?;
        let mut output = Vec::new();
        // The API populates aligned, null-terminated lists inside buffer.
        unsafe {
            let mut current = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            while let Some(adapter) = current.as_ref() {
                current = adapter.Next;
                if adapter.OperStatus != IfOperStatusUp
                    || adapter.FriendlyName.is_null()
                    || adapter.AdapterName.is_null()
                {
                    continue;
                }
                let mut name = 0;
                while *adapter.FriendlyName.add(name) != 0 {
                    name += 1;
                }
                let name = String::from_utf16_lossy(std::slice::from_raw_parts(
                    adapter.FriendlyName,
                    name,
                ));
                let id = CStr::from_ptr(adapter.AdapterName.cast())
                    .to_string_lossy()
                    .into_owned();
                let mut unicast = adapter.FirstUnicastAddress;
                while let Some(value) = unicast.as_ref() {
                    unicast = value.Next;
                    if value.DadState != IpDadStatePreferred {
                        continue;
                    }
                    let Some((ip, mut scope)) = socket_address(value.Address) else {
                        continue;
                    };
                    let index = if ip.is_ipv6() {
                        adapter.Ipv6IfIndex
                    } else {
                        adapter.Anonymous1.Anonymous.IfIndex
                    };
                    if let IpAddr::V6(ip) = ip {
                        if scope == 0 && ip.is_unicast_link_local() {
                            scope = index;
                        }
                    }
                    if index == 0
                        || value.OnLinkPrefixLength > if ip.is_ipv6() { 128 } else { 32 }
                        || ip.is_unspecified()
                    {
                        continue;
                    }
                    output.push(Address {
                        ip,
                        prefix: value.OnLinkPrefixLength,
                        index,
                        scope,
                        name: name.clone(),
                        id: id.clone(),
                    });
                }
            }
        }
        output.sort();
        output.dedup();
        Ok(output)
    }

    pub(crate) fn routes() -> io::Result<Vec<Route>> {
        let buffer = query(16_384, 122, |buf, size| unsafe {
            GetIpForwardTable(buf.cast(), size, 0)
        })?;
        let table = buffer.as_ptr().cast::<MIB_IPFORWARDTABLE>();
        // The length is checked before accessing the variable-length table.
        unsafe {
            let n = (*table).dwNumEntries as usize;
            let offset = mem::offset_of!(MIB_IPFORWARDTABLE, table);
            if n > (buffer.len() * 8 - offset) / mem::size_of::<MIB_IPFORWARDROW>() {
                return Err(io::Error::other("invalid Windows route table size"));
            }
            let rows = std::slice::from_raw_parts(
                ptr::addr_of!((*table).table).cast::<MIB_IPFORWARDROW>(),
                n,
            );
            let mut routes: Vec<_> = rows
                .iter()
                .filter(|r| {
                    r.dwForwardDest == 0 && r.dwForwardMask == 0 && r.Anonymous1.dwForwardType == 4
                })
                .map(|r| Route {
                    metric: r.dwForwardMetric1,
                    index: r.dwForwardIfIndex,
                    gateway: Ipv4Addr::from(r.dwForwardNextHop.to_ne_bytes()),
                })
                .collect();
            routes.sort();
            routes.dedup();
            Ok(routes)
        }
    }

    pub(crate) fn default_gateway() -> Option<Ipv4Addr> {
        gateway(&routes().ok()?, &addresses().ok()?, None, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn addr(ip: &str, prefix: u8, index: u32, name: &str) -> Address {
        Address {
            ip: ip.parse().unwrap(),
            prefix,
            index,
            scope: if ip.starts_with("fe80:") { index } else { 0 },
            name: name.into(),
            id: format!("adapter-{index}"),
        }
    }
    #[test]
    fn selection_and_routes() {
        let addresses = vec![
            addr("192.0.2.10", 24, 4, "网络"),
            addr("192.0.2.2", 24, 4, "网络"),
            addr("fe80::1", 64, 4, "网络"),
            addr("fe80::1", 64, 8, "Other"),
        ];
        let a = select(&addresses, "网络", false).unwrap();
        assert_eq!(a.ip, "192.0.2.2".parse::<IpAddr>().unwrap());
        assert_eq!(a.broadcast(), Some("192.0.2.255".parse().unwrap()));
        assert_eq!(select(&addresses, "fe80::1%Other", true).unwrap().scope, 8);
        assert!(select(&addresses, "fe80::1", true).is_none());
        assert!(select(&addresses, "missing", false).is_none());
        assert!(select(&addresses, "fe80::1%99", true).is_none());
        let routes = [
            Route {
                metric: 1,
                index: 99,
                gateway: "203.0.113.1".parse().unwrap(),
            },
            Route {
                metric: 20,
                index: 4,
                gateway: "192.0.2.1".parse().unwrap(),
            },
        ];
        assert_eq!(
            gateway(&routes, &addresses, None, None),
            Some("192.0.2.1".parse().unwrap())
        );
        assert_eq!(
            gateway(&[], &[], Some("198.51.100.1".parse().unwrap()), None),
            Some("198.51.100.1".parse().unwrap())
        );
        assert_eq!(gateway(&routes, &addresses, None, Some(99)), None);
    }

    #[cfg(windows)]
    #[test]
    fn native_inventory_contains_bindable_loopback() {
        let addresses = native::addresses().unwrap();
        for (host, ipv6) in [("127.0.0.1", false), ("::1", true)] {
            let a = select(&addresses, host, ipv6).expect("active Windows loopback");
            assert!(a.index > 0 && !a.name.is_empty() && !a.id.is_empty());
            assert!(std::net::UdpSocket::bind((a.ip, 0)).is_ok());
        }
        assert!(addresses
            .iter()
            .all(|a| a.prefix <= if a.ip.is_ipv6() { 128 } else { 32 }));
        let routes = native::routes().unwrap();
        let _ = native::default_gateway();
        if let Some(gw) = gateway(&routes, &addresses, None, None) {
            assert!(routes.iter().any(|r| r.gateway == gw));
        }
    }
}
