// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use anyhow::{ensure, Context, Result};
use rustix::net::{self, sockopt, AddressFamily, SocketType};

use crate::bencode::{bytes, decode, dict, encode, int, Value};
use crate::wire::PeerId;

const PREFIX: &[u8] = b"RESSN\0";
const PORT: u16 = 3838;
const GROUP: Ipv4Addr = Ipv4Addr::new(239, 192, 0, 0);
const ANNOUNCE: Duration = Duration::from_secs(3);

#[cfg(not(windows))]
pub(crate) fn interfaces() -> BTreeSet<(String, IpAddr)> {
    let mut head = std::ptr::null_mut();
    // getifaddrs returns an owned, null-terminated linked list on success.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return BTreeSet::new();
    }
    let mut current = head;
    let mut addresses = BTreeSet::new();
    // Each addr belongs to the list and its family specifies its layout.
    unsafe {
        while let Some(interface) = current.as_ref() {
            current = interface.ifa_next;
            if interface.ifa_flags & libc::IFF_UP as u32 == 0 || interface.ifa_name.is_null() {
                continue;
            }
            let Some(address) = interface.ifa_addr.as_ref() else {
                continue;
            };
            let ip = match i32::from(address.sa_family) {
                libc::AF_INET => {
                    let address = &*interface.ifa_addr.cast::<libc::sockaddr_in>();
                    IpAddr::V4(Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()))
                }
                libc::AF_INET6 => {
                    let address = &*interface.ifa_addr.cast::<libc::sockaddr_in6>();
                    IpAddr::V6(Ipv6Addr::from(address.sin6_addr.s6_addr))
                }
                _ => continue,
            };
            let name = std::ffi::CStr::from_ptr(interface.ifa_name)
                .to_string_lossy()
                .into_owned();
            addresses.insert((name, ip));
        }
        libc::freeifaddrs(head);
    }
    addresses
}

#[cfg(windows)]
pub(crate) fn interfaces() -> BTreeSet<(String, IpAddr)> {
    crate::windows_adapters::native::addresses()
        .unwrap_or_default()
        .into_iter()
        .map(|address| (address.name, address.ip))
        .collect()
}

fn open_dgram_socket(family: AddressFamily) -> Result<OwnedFd> {
    let fd = net::socket(family, SocketType::DGRAM, None)?;
    rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
    Ok(fd)
}

#[cfg(not(windows))]
fn ipv6_interfaces(interface: Option<&str>) -> BTreeSet<(u32, bool)> {
    let wanted = interface.map(|value| value.trim().trim_matches(|c| c == '[' || c == ']'));
    let mut result = BTreeSet::new();
    // An explicitly selected loopback does not need a full interface dump.
    // Linux containers can allow interface-name lookup while denying getifaddrs.
    if wanted.is_some_and(|target| {
        matches!(target, "lo" | "lo0")
            || target.parse::<Ipv6Addr>().is_ok_and(|ip| ip.is_loopback())
    }) {
        for name in [c"lo", c"lo0"] {
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            if index != 0 {
                result.insert((index, true));
                break;
            }
        }
    }
    for (name, address) in interfaces() {
        let IpAddr::V6(ip) = address else {
            continue;
        };
        let Ok(c_name) = std::ffi::CString::new(name.as_str()) else {
            continue;
        };
        let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        if index == 0 {
            continue;
        }
        let link_local = (ip.segments()[0] & 0xffc0) == 0xfe80;
        let global = !link_local && !ip.is_multicast() && !ip.is_unspecified();
        let matches = match wanted {
            None => !ip.is_loopback() && global,
            Some(target) => {
                let loopback = matches!(target, "lo" | "lo0") && ip.is_loopback();
                if target.parse::<Ipv6Addr>().ok() == Some(ip) {
                    true
                } else if target == name || loopback {
                    global
                } else {
                    false
                }
            }
        };
        if matches {
            result.insert((index, ip.is_loopback()));
        }
    }
    result
}

#[cfg(windows)]
fn ipv6_interfaces(interface: Option<&str>) -> BTreeSet<(u32, bool)> {
    use crate::windows_adapters::{native, select};
    let addresses = native::addresses().unwrap_or_default();
    if let Some(interface) = interface {
        return select(&addresses, interface, true)
            .into_iter()
            .map(|a| (a.index, a.ip.is_loopback()))
            .collect();
    }
    addresses
        .into_iter()
        .filter_map(|a| match a.ip {
            IpAddr::V6(ip)
                if !ip.is_unspecified()
                    && !ip.is_loopback()
                    && !ip.is_multicast()
                    && !ip.is_unicast_link_local() =>
            {
                Some((a.index, false))
            }
            _ => None,
        })
        .collect()
}

pub(crate) struct Lan {
    rx: UdpSocket,
    tx: UdpSocket,
    targets: Vec<(SocketAddr, Option<u32>)>,
}

// With SO_REUSEPORT, every unicast from a fixed address pair can go
// back to our own receiver. Only the local fallback needs a fresh flow.
// The announced TCP port is carried in the ping, independent of UDP.
fn send_announcement(tx: &UdpSocket, data: &[u8], target: SocketAddr) -> io::Result<usize> {
    if target.is_ipv6() && target.ip().is_loopback() {
        if let Ok(local) = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)) {
            return local.send_to(data, target);
        }
    }
    tx.send_to(data, target)
}

impl Lan {
    pub(crate) fn open(
        mode: u8,
        port: Option<u16>,
        group: Option<Ipv4Addr>,
        interface: Option<&str>,
    ) -> Result<Self> {
        #[cfg(not(windows))]
        let interface = match interface {
            Some("lo" | "lo0") => Ipv4Addr::LOCALHOST,
            Some(ip) => ip
                .parse()
                .ok()
                .or_else(|| {
                    interfaces().into_iter().find_map(|(name, address)| {
                        if name == ip {
                            if let IpAddr::V4(address) = address {
                                return Some(address);
                            }
                        }
                        None
                    })
                })
                .context("bind_interface has no IPv4 address")?,
            None => Ipv4Addr::UNSPECIFIED,
        };
        #[cfg(windows)]
        let selected = interface
            .map(|value| {
                crate::windows_adapters::select(
                    &crate::windows_adapters::native::addresses().unwrap_or_default(),
                    value,
                    false,
                )
                .context("bind_interface has no unique IPv4 address")
            })
            .transpose()?;
        #[cfg(windows)]
        let interface = selected
            .as_ref()
            .and_then(|a| match a.ip {
                IpAddr::V4(ip) => Some(ip),
                _ => None,
            })
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let port = port.unwrap_or(PORT);
        let group = group.unwrap_or(GROUP);
        ensure!(
            (1..=3).contains(&mode) && port != 0 && group.is_multicast(),
            "invalid IPv4 LAN configuration"
        );
        let fd = open_dgram_socket(AddressFamily::INET)?;
        sockopt::set_socket_reuseaddr(&fd, true)?;
        sockopt::set_socket_reuseport(&fd, true)?;
        net::bind(&fd, &SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))?;
        let rx = UdpSocket::from(fd);
        rx.set_read_timeout(Some(Duration::from_millis(250)))?;
        let tx = UdpSocket::bind((interface, 0))?;
        let mut targets = Vec::new();
        if mode & 1 != 0 {
            rx.join_multicast_v4(&group, &interface)?;
            tx.set_multicast_ttl_v4(3)?;
            tx.set_multicast_loop_v4(true)?;
            sockopt::set_ip_multicast_if(&tx, &interface)?;
            targets.push((SocketAddr::from((group, port)), None));
        }
        if mode & 2 != 0 {
            tx.set_broadcast(true)?;
            #[cfg(not(windows))]
            let broadcast = if interface.is_loopback() {
                Ipv4Addr::new(127, 255, 255, 255)
            } else {
                Ipv4Addr::BROADCAST
            };
            #[cfg(windows)]
            let broadcast = selected
                .as_ref()
                .and_then(|a| a.broadcast())
                .unwrap_or(Ipv4Addr::BROADCAST);
            targets.push((SocketAddr::from((broadcast, port)), None));
        }
        Ok(Self { rx, tx, targets })
    }

    pub(crate) fn open_v6(
        port: Option<u16>,
        group: Option<Ipv6Addr>,
        interface: Option<&str>,
        verbose: bool,
    ) -> Result<Option<Self>> {
        let port = port.unwrap_or(PORT);
        let group = group.unwrap_or("ff08::f:5f:1c:6f".parse().expect("IPv6 LAN group"));
        ensure!(
            port != 0 && group.is_multicast(),
            "invalid IPv6 LAN configuration"
        );
        let interfaces = ipv6_interfaces(interface);
        if interfaces.is_empty() {
            return Ok(None);
        }
        let fd = open_dgram_socket(AddressFamily::INET6)?;
        sockopt::set_socket_reuseaddr(&fd, true)?;
        sockopt::set_socket_reuseport(&fd, true)?;
        sockopt::set_ipv6_v6only(&fd, true)?;
        net::bind(&fd, &SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)))?;
        let rx = UdpSocket::from(fd);
        rx.set_read_timeout(Some(Duration::from_millis(250)))?;
        rx.set_multicast_loop_v6(true)?;
        sockopt::set_ipv6_multicast_hops(&rx, 3)?;
        let mut targets = Vec::new();
        for (index, loopback) in interfaces {
            match rx.join_multicast_v6(&group, index) {
                Ok(()) => targets.push((
                    SocketAddr::V6(SocketAddrV6::new(group, port, 0, index)),
                    Some(index),
                )),
                Err(error) if verbose => {
                    eprintln!("IPv6 LAN multicast join unavailable on if={index}: {error}")
                }
                Err(_) => {}
            }
            if loopback {
                targets.push((SocketAddr::from((Ipv6Addr::LOCALHOST, port)), None));
            }
        }
        if targets.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            tx: rx.try_clone()?,
            rx,
            targets,
        }))
    }

    pub(crate) fn run(
        self,
        local: PeerId,
        peer_port: u16,
        shares: impl Fn() -> Vec<Vec<u8>>,
        discovered: impl Fn(&[u8], SocketAddr, PeerId),
        running: impl Fn() -> bool,
        verbose: bool,
    ) -> Result<()> {
        let mut next_announce = Instant::now();
        let mut recent = HashMap::new();
        let mut reported = BTreeSet::new();
        let mut packet = [0; 2048];
        while running() {
            if Instant::now() >= next_announce {
                for chunk in shares().chunks(39) {
                    let announcement = dict([
                        ("m", bytes(b"ping")),
                        ("peer", bytes(local)),
                        ("port", int(peer_port.into())),
                        ("shares", Value::List(chunk.iter().map(bytes).collect())),
                    ]);
                    let datagram = [PREFIX, &encode(&announcement)].concat();
                    for &(target, multicast_if) in &self.targets {
                        let result = (|| -> io::Result<usize> {
                            if let Some(index) = multicast_if {
                                sockopt::set_ipv6_multicast_if(&self.tx, index)?;
                            }
                            send_announcement(&self.tx, &datagram, target)
                        })();
                        if verbose && target.is_ipv6() && reported.insert((target, result.is_ok()))
                        {
                            let kind = if target.ip().is_multicast() {
                                "multicast"
                            } else {
                                "loopback unicast fallback"
                            };
                            match result {
                                Ok(_) => eprintln!(
                                    "IPv6 LAN {kind} send accepted (delivery unconfirmed)"
                                ),
                                Err(error) => {
                                    eprintln!("IPv6 LAN {kind} send unavailable: {error}")
                                }
                            }
                        }
                    }
                }
                next_announce = Instant::now() + ANNOUNCE;
                recent.retain(|_, time: &mut Instant| time.elapsed() < ANNOUNCE);
            }
            let (length, mut source) = match self.rx.recv_from(&mut packet) {
                Ok(packet) => packet,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                Err(error) => return Err(error.into()),
            };
            let Some(ping) = packet[..length]
                .strip_prefix(PREFIX)
                .and_then(|payload| decode(payload).ok())
            else {
                continue;
            };
            let Some((remote, port, ids)) = announcement(&ping, local) else {
                continue;
            };
            source.set_port(port);
            if recent.len() >= 1024 {
                continue;
            }
            for id in ids {
                let Ok(id) = id.bytes() else { continue };
                if matches!(id.len(), 20 | 32) {
                    let key = (id.to_vec(), source, remote);
                    if let std::collections::hash_map::Entry::Vacant(entry) = recent.entry(key) {
                        entry.insert(Instant::now());
                        discovered(id, source, remote);
                    }
                }
            }
        }
        Ok(())
    }
}

fn announcement(ping: &Value, local: PeerId) -> Option<(PeerId, u16, &[Value])> {
    if ping.data("m").ok()? != b"ping" {
        return None;
    }
    let remote: PeerId = ping.data("peer").ok()?.try_into().ok()?;
    let port = u16::try_from(ping.num("port").ok()?).ok()?;
    if remote == local || port == 0 {
        return None;
    }
    let shares = match ping.get("shares") {
        Some(values) => values.list().ok()?,
        None => std::slice::from_ref(ping.get("share")?),
    };
    (shares.len() <= 39).then_some((remote, port, shares))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_announcement_does_not_reuse_the_discovery_port() -> io::Result<()> {
        let sender = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))?;
        let receiver = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))?;
        receiver.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut buf = [0; 16];
        for _ in 0..2 {
            send_announcement(&sender, b"fixture", receiver.local_addr()?)?;
            let (n, from) = receiver.recv_from(&mut buf)?;
            assert_eq!(&buf[..n], b"fixture");
            assert_eq!(from.ip(), Ipv6Addr::LOCALHOST);
            assert_ne!(from.port(), sender.local_addr()?.port());
        }
        Ok(())
    }
}
