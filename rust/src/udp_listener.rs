// SPDX-License-Identifier: MPL-2.0

//! Shared UDP binding for peer uTP and DHT; LAN multicast sockets have
//! their own admission and reuse policy.

use std::io;
use std::net::{SocketAddr, SocketAddrV6, UdpSocket};

pub(crate) fn canonical_address(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(mapped) => mapped
            .ip()
            .to_ipv4_mapped()
            .map_or(address, |ip| SocketAddr::from((ip, mapped.port()))),
        _ => address,
    }
}

pub(crate) fn wire_target(local: SocketAddr, remote: SocketAddr) -> SocketAddr {
    match (local, remote) {
        (SocketAddr::V6(bound), SocketAddr::V4(v4)) if bound.ip().is_unspecified() => {
            let ip = v4.ip().to_ipv6_mapped();
            SocketAddr::V6(SocketAddrV6::new(ip, v4.port(), 0, 0))
        }
        _ => remote,
    }
}

pub(crate) fn bind_udp(address: SocketAddr) -> io::Result<UdpSocket> {
    bind_udp_with_policy(address, true)
}

pub(crate) fn bind_udp_with_policy(
    address: SocketAddr,
    dual_wildcard: bool,
) -> io::Result<UdpSocket> {
    #[cfg(unix)]
    {
        use rustix::net::{self, sockopt, AddressFamily, SocketType};
        let _ = dual_wildcard;
        // Preserve the existing Unix binding behavior, including FD_CLOEXEC
        // and the attempt to clear IPV6_V6ONLY before binding the wildcard.
        if let SocketAddr::V6(v6) = address {
            if v6.ip().is_unspecified() {
                let fd = net::socket(AddressFamily::INET6, SocketType::DGRAM, None)?;
                rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
                let _ = sockopt::set_ipv6_v6only(&fd, false);
                net::bind(&fd, &address)?;
                return Ok(UdpSocket::from(fd));
            }
        }
        UdpSocket::bind(address)
    }
    #[cfg(windows)]
    {
        use socket2::{Domain, Protocol, Socket, Type};
        let domain = if address.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        // These peer sockets have one owner (a shared DHT/uTP socket uses
        // cloned handles), not the LAN discovery multi-listener policy.
        // WinSock otherwise lets a competing SO_REUSEADDR socket divert
        // datagrams sent to an already-bound peer port.
        socket.set_exclusive_address(true)?;
        if let SocketAddr::V6(v6) = address {
            // Windows defaults to IPv6-only. Enable both address families
            // before bind; propagate failure instead of accepting a
            // silently IPv6-only socket or switching to a different port.
            socket.set_only_v6(!(v6.ip().is_unspecified() && dual_wildcard))?;
        }
        socket.bind(&address.into())?;
        Ok(socket.into())
    }
}

/// uTP first requests the actual TCP listener port, not the configured
/// (possibly zero) port. If an independent UDP owner already occupies it,
/// fall back to a new port without changing the chosen address family.
pub(crate) fn bind_peer_udp<T, E>(
    peer: SocketAddr,
    mut bind: impl FnMut(SocketAddr) -> Result<T, E>,
) -> Result<T, E> {
    bind(peer).or_else(|_| {
        let mut fallback = peer;
        fallback.set_port(0); // preserve a configured IPv6 scope ID as well
        bind(fallback)
    })
}

/// Omission shares the real uTP socket. Explicit zero requests a separate
/// automatically assigned socket, while an explicit actual uTP port shares.
pub(crate) fn dht_uses_peer_socket(utp_port: Option<u16>, configured: Option<u16>) -> bool {
    utp_port.is_some_and(|port| configured.is_none() || configured == Some(port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};
    use std::time::Duration;

    const DEADLINE: Duration = Duration::from_secs(2);

    fn bounded(socket: &UdpSocket) -> io::Result<()> {
        socket.set_read_timeout(Some(DEADLINE))?;
        socket.set_write_timeout(Some(DEADLINE))?;
        Ok(())
    }

    #[test]
    fn one_wildcard_socket_receives_and_replies_to_both_families() -> io::Result<()> {
        let shared = bind_udp(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)))?;
        let bound = shared.local_addr()?;
        assert!(bound.is_ipv6() && bound.ip().is_unspecified());
        assert_ne!(bound.port(), 0);
        bounded(&shared)?;

        // DHT and uTP may share handles to the same socket. Verify the
        // cloned endpoint is the same local port, not a fallback listener.
        let clone = shared.try_clone()?;
        assert_eq!(clone.local_addr()?, bound);
        let ipv4 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let ipv6 = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))?;
        bounded(&ipv4)?;
        bounded(&ipv6)?;
        let server4 = SocketAddr::from((Ipv4Addr::LOCALHOST, bound.port()));
        let server6 = SocketAddr::from((Ipv6Addr::LOCALHOST, bound.port()));
        let mut data = [0; 64];

        // An IPv4 datagram arrives on the IPv6 wildcard listener as a
        // mapped address. Reply through that same listener using the
        // ordinary IPv4 peer key converted by wire_target.
        ipv4.send_to(b"v4-query", server4)?;
        let (size, source) = clone.recv_from(&mut data)?;
        assert_eq!(&data[..size], b"v4-query");
        let SocketAddr::V6(mapped) = source else {
            panic!("IPv4 source was not mapped: {source}")
        };
        let peer4 = SocketAddr::V4(SocketAddrV4::new(
            mapped.ip().to_ipv4_mapped().expect("IPv4 mapped address"),
            mapped.port(),
        ));
        assert_eq!(peer4, ipv4.local_addr()?);
        let mapped_target = wire_target(bound, peer4);
        assert_eq!(mapped_target, source);
        shared.send_to(b"v4-reply", mapped_target)?;
        let (size, source) = ipv4.recv_from(&mut data)?;
        assert_eq!(source, server4);
        assert_eq!(&data[..size], b"v4-reply");

        // Exercise IPv6 on the very same port, with no IPv4-only fallback.
        ipv6.send_to(b"v6-query", server6)?;
        let (size, source) = shared.recv_from(&mut data)?;
        assert_eq!(source, ipv6.local_addr()?);
        assert_eq!(&data[..size], b"v6-query");
        assert_eq!(wire_target(bound, source), source);
        clone.send_to(b"v6-reply", wire_target(bound, source))?;
        let (size, source) = ipv6.recv_from(&mut data)?;
        assert_eq!(source, server6);
        assert_eq!(&data[..size], b"v6-reply");
        Ok(())
    }

    #[test]
    fn explicit_loopback_binding_keeps_the_configured_family_and_port() -> io::Result<()> {
        for ip in [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()] {
            let socket = bind_udp(SocketAddr::new(ip, 0))?;
            let local = socket.local_addr()?;
            assert_eq!(local.ip(), ip);
            bounded(&socket)?;
            let sender = UdpSocket::bind(SocketAddr::new(ip, 0))?;
            bounded(&sender)?;
            sender.send_to(b"explicit", local)?;
            let mut bytes = [0; 64];
            let (size, source) = socket.recv_from(&mut bytes)?;
            assert_eq!(&bytes[..size], b"explicit");
            assert_eq!(source, sender.local_addr()?);
            assert_eq!(wire_target(local, source), source);
            socket.send_to(b"reply", source)?;
            let (size, source) = sender.recv_from(&mut bytes)?;
            assert_eq!(&bytes[..size], b"reply");
            assert_eq!(source, local);
        }
        // Do not synthesize an IPv4-mapped endpoint when the local socket
        // was specifically bound to IPv6 loopback (or to IPv4).
        let remote4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 1000));
        assert_eq!(
            wire_target(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)), remote4),
            remote4
        );
        assert_eq!(
            wire_target(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), remote4),
            remote4
        );
        Ok(())
    }

    #[test]
    fn peer_udp_fallback_and_dht_plan_use_the_actual_ports() -> io::Result<()> {
        use crate::tcp_listener::bind_tcp;
        for ip in [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()] {
            // Same numeric TCP/UDP port can be owned concurrently. Hold a
            // real UDP blocker so fallback is necessary, not simulated.
            let blocker = bind_udp(SocketAddr::new(ip, 0))?;
            let tcp = bind_tcp(blocker.local_addr()?, false)?;
            let peer = tcp.local_addr()?;
            assert_eq!(peer, blocker.local_addr()?);
            let utp = bind_peer_udp(peer, bind_udp)?;
            let actual = utp.local_addr()?;
            assert_eq!(actual.ip(), peer.ip());
            assert_ne!(actual.port(), peer.port());
            assert_ne!(actual.port(), 0);

            assert!(dht_uses_peer_socket(Some(actual.port()), None));
            assert!(dht_uses_peer_socket(
                Some(actual.port()),
                Some(actual.port())
            ));
            assert!(!dht_uses_peer_socket(
                Some(actual.port()),
                Some(peer.port())
            ));
            assert!(!dht_uses_peer_socket(Some(actual.port()), Some(0)));
            assert!(!dht_uses_peer_socket(None, None));
            let shared = utp.try_clone()?;
            assert_eq!(shared.local_addr()?, actual);
            let dedicated = bind_udp(SocketAddr::new(ip, 0))?;
            assert_ne!(dedicated.local_addr()?.port(), actual.port());
            assert!(
                bind_udp(peer).is_err(),
                "dedicated explicit DHT port must not steal the blocker"
            );

            let sender = bind_udp(SocketAddr::new(ip, 0))?;
            bounded(&sender)?;
            bounded(&shared)?;
            sender.send_to(b"fallback-port", actual)?;
            let mut data = [0; 32];
            let (size, source) = shared.recv_from(&mut data)?;
            assert_eq!(&data[..size], b"fallback-port");
            assert_eq!(source, sender.local_addr()?);

            drop(blocker);
            // Release/rebind the original UDP port without disturbing TCP.
            let preferred = bind_peer_udp(peer, bind_udp)?;
            assert_eq!(preferred.local_addr()?, peer);
            assert_eq!(tcp.local_addr()?, peer);
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn v6_only_udp_wildcard_does_not_claim_ipv4_port() -> io::Result<()> {
        let v6 = bind_udp_with_policy(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)), false)?;
        let port = v6.local_addr()?.port();
        let v4 = bind_udp(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))?;
        bounded(&v6)?;
        bounded(&v4)?;
        let source_v6 = bind_udp(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)))?;
        let source_v4 = bind_udp(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        source_v4.send_to(b"ipv4", (Ipv4Addr::LOCALHOST, port))?;
        source_v6.send_to(b"ipv6", (Ipv6Addr::LOCALHOST, port))?;
        let mut buffer = [0; 8];
        let (size, remote) = v4.recv_from(&mut buffer)?;
        assert_eq!(&buffer[..size], b"ipv4");
        assert_eq!(remote, source_v4.local_addr()?);
        let (size, remote) = v6.recv_from(&mut buffer)?;
        assert_eq!(&buffer[..size], b"ipv6");
        assert_eq!(remote, source_v6.local_addr()?);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn win_sock_peer_ports_are_exclusive_even_with_reuse_address() -> io::Result<()> {
        use socket2::{Domain, Protocol, Socket, Type};
        for (ip, domain) in [
            (Ipv4Addr::LOCALHOST.into(), Domain::IPV4),
            (Ipv6Addr::UNSPECIFIED.into(), Domain::IPV6),
        ] {
            let bound = bind_udp(SocketAddr::new(ip, 0))?;
            let other = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
            other.set_reuse_address(true)?;
            assert!(other.bind(&bound.local_addr()?.into()).is_err());
        }
        // A dual-stack wildcard also owns the corresponding IPv4 port.
        let dual = bind_udp(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)))?;
        let other = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        other.set_reuse_address(true)?;
        let corresponding4 = SocketAddr::from((Ipv4Addr::UNSPECIFIED, dual.local_addr()?.port()));
        assert!(other.bind(&corresponding4.into()).is_err());
        Ok(())
    }
}
