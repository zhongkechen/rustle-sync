// SPDX-License-Identifier: MPL-2.0

//! Ordinary TCP listener ownership. LAN group delivery uses separate sockets.

use std::io;
use std::net::{Ipv6Addr, SocketAddr, TcpListener, ToSocketAddrs};

/// Bind exactly one resolved address. Windows listeners are exclusive even
/// if a second process tries SO_REUSEADDR. Explicit IPv6 stays IPv6-only;
/// only an explicitly requested wildcard may accept both address families.
pub(crate) fn bind_tcp(
    address: impl ToSocketAddrs,
    dual_wildcard: bool,
) -> io::Result<TcpListener> {
    #[cfg(unix)]
    {
        // Preserve the call site's ordinary Unix binding policy; the peer
        // dual-stack special case below retains its previous socket options.
        let _ = dual_wildcard;
        TcpListener::bind(address)
    }
    #[cfg(windows)]
    {
        use socket2::{Domain, Protocol, Socket, Type};

        let mut last = None;
        for address in address.to_socket_addrs()? {
            let result = (|| {
                let socket = Socket::new(
                    Domain::for_address(address),
                    Type::STREAM,
                    Some(Protocol::TCP),
                )?;
                socket.set_exclusive_address(true)?;
                if let SocketAddr::V6(v6) = address {
                    socket.set_only_v6(!(v6.ip().is_unspecified() && dual_wildcard))?;
                }
                socket.bind(&address.into())?;
                socket.listen(128)?;
                Ok(socket.into())
            })();
            match result {
                Ok(listener) => return Ok(listener),
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "TCP listener has no address")
        }))
    }
}

fn bind_dual_peer(address: SocketAddr) -> io::Result<TcpListener> {
    #[cfg(unix)]
    {
        if let SocketAddr::V6(v6) = address {
            if v6.ip().is_unspecified() {
                let fd = rustix::net::socket(
                    rustix::net::AddressFamily::INET6,
                    rustix::net::SocketType::STREAM,
                    None,
                )?;
                rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
                let _ = rustix::net::sockopt::set_socket_reuseaddr(&fd, true);
                let _ = rustix::net::sockopt::set_ipv6_v6only(&fd, false);
                rustix::net::bind(&fd, &address)?;
                rustix::net::listen(&fd, 128)?;
                return Ok(TcpListener::from(fd));
            }
        }
    }
    bind_tcp(address, true)
}

/// Only the configured IPv4 wildcard can be promoted to dual-stack with a
/// fallback to the original address. Explicit addresses keep their family.
pub(crate) fn bind_peer(address: &str, enable_ipv6: bool) -> io::Result<TcpListener> {
    if enable_ipv6 {
        match address.parse::<SocketAddr>() {
            Ok(SocketAddr::V4(v4)) if v4.ip().is_unspecified() => {
                bind_dual_peer(SocketAddr::from((Ipv6Addr::UNSPECIFIED, v4.port())))
                    .or_else(|_| bind_tcp(address, false))
            }
            Ok(address) => bind_dual_peer(address),
            Err(_) => bind_tcp(address, false),
        }
    } else {
        bind_tcp(address, false)
    }
}

/// Tracker's advertised TCP port is also its UDP port. Unlike peer uTP,
/// Tracker has no independently advertised UDP fallback. If the UDP bind
/// fails, the not-yet-published TCP listener is dropped by this function.
#[cfg(any(windows, test))]
pub(crate) fn bind_tracker<T, E>(
    address: impl ToSocketAddrs,
    bind_udp: impl FnOnce(SocketAddr) -> Result<T, E>,
) -> Result<(TcpListener, T), E>
where
    E: From<io::Error>,
{
    let tcp = bind_tcp(address, true)?;
    let udp = bind_udp(tcp.local_addr()?)?;
    Ok((tcp, udp))
}

/// Test fixture: a port assigned by the UDP allocator may be occupied or
/// excluded for TCP (and vice versa), especially on Windows hosted runners.
/// Reserve both protocols before exercising the behavior under test. Retry
/// only setup collisions, never the operation or the checks being tested.
#[cfg(test)]
pub(crate) fn test_bind_tcp_udp_pair(
    ip: std::net::IpAddr,
) -> io::Result<(TcpListener, std::net::UdpSocket)> {
    let mut rejected = Vec::new();
    let mut latest_error = None;
    for _ in 0..32 {
        let tcp = bind_tcp(SocketAddr::new(ip, 0), false)?;
        let address = tcp.local_addr()?;
        match crate::udp_listener::bind_udp(address) {
            Ok(udp) => return Ok((tcp, udp)),
            Err(error)
                if error.kind() == io::ErrorKind::AddrInUse
                    || (cfg!(windows) && error.raw_os_error() == Some(10013)) =>
            {
                // Keep rejected candidates reserved for this setup, so the
                // OS cannot assign the same unusable port over and over.
                latest_error = Some(error);
                rejected.push(tcp);
            }
            Err(error) => return Err(error),
        }
    }
    Err(latest_error.expect("fixture failed to reserve a TCP/UDP port"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpStream};
    use std::time::{Duration, Instant};

    fn exchange(listener: &TcpListener, destination: SocketAddr) -> io::Result<SocketAddr> {
        let timeout = Duration::from_secs(2);
        let mut client = TcpStream::connect_timeout(&destination, timeout)?;
        client.set_read_timeout(Some(timeout))?;
        client.set_write_timeout(Some(timeout))?;
        // Bound accept even if a foreign endpoint intercepted a connection:
        // failing the test must not leave a native job stuck.
        listener.set_nonblocking(true)?;
        let deadline = Instant::now() + timeout;
        let result = loop {
            match listener.accept() {
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                result => break result,
            }
        };
        listener.set_nonblocking(false)?;
        let (mut accepted, source) = result?;
        accepted.set_nonblocking(false)?;
        accepted.set_read_timeout(Some(timeout))?;
        accepted.set_write_timeout(Some(timeout))?;
        assert_eq!(source.port(), client.local_addr()?.port());
        assert_eq!(accepted.local_addr()?.port(), listener.local_addr()?.port());
        client.write_all(b"peer")?;
        let mut data = [0; 4];
        accepted.read_exact(&mut data)?;
        assert_eq!(&data, b"peer");
        accepted.write_all(b"hub!")?;
        client.read_exact(&mut data)?;
        assert_eq!(&data, b"hub!");
        Ok(source)
    }

    #[test]
    fn peer_wildcard_accepts_both_families_on_actual_port() -> io::Result<()> {
        let listener = bind_peer("0.0.0.0:0", true)?;
        let address = listener.local_addr()?;
        assert!(address.is_ipv6() && address.ip().is_unspecified());
        assert_ne!(address.port(), 0);
        let ipv4 = exchange(
            &listener,
            SocketAddr::from((Ipv4Addr::LOCALHOST, address.port())),
        )?;
        let SocketAddr::V6(source) = ipv4 else {
            panic!("expected mapped IPv4 source");
        };
        assert_eq!(source.ip().to_ipv4_mapped(), Some(Ipv4Addr::LOCALHOST));
        let ipv6 = exchange(
            &listener,
            SocketAddr::from((Ipv6Addr::LOCALHOST, address.port())),
        )?;
        assert_eq!(ipv6.ip(), Ipv6Addr::LOCALHOST);
        Ok(())
    }

    #[test]
    fn explicit_and_ipv4_only_peer_addresses_are_not_promoted() -> io::Result<()> {
        for host in ["127.0.0.1:0", "[::1]:0"] {
            let address: SocketAddr = host.parse().unwrap();
            let listener = bind_peer(host, true)?;
            let bound = listener.local_addr()?;
            assert_eq!(bound.ip(), address.ip());
            assert_ne!(bound.port(), 0);
            exchange(&listener, bound)?;
        }
        let ipv4 = bind_peer("0.0.0.0:0", false)?;
        assert_eq!(ipv4.local_addr()?.ip(), Ipv4Addr::UNSPECIFIED);
        exchange(
            &ipv4,
            SocketAddr::from((Ipv4Addr::LOCALHOST, ipv4.local_addr()?.port())),
        )?;
        Ok(())
    }

    #[test]
    fn ordinary_collision_is_rejected_and_unconnected_port_releases() -> io::Result<()> {
        for host in ["127.0.0.1:0", "[::1]:0"] {
            let listener = bind_tcp(host, false)?;
            let address = listener.local_addr()?;
            assert!(bind_tcp(address, false).is_err());
            drop(listener);
            // No established stream here: this isolates listener ownership
            // from TCP TIME_WAIT / active connection shutdown contracts.
            let new = bind_tcp(address, false)?;
            assert_eq!(new.local_addr()?, address);
        }
        Ok(())
    }

    #[test]
    fn tracker_pair_uses_actual_port_and_drops_tcp_on_udp_collision() -> io::Result<()> {
        use crate::udp_listener::bind_udp;
        let (reservation, blocker) = test_bind_tcp_udp_pair(Ipv4Addr::LOCALHOST.into())?;
        let address = blocker.local_addr()?;
        assert_eq!(reservation.local_addr()?, address);
        drop(reservation);
        let mut reached_udp = false;
        assert!(bind_tracker(address, |bound| {
            reached_udp = true;
            assert_eq!(bound, address);
            bind_udp(bound)
        })
        .is_err());
        // Prove it was a real UDP collision, not an unrelated TCP bind error.
        assert!(reached_udp);
        // The failed combined allocation must not retain the TCP listener.
        let available = bind_tcp(address, false)?;
        assert_eq!(available.local_addr()?, address);
        drop(available);
        drop(blocker);
        let (tcp, udp) = bind_tracker(address, bind_udp)?;
        assert_eq!(tcp.local_addr()?, udp.local_addr()?);
        assert_eq!(tcp.local_addr()?, address);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn exclusive_dual_stack_owner_rejects_reuse_but_v6_only_is_separate() -> io::Result<()> {
        use socket2::{Domain, Protocol, Socket, Type};
        let listener = bind_tcp("[::]:0", true)?;
        let port = listener.local_addr()?.port();
        for (domain, address) in [
            (
                Domain::IPV4,
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
            ),
            (
                Domain::IPV6,
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)),
            ),
        ] {
            let rival = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
            rival.set_reuse_address(true)?;
            assert!(rival.bind(&address.into()).is_err());
        }
        drop(listener);
        let v6_only = bind_tcp(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)), false)?;
        let v4 = bind_tcp(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)), false)?;
        assert_eq!(v6_only.local_addr()?.port(), v4.local_addr()?.port());
        exchange(&v6_only, SocketAddr::from((Ipv6Addr::LOCALHOST, port)))?;
        exchange(&v4, SocketAddr::from((Ipv4Addr::LOCALHOST, port)))?;
        Ok(())
    }
}
