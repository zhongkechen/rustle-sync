// SPDX-License-Identifier: MPL-2.0

//! Private bidirectional byte streams used inside the relay and uTP bridges.
//! These endpoints are not peers and do not replace remote peer addresses.

use std::io;

#[cfg(unix)]
pub(crate) type BridgeStream = std::os::unix::net::UnixStream;
#[cfg(windows)]
pub(crate) type BridgeStream = std::net::TcpStream;

pub(crate) fn pair() -> std::io::Result<(BridgeStream, BridgeStream)> {
    #[cfg(unix)]
    {
        BridgeStream::pair()
    }
    #[cfg(windows)]
    {
        tcp::pair()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReadState {
    Idle,
    Data,
    Eof,
}

/// For the **single owner of the nonblocking bridge endpoint** only (uTP).
/// The bridge is already nonblocking; on Windows MSG_PEEK has no per-call
/// DONTWAIT equivalent. Never toggle mode on a shared socket to probe it.
pub(crate) fn nonblocking_bridge_state(socket: &BridgeStream) -> io::Result<ReadState> {
    #[cfg(unix)]
    let result = rustix::net::recv(
        socket,
        &mut [0][..],
        rustix::net::RecvFlags::PEEK | rustix::net::RecvFlags::DONTWAIT,
    )
    .map(|(_, n)| n)
    .map_err(io::Error::from);
    #[cfg(windows)]
    let result = socket.peek(&mut [0]);

    match result {
        Ok(0) => Ok(ReadState::Eof),
        Ok(_) => Ok(ReadState::Data),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(ReadState::Idle)
        }
        Err(error) => Err(error),
    }
}

/// Retain the existing bridge regression API against the shared production probe.
#[cfg(test)]
pub(crate) fn nonblocking_eof(stream: &BridgeStream) -> bool {
    nonblocking_bridge_state(stream).is_ok_and(|state| state == ReadState::Eof)
}

// Exercise the same TCP fallback on Unix in unit tests, while production
// Unix builds retain the original anonymous socketpair.
#[cfg(any(windows, test))]
mod tcp {
    use std::io;
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
    use std::time::{Duration, Instant};

    const SETUP_TIMEOUT: Duration = Duration::from_secs(2);

    fn listener() -> io::Result<TcpListener> {
        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        #[cfg(unix)]
        {
            TcpListener::bind(local)
        }
        #[cfg(windows)]
        {
            // On Winsock, binding without SO_EXCLUSIVEADDRUSE lets another
            // process bind with SO_REUSEADDR and divert incoming connections.
            // Set exclusivity *before* binding and never expose any non-loopback
            // listener or persistent port.
            use socket2::{Domain, Protocol, Socket, Type};
            let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
            socket.set_exclusive_address(true)?;
            socket.bind(&local.into())?;
            socket.listen(8)?;
            Ok(socket.into())
        }
    }

    pub(super) fn pair() -> io::Result<(TcpStream, TcpStream)> {
        let listener = listener()?;
        let deadline = Instant::now() + SETUP_TIMEOUT;
        let outgoing = TcpStream::connect_timeout(&listener.local_addr()?, SETUP_TIMEOUT)?;
        let incoming = accept_connected(&listener, &outgoing, deadline)?;
        // Closing the listener before either endpoint escapes removes the
        // rendezvous address. The connected sockets stay alive.
        drop(listener);
        outgoing.set_nodelay(true)?;
        incoming.set_nodelay(true)?;
        Ok((outgoing, incoming))
    }

    // TCP connect/accept is not equivalent to socketpair: a third process
    // can arrive first. Both ends' kernel-reported four-tuples must agree.
    // Keep the outgoing connection open throughout; a distinct TCP connection
    // cannot own this same tuple. Never send or consume application bytes
    // during setup. Failure or a local connection flood can only deny setup.
    fn accept_connected(
        listener: &TcpListener,
        outgoing: &TcpStream,
        deadline: Instant,
    ) -> io::Result<TcpStream> {
        let local = outgoing.local_addr()?;
        let remote = outgoing.peer_addr()?;
        if !local.ip().is_loopback() || remote != listener.local_addr()? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bridge connector does not match the private listener",
            ));
        }
        listener.set_nonblocking(true)?;
        loop {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "private bridge connection was not accepted",
                ));
            }
            match listener.accept() {
                Ok((incoming, peer)) => {
                    if peer == local && incoming.local_addr()? == remote {
                        // Do not depend on whether accept inherits O_NONBLOCK.
                        incoming.set_nonblocking(false)?;
                        return Ok(incoming);
                    }
                    // Close unrelated connections without ever reading their
                    // data or passing their handles to protocol participants.
                    drop(incoming);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::{Read, Write};
        use std::net::Shutdown;

        #[test]
        fn unrelated_connection_is_never_returned() -> io::Result<()> {
            let listener = listener()?;
            let address = listener.local_addr()?;
            let mut unrelated = TcpStream::connect_timeout(&address, SETUP_TIMEOUT)?;
            unrelated.set_read_timeout(Some(SETUP_TIMEOUT))?;
            unrelated.set_write_timeout(Some(SETUP_TIMEOUT))?;
            unrelated.write_all(b"not bridge data")?;
            let mut outgoing = TcpStream::connect_timeout(&address, SETUP_TIMEOUT)?;
            let mut incoming =
                accept_connected(&listener, &outgoing, Instant::now() + SETUP_TIMEOUT)?;
            // The actual connector must be paired by its endpoint, regardless
            // of acceptance order. An unrelated socket cannot supply data.
            assert_eq!(incoming.peer_addr()?, outgoing.local_addr()?);
            assert_eq!(incoming.local_addr()?, outgoing.peer_addr()?);
            incoming.set_read_timeout(Some(SETUP_TIMEOUT))?;
            outgoing.write_all(b"actual bridge")?;
            let mut bytes = [0; 13];
            incoming.read_exact(&mut bytes)?;
            assert_eq!(&bytes, b"actual bridge");
            drop(listener);
            let result = unrelated.read(&mut [0]);
            match result {
                Ok(0) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                    ) => {}
                other => panic!("unrelated socket was not closed: {other:?}"),
            }
            Ok(())
        }

        #[cfg(windows)]
        #[test]
        fn listener_refuses_rebind_even_with_reuse_address() -> io::Result<()> {
            use socket2::{Domain, Protocol, Socket, Type};
            let listener = listener()?;
            let other = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
            other.set_reuse_address(true)?;
            assert!(other.bind(&listener.local_addr()?.into()).is_err());
            Ok(())
        }

        #[test]
        fn missing_expected_connection_times_out() -> io::Result<()> {
            let listener = listener()?;
            let outgoing = TcpStream::connect_timeout(&listener.local_addr()?, SETUP_TIMEOUT)?;
            // Remove the expected socket, but keep both ends open, so no
            // other connection can acquire its tuple.
            let (_already_accepted, _) = listener.accept()?;
            let error = accept_connected(
                &listener,
                &outgoing,
                Instant::now() + Duration::from_millis(30),
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            Ok(())
        }

        #[test]
        fn tcp_bridge_supports_bidirectional_stream_and_half_close() -> io::Result<()> {
            let (mut left, mut right) = pair()?;
            let limit = Some(SETUP_TIMEOUT);
            for endpoint in [&left, &right] {
                endpoint.set_read_timeout(limit)?;
                endpoint.set_write_timeout(limit)?;
            }
            let mut clone = left.try_clone()?;
            // A bridge pumps nonblocking data from the app. Empty input
            // must not block or pretend to be EOF.
            right.set_nonblocking(true)?;
            assert_eq!(
                right.read(&mut [0; 1]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            right.set_nonblocking(false)?;
            let worker = std::thread::spawn(move || -> io::Result<()> {
                let mut input = Vec::new();
                right.read_to_end(&mut input)?;
                assert_eq!(input, vec![42; 1024 * 1024]);
                right.write_all(b"response")?;
                right.shutdown(Shutdown::Write)
            });
            // A cloned handle must write to the same stream, and half-close
            // must preserve the reverse direction.
            clone.write_all(&vec![42; 1024 * 1024])?;
            clone.shutdown(Shutdown::Write)?;
            let mut result = Vec::new();
            left.read_to_end(&mut result)?;
            assert_eq!(result, b"response");
            worker.join().expect("bridge worker panicked")?;
            Ok(())
        }

        #[test]
        fn tcp_bridge_read_timeout_is_bounded() -> io::Result<()> {
            let (mut left, _right) = pair()?;
            left.set_read_timeout(Some(Duration::from_millis(30)))?;
            let error = left.read(&mut [0; 1]).unwrap_err();
            assert!(matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ));
            Ok(())
        }
    }
}

#[cfg(test)]
#[test]
fn platform_pair_preserves_bytes_and_half_close() -> std::io::Result<()> {
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::time::Duration;

    let (mut app, mut bridge) = pair()?;
    for endpoint in [&app, &bridge] {
        endpoint.set_read_timeout(Some(Duration::from_secs(2)))?;
        endpoint.set_write_timeout(Some(Duration::from_secs(2)))?;
    }
    app.write_all(b"payload")?;
    app.shutdown(Shutdown::Write)?;
    let mut data = Vec::new();
    bridge.read_to_end(&mut data)?;
    assert_eq!(data, b"payload");
    bridge.write_all(b"reply")?;
    bridge.shutdown(Shutdown::Write)?;
    data.clear();
    app.read_to_end(&mut data)?;
    assert_eq!(data, b"reply");
    Ok(())
}

#[cfg(test)]
#[test]
fn nonblocking_eof_never_consumes_pending_bytes() -> std::io::Result<()> {
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::time::{Duration, Instant};

    let (mut app, mut bridge) = pair()?;
    bridge.set_nonblocking(true)?;
    app.set_write_timeout(Some(Duration::from_secs(2)))?;
    assert!(!nonblocking_eof(&bridge));
    app.write_all(b"x")?;
    app.shutdown(Shutdown::Write)?;
    // Poll actual bytes because the Windows loopback packet can arrive
    // asynchronously. A short read deadline bounds this test on every OS.
    let deadline = Instant::now() + Duration::from_secs(2);
    'read: loop {
        assert!(!nonblocking_eof(&bridge), "pending byte is not EOF");
        let mut data = [0];
        match bridge.read(&mut data) {
            Ok(1) => {
                assert_eq!(data, [b'x']);
                break 'read;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => (),
            other => panic!("expected pending byte: {other:?}"),
        }
        assert!(
            Instant::now() < deadline,
            "bridge payload was not delivered"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    while !nonblocking_eof(&bridge) {
        assert!(Instant::now() < deadline, "bridge EOF was not observed");
        std::thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}
