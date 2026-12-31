// SPDX-License-Identifier: MPL-2.0

//! Non-consuming waits for connected sockets. Readiness is only a hint;
//! the socket owner still performs the I/O and handles any error/EOF.

use std::io;
use std::net::TcpStream;
use std::time::{Duration, Instant};

use crate::bridge_stream::BridgeStream;

#[derive(Clone, Copy)]
pub(crate) enum Interest {
    Read,
    Write,
    Disconnect,
}

#[derive(Default)]
struct Ready {
    any: bool,
    disconnected: bool,
}

#[cfg(unix)]
fn poll_once(socket: &TcpStream, interest: Interest, wait: Duration) -> io::Result<Ready> {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};

    let flags = match interest {
        Interest::Read => PollFlags::IN,
        Interest::Write => PollFlags::OUT,
        Interest::Disconnect => PollFlags::empty(),
    };
    let mut fds = [PollFd::new(socket, flags)];
    let timeout = Timespec::try_from(wait).map_err(io::Error::other)?;
    poll(&mut fds, Some(&timeout))?;
    let events = fds[0].revents();
    Ok(Ready {
        any: !events.is_empty(),
        disconnected: events.intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL),
    })
}

#[cfg(windows)]
fn poll_once(socket: &TcpStream, interest: Interest, wait: Duration) -> io::Result<Ready> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        WSAGetLastError, WSAPoll, POLLERR, POLLHUP, POLLNVAL, POLLRDNORM, POLLWRNORM, SOCKET_ERROR,
        WSAPOLLFD,
    };

    let events = match interest {
        // WSAPoll accepts normal read/write interests; terminal flags are
        // returned independently. For a status-only probe ignore readable
        // data. Do not recv() on a stream owned by another reader.
        Interest::Read | Interest::Disconnect => POLLRDNORM,
        Interest::Write => POLLWRNORM,
    };
    let mut fd = WSAPOLLFD {
        fd: socket.as_raw_socket() as _,
        events,
        revents: 0,
    };
    // Round upward rather than turn a positive sub-millisecond delay into
    // a busy poll. Every caller supplies a bounded, monotonic deadline.
    let timeout = wait.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
    // SAFETY: the initialized, stack-owned record and the borrowed socket
    // live for the call. No mode or socket option is changed.
    let result = unsafe { WSAPoll(&mut fd, 1, timeout) };
    if result == SOCKET_ERROR {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(Ready {
        any: fd.revents != 0,
        disconnected: fd.revents & (POLLHUP | POLLERR | POLLNVAL) != 0,
    })
}

/// Wait through interrupts/idle intervals, checking the original absolute
/// deadline and cancellation between bounded waits. Hangup/error also wakes
/// the owner so its next I/O (e.g. the TLS handshake) reports the real cause.
pub(crate) fn wait_tcp_until(
    socket: &TcpStream,
    interest: Interest,
    deadline: Instant,
    cancelled: impl Fn() -> bool,
) -> io::Result<()> {
    loop {
        if cancelled() {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        match poll_once(socket, interest, remaining.min(Duration::from_millis(250))) {
            Ok(ready) if ready.any => {
                if cancelled() {
                    return Err(io::Error::from(io::ErrorKind::Interrupted));
                }
                return Ok(());
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// A Relay registration may be inspected under a lock while its reader and
/// writer own the stream. Only positive terminal flags permit replacement;
/// a failed probe is not evidence that a live owner is gone. The owning
/// reader handles ordinary EOF even where the OS does not signal HUP.
pub(crate) fn connection_alive(socket: &TcpStream) -> bool {
    !poll_once(socket, Interest::Disconnect, Duration::ZERO).is_ok_and(|ready| ready.disconnected)
}

/// Preserve best-effort Hub TCP keepalive tuning without Unix-only
/// descriptor APIs on Windows.
pub(crate) fn configure_keepalive(socket: &TcpStream) {
    #[cfg(unix)]
    {
        use rustix::net::sockopt;
        let _ = sockopt::set_socket_keepalive(socket, true);
        let _ = sockopt::set_tcp_keepidle(socket, Duration::from_secs(120));
        let _ = sockopt::set_tcp_keepintvl(socket, Duration::from_secs(15));
        let _ = sockopt::set_tcp_keepcnt(socket, 3);
    }
    #[cfg(windows)]
    {
        use socket2::{SockRef, TcpKeepalive};
        let socket = SockRef::from(socket);
        let _ = socket.set_keepalive(true);
        let _ = socket.set_tcp_keepalive(
            &TcpKeepalive::new()
                .with_time(Duration::from_secs(120))
                .with_interval(Duration::from_secs(15))
                .with_retries(3),
        );
    }
}

pub(crate) fn bridge_peek(socket: &BridgeStream) -> io::Result<usize> {
    #[cfg(unix)]
    {
        rustix::net::recv(socket, &mut [0][..], rustix::net::RecvFlags::PEEK)
            .map(|(_, n)| n)
            .map_err(Into::into)
    }
    #[cfg(windows)]
    {
        socket.peek(&mut [0])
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;

    fn tcp_pair() -> io::Result<(TcpStream, TcpStream)> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let left = TcpStream::connect(listener.local_addr()?)?;
        let (right, _) = listener.accept()?;
        Ok((left, right))
    }

    #[test]
    fn wait_times_out_and_cancel_interrupts_pending_read() -> io::Result<()> {
        let (left, _right) = tcp_pair()?;
        let start = Instant::now();
        assert_eq!(
            wait_tcp_until(
                &left,
                Interest::Read,
                start + Duration::from_millis(40),
                || false
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::TimedOut
        );
        assert!(start.elapsed() >= Duration::from_millis(40));
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let (started, ready) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            started.send(()).unwrap();
            wait_tcp_until(
                &left,
                Interest::Read,
                Instant::now() + Duration::from_secs(8),
                || flag.load(Ordering::Acquire),
            )
        });
        ready.recv_timeout(Duration::from_secs(2)).unwrap();
        thread::sleep(Duration::from_millis(50));
        assert!(!worker.is_finished());
        let cancel = Instant::now();
        stop.store(true, Ordering::Release);
        assert_eq!(
            worker.join().unwrap().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        assert!(cancel.elapsed() < Duration::from_secs(2));
        Ok(())
    }

    #[test]
    fn liveness_is_non_consuming_and_reset_wakes_waiter() -> io::Result<()> {
        let (mut left, mut right) = tcp_pair()?;
        let limit = Some(Duration::from_secs(2));
        left.set_read_timeout(limit)?;
        right.set_write_timeout(limit)?;
        assert!(connection_alive(&left));
        right.write_all(b"unread record")?;
        wait_tcp_until(
            &left,
            Interest::Read,
            Instant::now() + Duration::from_secs(2),
            || false,
        )?;
        for _ in 0..10 {
            assert!(connection_alive(&left));
        }
        assert_eq!(left.read_timeout()?, limit);
        let mut bytes = [0; 13];
        left.read_exact(&mut bytes)?;
        assert_eq!(&bytes, b"unread record");
        // SO_LINGER=0 forces abortive close, not an orderly FIN.
        #[cfg(windows)]
        socket2::SockRef::from(&right).set_linger(Some(Duration::ZERO))?;
        #[cfg(unix)]
        rustix::net::sockopt::set_socket_linger(&right, Some(Duration::ZERO))?;
        drop(right);
        wait_tcp_until(
            &left,
            Interest::Read,
            Instant::now() + Duration::from_secs(2),
            || false,
        )?;
        assert!(!connection_alive(&left));
        let error = left.read(&mut [0; 1]).unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
        ));
        Ok(())
    }

    #[test]
    fn bridge_peek_preserves_backpressure_payload_and_half_close() -> io::Result<()> {
        let (mut app, mut bridge) = crate::bridge_stream::pair()?;
        for socket in [&app, &bridge] {
            #[cfg(unix)]
            {
                use rustix::net::sockopt;
                sockopt::set_socket_send_buffer_size(socket, 64 * 1024)?;
                assert!(sockopt::socket_send_buffer_size(socket)? < 2 * 1024 * 1024);
            }
            #[cfg(windows)]
            {
                let socket = socket2::SockRef::from(socket);
                socket.set_send_buffer_size(64 * 1024)?;
                assert!(socket.send_buffer_size()? < 2 * 1024 * 1024);
            }
        }
        let limit = Some(Duration::from_secs(5));
        app.set_read_timeout(limit)?;
        app.set_write_timeout(limit)?;
        bridge.set_nonblocking(true)?;
        assert_eq!(nonblocking_bridge_state(&bridge)?, ReadState::Idle);
        // A byte queued at a closed transfer window is not mistaken for EOF.
        app.write_all(b"a")?;
        let deadline = Instant::now() + Duration::from_secs(2);
        while nonblocking_bridge_state(&bridge)? == ReadState::Idle {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(nonblocking_bridge_state(&bridge)?, ReadState::Data);
        assert_eq!(bridge_peek(&bridge)?, 1);
        bridge.set_nonblocking(false)?;
        bridge.set_read_timeout(limit)?;
        bridge.set_write_timeout(limit)?;
        let mut first = [0; 1];
        bridge.read_exact(&mut first)?;
        assert_eq!(&first, b"a");
        let worker = thread::spawn(move || -> io::Result<()> {
            // The first side writes a buffer larger than normal socket
            // buffers while this side receives in small, delayed chunks.
            let mut input = vec![0; 2 * 1024 * 1024];
            for chunk in input.chunks_mut(8192) {
                bridge.read_exact(chunk)?;
                thread::sleep(Duration::from_micros(100));
            }
            assert!(input.iter().all(|byte| *byte == 37));
            bridge.set_nonblocking(true)?;
            let till = Instant::now() + Duration::from_secs(2);
            while nonblocking_bridge_state(&bridge)? == ReadState::Idle {
                assert!(Instant::now() < till);
                thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(nonblocking_bridge_state(&bridge)?, ReadState::Eof);
            bridge.set_nonblocking(false)?;
            bridge.write_all(&vec![73; 2 * 1024 * 1024])?;
            bridge.shutdown(Shutdown::Write)?;
            Ok(())
        });
        app.write_all(&vec![37; 2 * 1024 * 1024])?;
        app.shutdown(Shutdown::Write)?;
        let mut output = Vec::new();
        app.read_to_end(&mut output)?;
        assert_eq!(output, vec![73; 2 * 1024 * 1024]);
        worker.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn hub_keepalive_uses_native_socket_options() -> io::Result<()> {
        let (socket, _peer) = tcp_pair()?;
        configure_keepalive(&socket);
        #[cfg(unix)]
        assert!(rustix::net::sockopt::socket_keepalive(&socket)?);
        #[cfg(windows)]
        assert!(socket2::SockRef::from(&socket).keepalive()?);
        Ok(())
    }

    #[test]
    fn repeated_tcp_readiness_and_half_close_release_endpoints() -> io::Result<()> {
        for _ in 0..24 {
            let (mut left, mut right) = tcp_pair()?;
            left.set_read_timeout(Some(Duration::from_secs(2)))?;
            right.set_read_timeout(Some(Duration::from_secs(2)))?;
            wait_tcp_until(
                &left,
                Interest::Write,
                Instant::now() + Duration::from_secs(2),
                || false,
            )?;
            right.shutdown(Shutdown::Write)?;
            wait_tcp_until(
                &left,
                Interest::Read,
                Instant::now() + Duration::from_secs(2),
                || false,
            )?;
            assert_eq!(left.peek(&mut [0; 1])?, 0);
            left.write_all(b"reverse")?;
            let mut bytes = [0; 7];
            right.read_exact(&mut bytes)?;
            assert_eq!(&bytes, b"reverse");
        }
        Ok(())
    }
}
