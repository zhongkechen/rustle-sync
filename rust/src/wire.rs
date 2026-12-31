// SPDX-License-Identifier: MPL-2.0

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::Aes128;
use anyhow::{bail, ensure, Context, Result};
use flate2::{write::ZlibEncoder, Compression, Decompress, FlushDecompress, Status};
use num_bigint::BigUint;
use openssl::ssl::{ErrorCode, SslAlert, SslStream};
use subtle::ConstantTimeEq;

use crate::bencode::{bytes, decode, dict, frame, int, Value, MAX_RECORD};
#[cfg(test)]
use crate::bridge_stream;
use crate::bridge_stream::BridgeStream;
use crate::crypto::{random, sha1};

const MODULUS: &str = concat!(
    "d77946826e811914b39401d56a0a7843a8e7575d738c672a090ab1187d690dc4",
    "3872fc06a7b6a43f3b95beaec7df04b9d242ebdc481111283216ce816e004b78",
    "6c5fce856780d41837d95ad787a50bbe90bd3a9c98ac0f5fc0de744b1cde1891",
    "690894bc1f65e00de15b4b2aa6d87100c9ecc2527e45eb849deb14bb2049b163",
    "ea04187fd27c1bd9c7958cd40ce7067a9c024f9b7c5a0b4f5003686161f0605b"
);
const GREETING: &[u8] = b"RESSN\0";
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const OPERATION_TIMEOUT: Duration = Duration::from_secs(180);
const READ_CHUNK: usize = 64 * 1024;
pub(crate) const VERSION: &[u8] = b"3.1.3";
const SRP_CIPHERTEXT_ONLY: usize = 4;

pub(crate) type ChannelId = [u8; 4];
pub(crate) type PeerId = [u8; 20];

/// Distinguish transient socket I/O from identically classified filesystem
/// errors. Preserve the original error text and underlying io::Error.
#[derive(Debug)]
pub(crate) struct PeerTransientIo(String);

impl std::fmt::Display for PeerTransientIo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn peer_io(error: io::Error) -> anyhow::Error {
    if matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::BrokenPipe | io::ErrorKind::TimedOut
    ) {
        let context = PeerTransientIo(error.to_string());
        anyhow::Error::new(error).context(context)
    } else {
        error.into()
    }
}

pub(crate) struct Credential {
    pub(crate) password: Vec<u8>,
    pub(crate) encryption_key: Option<[u8; 16]>,
    pub(crate) ciphertext_only: bool,
}

impl Credential {
    pub(crate) fn plain(password: Vec<u8>) -> Self {
        Self {
            password,
            encryption_key: None,
            ciphertext_only: false,
        }
    }

    fn srp_password(&self, peer_type: Option<i64>) -> (Vec<u8>, bool) {
        if let Some(key) = &self.encryption_key {
            if !self.ciphertext_only && peer_type != Some(SRP_CIPHERTEXT_ONLY as i64) {
                return ([&self.password[..], &key[..]].concat(), true);
            }
        }
        (self.password.clone(), false)
    }
}

fn peer_type(message: &Value) -> Result<Option<i64>> {
    match message.get("type") {
        Some(_) => Ok(Some(message.num("type")?)),
        None => Ok(None),
    }
}

struct StreamCipher {
    cipher: Aes128,
    nonce: u128,
    counter: u128,
    used: usize,
    block: [u8; 16],
}

impl StreamCipher {
    fn new(key: &[u8], nonce: &[u8]) -> Result<Self> {
        let mut counter = [0; 16];
        counter[12..].copy_from_slice(&key[16..20]);
        Ok(Self {
            cipher: Aes128::new_from_slice(&key[..16]).expect("fixed AES-128 key"),
            nonce: u128::from_le_bytes(nonce.try_into().context("invalid SRP nonce")?),
            counter: u128::from_be_bytes(counter),
            used: 16,
            block: [0; 16],
        })
    }

    fn xor(&mut self, data: &mut [u8]) {
        let mut data = data;
        while !data.is_empty() {
            if self.used == 16 {
                let mut block = (self.nonce ^ self.counter).to_le_bytes().into();
                self.cipher.encrypt_block(&mut block);
                self.block = block.into();
                self.counter += 16;
                self.used = 0;
            }
            let size = (16 - self.used).min(data.len());
            for (byte, key) in data[..size].iter_mut().zip(&self.block[self.used..]) {
                *byte ^= key;
            }
            self.used += size;
            data = &mut data[size..];
        }
    }
}

struct Srp {
    raw_modulus: Vec<u8>,
    modulus: BigUint,
    generator: BigUint,
    multiplier: BigUint,
    private: BigUint,
    public_power: BigUint,
}

impl Srp {
    fn new() -> Self {
        let raw_modulus = hex::decode(MODULUS).expect("protocol constant");
        let modulus = BigUint::from_bytes_be(&raw_modulus);
        let generator = BigUint::from(2_u8);
        let mut padded = vec![0; raw_modulus.len()];
        *padded.last_mut().unwrap() = 2;
        let multiplier = BigUint::from_bytes_be(&sha1(&[&raw_modulus, &padded]));
        let private = BigUint::from_bytes_be(&random::<32>()) + modulus.bits();
        let public_power = generator.modpow(&private, &modulus);
        Self {
            raw_modulus,
            modulus,
            generator,
            multiplier,
            private,
            public_power,
        }
    }

    fn private_key(&self, share: &[u8], password: &[u8], salt: &[u8]) -> BigUint {
        BigUint::from_bytes_be(&sha1(&[salt, &sha1(&[share, b":", password])]))
    }

    fn public_value(&self, raw: &[u8]) -> Result<BigUint> {
        ensure!(
            !raw.is_empty() && raw.len() <= self.raw_modulus.len(),
            "invalid SRP public value length"
        );
        let public = BigUint::from_bytes_be(raw);
        ensure!(
            public != BigUint::ZERO && public < self.modulus,
            "invalid SRP public value"
        );
        Ok(public)
    }

    fn scramble(&self, initiator: &[u8], responder: &[u8]) -> Result<BigUint> {
        let length = self.raw_modulus.len();
        let mut padded = vec![0; 2 * length];
        padded[length - initiator.len()..length].copy_from_slice(initiator);
        padded[2 * length - responder.len()..].copy_from_slice(responder);
        let scramble = BigUint::from_bytes_be(&sha1(&[&padded]));
        ensure!(scramble != BigUint::ZERO, "invalid SRP scramble");
        Ok(scramble)
    }

    fn proof(
        &self,
        share: &[u8],
        salt: &[u8],
        initiator: &[u8],
        responder: &[u8],
        session: &[u8],
    ) -> [u8; 20] {
        let mut group = sha1(&[&self.raw_modulus]);
        for (left, right) in group.iter_mut().zip(sha1(&[b"\x02"])) {
            *left ^= right;
        }
        sha1(&[&group, &sha1(&[share]), salt, initiator, responder, session])
    }
}

fn session_secret(secret: BigUint) -> [u8; 40] {
    let number = secret.to_bytes_be();
    let mut session = [0; 40];
    session[..20].copy_from_slice(&sha1(&[&number, &[0, 0, 0, 0]]));
    session[20..].copy_from_slice(&sha1(&[&number, &[0, 0, 0, 1]]));
    session
}

fn read_exact(stream: &mut Stream, data: &mut [u8]) -> Result<()> {
    read_exact_until(stream, data, Instant::now() + IO_TIMEOUT)
}

fn read_exact_until(stream: &mut Stream, data: &mut [u8], deadline: Instant) -> Result<()> {
    let mut remaining = data;
    while !remaining.is_empty() {
        let timeout = deadline
            .saturating_duration_since(Instant::now())
            .min(IO_TIMEOUT);
        if timeout.is_zero() {
            return Err(peer_io(io::Error::new(
                io::ErrorKind::TimedOut,
                "peer read timed out",
            )));
        }
        stream.set_read_timeout(Some(timeout))?;
        match stream.read(remaining) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
            Ok(size) => remaining = &mut remaining[size..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(peer_io(error)),
        }
    }
    Ok(())
}

fn read_message(mut read: impl FnMut(&mut [u8]) -> Result<()>) -> Result<Value> {
    let mut header = [0; 4];
    read(&mut header)?;
    let length = u32::from_be_bytes(header) as usize;
    ensure!((1..=4096).contains(&length), "invalid greeting length");
    let mut data = vec![0; length];
    read(&mut data)?;
    decode(&data)
}

fn receive_plain(stream: &mut Stream) -> Result<Value> {
    read_message(|data| read_exact(stream, data))
}

pub(crate) enum Stream {
    Tcp(TcpStream),
    Relayed(BridgeStream, SocketAddr),
    Utp(BridgeStream, SocketAddr),
    Docker(crate::cli::docker::DockerStream),
    Tls(Box<SslStream<TcpStream>>),
}

impl From<TcpStream> for Stream {
    fn from(stream: TcpStream) -> Self {
        Self::Tcp(stream)
    }
}

pub(crate) fn is_tls_eof(error: &openssl::ssl::Error) -> bool {
    error.code() == ErrorCode::ZERO_RETURN
        || (error.code() == ErrorCode::SYSCALL
            && error.io_error().is_none()
            && error.ssl_error().is_none())
        || (error.code() == ErrorCode::SSL
            && error.ssl_error().is_some_and(|stack| {
                stack
                    .errors()
                    .iter()
                    .any(|err| err.reason() == Some("unexpected eof while reading"))
            }))
}

fn is_tls_eof_io(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<openssl::ssl::Error>())
        .is_some_and(is_tls_eof)
}

pub(crate) fn is_bittorrent_opening(prefix: &[u8; 4]) -> bool {
    prefix == b"\x13Bit"
}

impl Stream {
    // Darwin rejects setsockopt on a fully closed socket with EINVAL,
    // before a write can report EPIPE. Do not treat arbitrary InvalidInput
    // as a peer failure: corroborate the OS error with nonblocking EOF.
    // The one-byte MSG_PEEK never consumes an unread protocol frame.
    fn socket_option_error(&self, error: io::Error) -> anyhow::Error {
        #[cfg(unix)]
        if error.raw_os_error() == Some(libc::EINVAL) {
            use rustix::net::{recv, RecvFlags};
            let flags = RecvFlags::PEEK | RecvFlags::DONTWAIT;
            let mut probe = [0u8; 1];
            let closed = match self {
                Self::Tcp(stream) => recv(stream, &mut probe[..], flags),
                Self::Relayed(stream, _) | Self::Utp(stream, _) => {
                    recv(stream, &mut probe[..], flags)
                }
                Self::Docker(stream) => recv(&stream.bridge.socket, &mut probe[..], flags),
                Self::Tls(stream) => recv(stream.get_ref(), &mut probe[..], flags),
            };
            if matches!(closed, Ok((_, 0))) {
                let context = PeerTransientIo(error.to_string());
                return anyhow::Error::new(error).context(context);
            }
        }
        peer_io(error)
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        match self {
            Self::Tcp(stream) => stream.set_read_timeout(timeout),
            Self::Relayed(stream, _) | Self::Utp(stream, _) => stream.set_read_timeout(timeout),
            Self::Docker(stream) => stream.bridge.socket.set_read_timeout(timeout),
            Self::Tls(stream) => stream.get_ref().set_read_timeout(timeout),
        }
        .map_err(|error| self.socket_option_error(error))
    }

    fn prepare(&self) -> Result<()> {
        match self {
            Self::Tcp(stream) => {
                stream
                    .set_nodelay(true)
                    .map_err(|error| self.socket_option_error(error))?;
                stream.set_write_timeout(Some(IO_TIMEOUT))
            }
            Self::Relayed(stream, _) | Self::Utp(stream, _) => {
                stream.set_write_timeout(Some(IO_TIMEOUT))
            }
            Self::Docker(stream) => stream.bridge.socket.set_write_timeout(Some(IO_TIMEOUT)),
            Self::Tls(stream) => stream.get_ref().set_write_timeout(Some(IO_TIMEOUT)),
        }
        .map_err(|error| self.socket_option_error(error))
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tcp(stream) => stream.peer_addr(),
            Self::Relayed(_, endpoint) | Self::Utp(_, endpoint) => Ok(*endpoint),
            Self::Docker(stream) => Ok(stream.address),
            Self::Tls(stream) => stream.get_ref().peer_addr(),
        }
    }

    fn peek(&mut self) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.peek(&mut [0]),
            Self::Relayed(stream, _) | Self::Utp(stream, _) => {
                #[cfg(unix)]
                {
                    rustix::net::recv(stream, &mut [0][..], rustix::net::RecvFlags::PEEK)
                        .map(|(_, length)| length)
                        .map_err(Into::into)
                }
                #[cfg(windows)]
                {
                    stream.peek(&mut [0])
                }
            }
            Self::Docker(stream) => {
                #[cfg(unix)]
                {
                    rustix::net::recv(
                        &stream.bridge.socket,
                        &mut [0][..],
                        rustix::net::RecvFlags::PEEK,
                    )
                    .map(|(_, length)| length)
                    .map_err(Into::into)
                }
                #[cfg(windows)]
                {
                    stream.bridge.socket.peek(&mut [0])
                }
            }
            Self::Tls(stream) => loop {
                match stream.ssl_peek(&mut [0]) {
                    Ok(length) => return Ok(length),
                    Err(error) if is_tls_eof(&error) => return Ok(0),
                    Err(error)
                        if error.code() == ErrorCode::WANT_READ && error.io_error().is_none() => {}
                    Err(error) => {
                        return Err(error.into_io_error().unwrap_or_else(io::Error::other));
                    }
                }
            },
        }
    }

    /// Inspect a direct TCP record without consuming any TLS bytes.
    pub(crate) fn standard_tls_opening(&self) -> Result<bool> {
        let Self::Tcp(socket) = self else {
            return Ok(false);
        };
        self.set_read_timeout(Some(IO_TIMEOUT))?;
        let mut first = [0];
        ensure!(socket.peek(&mut first)? == 1, "peer closed before opening");
        Ok(first[0] == 0x16)
    }

    pub(crate) fn into_tcp(self) -> Result<TcpStream> {
        match self {
            Self::Tcp(socket) => Ok(socket),
            _ => bail!("standard TLS-PSK requires direct TCP"),
        }
    }

    pub(crate) fn prefix(&mut self) -> Result<[u8; 4]> {
        self.prepare()?;
        let mut prefix = [0; 4];
        read_exact(self, &mut prefix)?;
        Ok(prefix)
    }

    pub(crate) fn advanced_opening(mut self, length: [u8; 4]) -> Result<(TcpStream, [u8; 32])> {
        let length = u32::from_be_bytes(length);
        if length != 44 {
            return Err(InvalidOpeningLength(length).into());
        }
        let mut greeting = [0; 44];
        read_exact(&mut self, &mut greeting)?;
        let share = decode(&greeting)?.data("share")?.try_into()?;
        match self {
            Self::Tcp(stream) => Ok((stream, share)),
            _ => bail!("advanced shares require TCP"),
        }
    }
}

/// Keep the ordinary error text independent of the untrusted opening bytes.
#[derive(Debug)]
pub(crate) struct InvalidOpeningLength(pub(crate) u32);

impl std::fmt::Display for InvalidOpeningLength {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str("invalid advanced TLS opening length")
    }
}

impl std::error::Error for InvalidOpeningLength {}

impl Read for Stream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.read(out),
            Self::Relayed(stream, _) | Self::Utp(stream, _) => stream.read(out),
            Self::Docker(stream) => stream.bridge.socket.read(out),
            Self::Tls(stream) => match stream.read(out) {
                Ok(size) => Ok(size),
                Err(error) if is_tls_eof_io(&error) => Ok(0),
                Err(error) => Err(error),
            },
        }
    }
}

impl Write for Stream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.write(data),
            Self::Relayed(stream, _) | Self::Utp(stream, _) => stream.write(data),
            Self::Docker(stream) => stream.bridge.socket.write(data),
            Self::Tls(stream) => match stream.write(data) {
                Ok(size) => Ok(size),
                Err(error) if is_tls_eof_io(&error) => {
                    Err(io::Error::new(io::ErrorKind::UnexpectedEof, error))
                }
                Err(error) => Err(error),
            },
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.flush(),
            Self::Relayed(stream, _) | Self::Utp(stream, _) => stream.flush(),
            Self::Docker(stream) => stream.bridge.socket.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

pub(crate) struct Tunnel {
    stream: Stream,
    tx: Option<StreamCipher>,
    rx: Option<StreamCipher>,
    packed: Vec<u8>,
    position: usize,
    rx_heartbeats: usize,
    compression: Option<CompressionBuffer>,
    compressed_tx_bytes: (u64, u64),
    pub(crate) share: Vec<u8>,
    pub(crate) local: PeerId,
    pub(crate) remote: PeerId,
    pub(crate) remote_user: Option<[u8; 32]>,
    pub(crate) full_encryption_auth: bool,
    invite_binding: Option<[u8; 32]>,
}

fn invite_session_binding(session: &[u8; 40]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(session).into()
}

struct CompressionBuffer {
    data: Vec<u8>,
    started: Instant,
    threshold: usize,
    delay: Duration,
}

#[derive(Debug)]
pub(crate) struct AccessRevoked;

impl std::fmt::Display for AccessRevoked {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str("advanced share access revoked")
    }
}

impl std::error::Error for AccessRevoked {}

impl AccessRevoked {
    pub(crate) fn reported(error: &anyhow::Error) -> bool {
        error.is::<Self>()
            || error
                .downcast_ref::<io::Error>()
                .and_then(io::Error::get_ref)
                .and_then(|cause| cause.downcast_ref::<openssl::ssl::Error>())
                .and_then(openssl::ssl::Error::ssl_error)
                .is_some_and(|stack| {
                    stack
                        .errors()
                        .iter()
                        .any(|e| e.reason_code() == SslAlert::CERTIFICATE_REVOKED.reason_code())
                })
    }
}

pub(crate) struct MuxFrame {
    pub(crate) op: u8,
    pub(crate) channel: ChannelId,
    pub(crate) payload: Vec<u8>,
}

#[derive(Debug)]
pub(crate) struct LocalPeerError;

impl std::fmt::Display for LocalPeerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cannot sync with the local peer ID")
    }
}

impl std::error::Error for LocalPeerError {}

impl Tunnel {
    pub(crate) fn address(&self) -> Option<SocketAddr> {
        self.stream.peer_addr().ok()
    }

    pub(crate) fn transport(&self) -> &'static str {
        match &self.stream {
            Stream::Relayed(..) => "relay",
            Stream::Utp(..) => "utp",
            _ => "tcp",
        }
    }

    pub(crate) fn invite_binding(&self) -> Result<[u8; 32]> {
        self.invite_binding
            .context("invitation tunnel binding is unavailable")
    }

    pub(crate) fn connect(
        stream: impl Into<Stream>,
        local: PeerId,
        share: &[u8],
        credential: Credential,
    ) -> Result<Self> {
        let mut stream = stream.into();
        stream.prepare()?;
        let relayed = matches!(&stream, Stream::Relayed(..));
        let nonce = random::<16>();
        let mut hello = dict([("nonce", bytes(nonce)), ("share", bytes(share))]);
        if credential.ciphertext_only {
            hello.put("type", int(SRP_CIPHERTEXT_ONLY));
        }
        // Match the Python client. With TCP_NODELAY separate writes
        // can deliver the six-byte greeting before the opening record.
        stream
            .write_all(&[GREETING, &frame(&hello)?].concat())
            .map_err(peer_io)?;
        let offer = receive_plain(&mut stream)?;
        let salt = offer.data("salt")?;
        let remote_public = offer.data("pub")?;
        ensure!(salt.len() == 16, "invalid SRP salt");
        let (password, full_encryption_auth) = credential.srp_password(peer_type(&offer)?);
        let srp = Srp::new();
        let remote_number = srp.public_value(remote_public)?;
        let public = srp.public_power.to_bytes_be();
        let secret = srp.private_key(share, &password, salt);
        let scramble = srp.scramble(&public, remote_public)?;
        let correction =
            (&srp.multiplier * srp.generator.modpow(&secret, &srp.modulus)) % &srp.modulus;
        let base = (remote_number + &srp.modulus - correction) % &srp.modulus;
        ensure!(base != BigUint::ZERO, "invalid SRP session base");
        let session =
            session_secret(base.modpow(&(srp.private.clone() + scramble * secret), &srp.modulus));
        let proof = srp.proof(share, salt, &public, remote_public, &session);
        stream
            .write_all(&frame(&dict([
                ("pub", bytes(&public)),
                ("resp", bytes(proof)),
            ]))?)
            .map_err(peer_io)?;
        let answer = receive_plain(&mut stream)?;
        ensure!(
            bool::from(
                answer
                    .data("resp")?
                    .ct_eq(&sha1(&[&public, &proof, &session]))
            ),
            "SRP responder proof did not verify"
        );
        let destination = stream.peer_addr().map_err(peer_io)?;
        let mut tunnel = Self {
            stream,
            tx: Some(StreamCipher::new(&session[..20], &nonce)?),
            rx: Some(StreamCipher::new(&session[20..], answer.data("nonce")?)?),
            packed: Vec::new(),
            position: 0,
            rx_heartbeats: 0,
            compression: None,
            compressed_tx_bytes: (0, 0),
            share: share.to_vec(),
            local,
            remote: [0; 20],
            remote_user: None,
            full_encryption_auth,
            invite_binding: Some(invite_session_binding(&session)),
        };
        let mut hello = tunnel.hello(b"tunnel_connect");
        if relayed {
            hello.put("ifp", int(10000));
        }
        hello.put("a", bytes(socket_bytes(destination)));
        tunnel.send(&frame(&hello)?)?;
        tunnel.receive_hello(b"tunnel_accept")?;
        Ok(tunnel)
    }

    pub(crate) fn accept(
        mut stream: Stream,
        local: PeerId,
        lookup: impl FnOnce(&[u8]) -> Option<Credential>,
    ) -> Result<Self> {
        let mut greeting = [0; 2];
        read_exact(&mut stream, &mut greeting)?;
        ensure!(greeting == GREETING[4..], "unsupported peer greeting");
        let hello = receive_plain(&mut stream)?;
        let share = hello.data("share")?;
        let remote_nonce = hello.data("nonce")?;
        ensure!(
            matches!(share.len(), 20 | 32) && remote_nonce.len() == 16,
            "invalid SRP greeting"
        );
        let credential = lookup(share).context("share unavailable")?;
        let (password, full_encryption_auth) = credential.srp_password(peer_type(&hello)?);
        let srp = Srp::new();
        let salt = random::<16>();
        let verifier = srp
            .generator
            .modpow(&srp.private_key(share, &password, &salt), &srp.modulus);
        let public =
            ((&srp.multiplier * &verifier + &srp.public_power) % &srp.modulus).to_bytes_be();
        let mut offer = dict([("salt", bytes(salt)), ("pub", bytes(&public))]);
        if credential.ciphertext_only {
            offer.put("type", int(SRP_CIPHERTEXT_ONLY));
        }
        stream.write_all(&frame(&offer)?)?;
        let answer = receive_plain(&mut stream)?;
        let remote_public = answer.data("pub")?;
        let remote_number = srp.public_value(remote_public)?;
        let scramble = srp.scramble(remote_public, &public)?;
        let base = (remote_number * verifier.modpow(&scramble, &srp.modulus)) % &srp.modulus;
        let session = session_secret(base.modpow(&srp.private, &srp.modulus));
        let proof = srp.proof(share, &salt, remote_public, &public, &session);
        ensure!(
            bool::from(answer.data("resp")?.ct_eq(&proof)),
            "SRP initiator proof did not verify"
        );
        let nonce = random::<16>();
        stream.write_all(&frame(&dict([
            ("nonce", bytes(nonce)),
            ("resp", bytes(sha1(&[remote_public, &proof, &session]))),
        ]))?)?;
        let mut tunnel = Self {
            stream,
            tx: Some(StreamCipher::new(&session[20..], &nonce)?),
            rx: Some(StreamCipher::new(&session[..20], remote_nonce)?),
            packed: Vec::new(),
            position: 0,
            rx_heartbeats: 0,
            compression: None,
            compressed_tx_bytes: (0, 0),
            share: share.to_vec(),
            local,
            remote: [0; 20],
            remote_user: None,
            full_encryption_auth,
            invite_binding: Some(invite_session_binding(&session)),
        };
        tunnel.receive_hello(b"tunnel_connect")?;
        tunnel.send(&frame(&tunnel.hello(b"tunnel_accept"))?)?;
        Ok(tunnel)
    }

    pub(crate) fn connect_standard_tls(
        socket: TcpStream,
        local: PeerId,
        share: &[u8],
        password: &[u8],
    ) -> Result<Self> {
        use data_encoding::BASE32_NOPAD;
        use openssl::ssl::{
            ErrorCode, Ssl, SslContextBuilder, SslMethod, SslOptions, SslSessionCacheMode,
            SslVerifyMode, SslVersion,
        };
        use rustix::event::{poll, PollFd, PollFlags, Timespec};
        ensure!(
            share.len() == 20 && password.len() == 20,
            "invalid standard TLS-PSK credential"
        );
        let identity = BASE32_NOPAD.encode(share);
        let password = password.to_vec();
        let mut context = SslContextBuilder::new(SslMethod::tls_client())?;
        context.set_min_proto_version(Some(SslVersion::TLS1_2))?;
        context.set_max_proto_version(Some(SslVersion::TLS1_2))?;
        context.set_cipher_list("DHE-PSK-AES128-GCM-SHA256:DHE-PSK-AES256-GCM-SHA384")?;
        context.set_verify(SslVerifyMode::NONE); // PSK only; no certificate cipher.
        context.set_options(SslOptions::NO_TICKET | SslOptions::NO_RENEGOTIATION);
        context.set_session_cache_mode(SslSessionCacheMode::OFF);
        context.set_psk_client_callback(move |_, _, name, psk| {
            if name.len() <= identity.len() || psk.len() < password.len() {
                return Ok(0);
            }
            name[..identity.len()].copy_from_slice(identity.as_bytes());
            name[identity.len()] = 0;
            psk[..password.len()].copy_from_slice(&password);
            Ok(password.len())
        });
        socket.set_nonblocking(true)?;
        let destination = socket.peer_addr()?;
        let mut tls = SslStream::new(Ssl::new(&context.build())?, socket)?;
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            ensure!(
                Instant::now() < deadline,
                "standard TLS-PSK handshake timed out"
            );
            let flags = match tls.connect() {
                Ok(()) => break,
                Err(error) if error.code() == ErrorCode::WANT_READ => PollFlags::IN,
                Err(error) if error.code() == ErrorCode::WANT_WRITE => PollFlags::OUT,
                Err(error) => bail!("standard TLS-PSK authentication failed: {error}"),
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            let timeout = Timespec::try_from(remaining)?;
            let mut fds = [PollFd::new(tls.get_ref(), flags)];
            match poll(&mut fds, Some(&timeout)) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
        tls.get_ref().set_nonblocking(false)?;
        let stream = Stream::Tls(Box::new(tls));
        stream.prepare()?;
        let mut tunnel = Self {
            stream,
            tx: None,
            rx: None,
            packed: Vec::new(),
            position: 0,
            rx_heartbeats: 0,
            compression: None,
            compressed_tx_bytes: (0, 0),
            share: share.to_vec(),
            local,
            remote: [0; 20],
            remote_user: None,
            full_encryption_auth: false,
            invite_binding: None,
        };
        let mut hello = tunnel.hello(b"tunnel_connect");
        hello.put("a", bytes(socket_bytes(destination)));
        tunnel.send(&frame(&hello)?)?;
        tunnel.receive_hello(b"tunnel_accept")?;
        Ok(tunnel)
    }

    pub(crate) fn accept_standard_tls(
        stream: SslStream<TcpStream>,
        local: PeerId,
        share: &[u8],
    ) -> Result<Self> {
        let stream = Stream::Tls(Box::new(stream));
        stream.prepare()?;
        let mut tunnel = Self {
            stream,
            tx: None,
            rx: None,
            packed: Vec::new(),
            position: 0,
            rx_heartbeats: 0,
            compression: None,
            compressed_tx_bytes: (0, 0),
            share: share.to_vec(),
            local,
            remote: [0; 20],
            remote_user: None,
            full_encryption_auth: false,
            invite_binding: None,
        };
        tunnel.receive_hello(b"tunnel_connect")?;
        tunnel.send(&frame(&tunnel.hello(b"tunnel_accept"))?)?;
        Ok(tunnel)
    }

    pub(crate) fn secure(
        stream: SslStream<TcpStream>,
        local: PeerId,
        share: &[u8],
        user: [u8; 32],
        incoming: bool,
        revoked: bool,
    ) -> Result<Self> {
        let stream = Stream::Tls(Box::new(stream));
        stream.prepare()?;
        let mut tunnel = Self {
            stream,
            tx: None,
            rx: None,
            packed: Vec::new(),
            position: 0,
            rx_heartbeats: 0,
            compression: None,
            compressed_tx_bytes: (0, 0),
            share: share.to_vec(),
            local,
            remote: [0; 20],
            remote_user: Some(user),
            full_encryption_auth: false,
            invite_binding: None,
        };
        if incoming {
            tunnel.receive_hello(b"tunnel_connect")?;
            if revoked {
                tunnel.send(&frame(&dict([
                    ("m", bytes(b"error")),
                    ("code", int(0x8010)),
                ]))?)?;
                return Err(AccessRevoked.into());
            }
            tunnel.send(&frame(&tunnel.hello(b"tunnel_accept"))?)?;
        } else {
            let mut hello = tunnel.hello(b"tunnel_connect");
            hello.put("a", bytes(socket_bytes(tunnel.stream.peer_addr()?)));
            tunnel.send(&frame(&hello)?)?;
            tunnel.receive_hello(b"tunnel_accept")?;
        }
        Ok(tunnel)
    }

    fn hello(&self, kind: &[u8]) -> Value {
        dict([
            ("m", bytes(kind)),
            ("encryption_required", int(1)),
            ("ifp", int(100)),
            ("p", bytes(self.local)),
            ("v", bytes(VERSION)),
        ])
    }

    fn receive_hello(&mut self, kind: &[u8]) -> Result<()> {
        let response = read_message(|data| self.read(data))?;
        if self.remote_user.is_some()
            && response.data("m")? == b"error"
            && matches!(response.num("code").ok(), Some(0x8010 | 0x800F))
        {
            return Err(AccessRevoked.into());
        }
        if kind == b"tunnel_accept"
            && response.data("m")? == b"error"
            && response.data("p").ok() == Some(&self.local[..])
        {
            return Err(LocalPeerError.into());
        }
        ensure!(response.data("m")? == kind, "unexpected tunnel greeting");
        self.remote = response.data("p")?.try_into().context("invalid peer ID")?;
        if self.remote == self.local {
            // A hairpin reaches our own responder first. Reject it explicitly
            // so the dialer can identify its socket without trusting a supplied address.
            if kind == b"tunnel_connect" {
                self.send(&frame(&dict([
                    ("m", bytes(b"error")),
                    ("p", bytes(self.local)),
                ]))?)?;
            }
            return Err(LocalPeerError.into());
        }
        Ok(())
    }

    fn send(&mut self, data: &[u8]) -> Result<()> {
        if let Some(tx) = &mut self.tx {
            let mut encrypted = data.to_vec();
            tx.xor(&mut encrypted);
            self.stream.write_all(&encrypted).map_err(peer_io)?;
        } else {
            self.stream.write_all(data).map_err(peer_io)?;
        }
        Ok(())
    }

    fn read(&mut self, data: &mut [u8]) -> Result<()> {
        self.read_until(data, Instant::now() + IO_TIMEOUT)
    }

    fn read_until(&mut self, data: &mut [u8], deadline: Instant) -> Result<()> {
        read_exact_until(&mut self.stream, data, deadline)?;
        if let Some(rx) = &mut self.rx {
            rx.xor(data);
        }
        Ok(())
    }

    pub(crate) fn mux(&mut self, op: u8, channel: ChannelId, payload: &[u8]) -> Result<()> {
        ensure!(
            payload.len() <= MAX_RECORD + 4,
            "multiplexed payload exceeds wire limit"
        );
        // A maximum-sized record includes its four-byte length prefix. Split
        // the substream across frames when the prefix puts it over the limit.
        if payload.len() > MAX_RECORD {
            self.mux(op, channel, &payload[..MAX_RECORD])?;
            return self.mux(op, channel, &payload[MAX_RECORD..]);
        }
        let mut data = Vec::with_capacity(10 + payload.len());
        data.push(2);
        data.extend(((10 + payload.len()) as u32).to_be_bytes());
        data.push(op);
        data.extend(channel);
        data.extend(payload);
        if let Some(buffer) = &self.compression {
            if buffer.data.len() + data.len() > MAX_RECORD || op == 5 {
                self.flush()?;
            }
            let buffer = self.compression.as_mut().expect("configured compression");
            if data.len() > MAX_RECORD || op == 5 {
                return self.send(&data);
            }
            if buffer.data.is_empty() {
                buffer.started = Instant::now();
            }
            buffer.data.extend(data);
            if buffer.data.len() >= buffer.threshold
                || buffer.started.elapsed() >= buffer.delay
                || matches!(op, 1 | 2 | 4)
            {
                return self.flush();
            }
            Ok(())
        } else {
            self.send(&data)
        }
    }

    pub(crate) fn compression(&mut self, threshold: usize, delay: Duration) {
        self.compression = Some(CompressionBuffer {
            data: Vec::new(),
            started: Instant::now(),
            threshold,
            delay,
        });
    }

    pub(crate) fn compressed_tx_bytes(&self) -> (u64, u64) {
        self.compressed_tx_bytes
    }

    fn flush(&mut self) -> Result<()> {
        let Some(buffer) = self
            .compression
            .as_mut()
            .filter(|buffer| !buffer.data.is_empty())
        else {
            return Ok(());
        };
        let raw = std::mem::take(&mut buffer.data);
        if raw.len() > 128 {
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
            encoder.write_all(&raw)?;
            let compressed = encoder.finish()?;
            if compressed.len() + 10 < raw.len() {
                let mut frame = Vec::with_capacity(10 + compressed.len());
                frame.push(2);
                frame.extend(((10 + compressed.len()) as u32).to_be_bytes());
                frame.extend([6, 0, 0, 0, 0]);
                frame.extend(compressed);
                self.send(&frame)?;
                let (raw_bytes, wire_bytes) = &mut self.compressed_tx_bytes;
                *raw_bytes = raw_bytes.saturating_add(raw.len() as u64);
                *wire_bytes = wire_bytes.saturating_add(frame.len() as u64);
                return Ok(());
            }
        }
        self.send(&raw)
    }

    pub(crate) fn message(&mut self, channel: ChannelId, message: &Value) -> Result<()> {
        self.mux(3, channel, &frame(message)?)
    }

    pub(crate) fn ready(&mut self, timeout: Duration) -> Result<bool> {
        self.flush()?;
        if self.position < self.packed.len() {
            return Ok(true);
        }
        self.stream
            .set_read_timeout(Some(timeout.max(Duration::from_millis(1))))?;
        match self.stream.peek() {
            Ok(0) => Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
            Ok(_) => Ok(true),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                // No unread bytes remain and the transport was idle. Release
                // the large receive allocation without churning it during
                // active transfers or dropping a partially buffered frame.
                if self.packed.capacity() > READ_CHUNK {
                    self.packed = Vec::new();
                    self.position = 0;
                }
                Ok(false)
            }
            Err(error) => Err(peer_io(error)),
        }
    }

    pub(crate) fn read_record(&mut self, channel: ChannelId) -> Result<Value> {
        self.read_record_before(channel, Instant::now() + OPERATION_TIMEOUT)
    }

    pub(crate) fn read_record_before(
        &mut self,
        channel: ChannelId,
        deadline: Instant,
    ) -> Result<Value> {
        let mut data = Vec::new();
        for _ in 0..256 {
            let segment = self.receive_before(deadline)?;
            ensure!(
                segment.op == 3 && segment.channel == channel,
                "unexpected invitation substream frame"
            );
            ensure!(
                data.len() + segment.payload.len() <= MAX_RECORD + 4,
                "oversized invitation message"
            );
            data.extend(segment.payload);
            if data.len() >= 4 {
                let expected = u32::from_be_bytes(data[..4].try_into()?) as usize + 4;
                ensure!(
                    expected <= MAX_RECORD + 4 && data.len() <= expected,
                    "invalid invitation message length"
                );
                if data.len() == expected {
                    return decode_record(&data[4..]);
                }
            }
        }
        bail!("incomplete invitation message")
    }

    pub(crate) fn receive(&mut self) -> Result<MuxFrame> {
        self.receive_before(Instant::now() + OPERATION_TIMEOUT)
    }

    pub(crate) fn receive_before(&mut self, deadline: Instant) -> Result<MuxFrame> {
        self.receive_frame_before(deadline, false)
    }

    pub(crate) fn receive_idle(&mut self) -> Result<MuxFrame> {
        self.receive_frame_before(Instant::now() + OPERATION_TIMEOUT, true)
    }

    fn received_heartbeat(&mut self) -> Result<()> {
        self.rx_heartbeats += 1;
        ensure!(
            self.rx_heartbeats < 64,
            "too many consecutive tunnel heartbeats"
        );
        Ok(())
    }

    fn receive_frame_before(
        &mut self,
        deadline: Instant,
        yield_heartbeat: bool,
    ) -> Result<MuxFrame> {
        self.flush()?;
        for _ in 0..64 {
            self.fill(10, deadline)?;
            let header: [u8; 10] = self.packed[self.position..self.position + 10]
                .try_into()
                .unwrap();
            let length = mux_length(&header)?;
            ensure!(header[5] != 6, "nested compressed frame");
            self.fill(length, deadline)?;
            let start = self.position;
            self.position += length;
            if header[5] == 5 {
                self.received_heartbeat()?;
                if !yield_heartbeat {
                    continue;
                }
            } else {
                self.rx_heartbeats = 0;
            }
            return Ok(MuxFrame {
                op: header[5],
                channel: header[6..].try_into().unwrap(),
                payload: self.packed[start + 10..start + length].to_vec(),
            });
        }
        bail!("too many consecutive tunnel heartbeats")
    }

    fn fill(&mut self, amount: usize, deadline: Instant) -> Result<()> {
        for _ in 0..64 {
            ensure!(
                Instant::now() < deadline,
                "tunnel receive deadline exceeded"
            );
            if self.packed.len() - self.position >= amount {
                return Ok(());
            }
            self.packed.drain(..self.position);
            self.position = 0;
            let mut header = [0; 10];
            self.read_until(&mut header, deadline)?;
            let length = mux_length(&header)?;
            let mut payload = Vec::new();
            let mut block = [0; READ_CHUNK];
            while payload.len() < length - 10 {
                let size = (length - 10 - payload.len()).min(block.len());
                self.read_until(&mut block[..size], deadline)?;
                payload.extend_from_slice(&block[..size]);
            }
            if header[5] == 5 && !self.packed.is_empty() {
                // An outer heartbeat is not part of a partial inner frame.
                self.received_heartbeat()?;
                continue;
            }
            if header[5] == 6 {
                let inflated = inflate(&payload)?;
                ensure!(
                    !inflated.is_empty(),
                    "compressed tunnel frame made no progress"
                );
                ensure!(
                    self.packed.len() + inflated.len() <= MAX_RECORD + 10,
                    "tunnel frame buffer exceeds wire limit"
                );
                self.packed.extend(inflated);
            } else {
                ensure!(
                    self.packed.len() + length <= MAX_RECORD + 10,
                    "tunnel frame buffer exceeds wire limit"
                );
                self.packed.extend(header);
                self.packed.extend(payload);
            }
        }
        bail!("fragmented multiplexed frame exceeds limit")
    }
}

// Invitation and merge records can each be compressed independently of
// multiplexing (opcode 6). The length prefix counts the on-wire bytes.
pub(crate) fn decode_record(data: &[u8]) -> Result<Value> {
    Ok(decode_record_sized(data)?.0)
}

pub(crate) fn decode_record_sized(data: &[u8]) -> Result<(Value, usize)> {
    if data.starts_with(b"x") {
        let raw = inflate(data)?;
        Ok((decode(&raw)?, raw.len()))
    } else {
        Ok((decode(data)?, data.len()))
    }
}

pub(crate) fn inflate(payload: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = Decompress::new(true);
    let mut decoded = Vec::new();
    let mut block = [0; 8192];
    loop {
        let consumed = decoder.total_in() as usize;
        let produced = decoder.total_out() as usize;
        let status = decoder.decompress(&payload[consumed..], &mut block, FlushDecompress::None)?;
        let new_size = decoder.total_out() as usize;
        ensure!(
            new_size <= MAX_RECORD,
            "compressed payload exceeds the record limit"
        );
        decoded.extend(&block[..new_size - produced]);
        if status == Status::StreamEnd {
            ensure!(
                decoder.total_in() as usize == payload.len(),
                "trailing compressed bytes"
            );
            return Ok(decoded);
        }
        ensure!(
            decoder.total_in() as usize != consumed || new_size != produced,
            "truncated compressed payload"
        );
    }
}

fn mux_length(header: &[u8; 10]) -> Result<usize> {
    let length = u32::from_be_bytes(header[1..5].try_into().unwrap()) as usize;
    ensure!(
        header[0] == 2 && (10..=MAX_RECORD + 10).contains(&length),
        "invalid multiplexed frame"
    );
    ensure!(matches!(header[5], 1..=6), "unknown multiplexed opcode");
    ensure!(
        length > 10 || !matches!(header[5], 3 | 6),
        "multiplexed data frame made no progress"
    );
    Ok(length)
}

fn socket_bytes(address: SocketAddr) -> Vec<u8> {
    let ip = match address.ip() {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    [ip, address.port().to_be_bytes().to_vec()].concat()
}

#[cfg(test)]
pub(crate) fn test_tunnels(share: &[u8]) -> Result<(Tunnel, Tunnel)> {
    let (a, b) = bridge_stream::pair()?;
    let endpoint = |socket, local, remote| Tunnel {
        stream: Stream::Relayed(socket, "127.0.0.1:1".parse().unwrap()),
        tx: None,
        rx: None,
        packed: Vec::new(),
        position: 0,
        rx_heartbeats: 0,
        compression: None,
        compressed_tx_bytes: (0, 0),
        share: share.to_vec(),
        local,
        remote,
        remote_user: None,
        full_encryption_auth: false,
        invite_binding: None,
    };
    Ok((endpoint(a, [1; 20], [2; 20]), endpoint(b, [2; 20], [1; 20])))
}

#[test]
fn invalid_socket_option_is_transient_only_after_confirmed_eof() -> Result<()> {
    let (socket, mut remote) = bridge_stream::pair()?;
    let stream = Stream::Relayed(socket, "127.0.0.1:1".parse()?);
    let invalid_option = || io::Error::from_raw_os_error(libc::EINVAL);
    let live = stream.socket_option_error(invalid_option());
    assert!(!live.is::<PeerTransientIo>());
    assert_eq!(
        live.downcast_ref::<io::Error>().unwrap().raw_os_error(),
        Some(libc::EINVAL)
    );
    // A bad timeout value is invalid even on a closed socket. A local
    // validation error has no OS errno and must never acquire peer context.
    let bad_timeout = stream.set_read_timeout(Some(Duration::ZERO)).unwrap_err();
    assert!(!bad_timeout.is::<PeerTransientIo>());
    // An unread byte must not be mistaken for EOF or consumed by the probe.
    remote.write_all(b"x")?;
    let pending = stream.socket_option_error(invalid_option());
    assert!(!pending.is::<PeerTransientIo>());
    let mut stream = stream;
    let mut byte = [0];
    stream.read_exact(&mut byte)?;
    assert_eq!(byte, [b'x']);
    drop(remote);
    let closed = stream.socket_option_error(invalid_option());
    assert!(closed.is::<PeerTransientIo>());
    assert_eq!(
        closed.downcast_ref::<io::Error>().unwrap().raw_os_error(),
        Some(libc::EINVAL)
    );
    let bad_timeout = stream.set_read_timeout(Some(Duration::ZERO)).unwrap_err();
    assert!(!bad_timeout.is::<PeerTransientIo>());
    Ok(())
}

#[test]
fn invitation_records_accept_plain_and_fragmented_zlib_only() -> Result<()> {
    let (mut sender, mut receiver) = test_tunnels(&[1; 20])?;
    let channel = [3; 4];
    let vectors: std::collections::BTreeMap<String, String> =
        serde_json::from_str(include_str!("advanced-records.json"))?;
    let mut receive = |name: &str| -> Result<Value> {
        let payload = hex::decode(&vectors[name])?;
        sender.mux(3, channel, &(payload.len() as u32).to_be_bytes())?;
        sender.mux(3, channel, &payload)?;
        receiver.read_record(channel)
    };
    assert_eq!(receive("pending")?, dict([("m", bytes(b"pending"))]));
    assert_eq!(
        receive("approved_zlib")?,
        dict([("m", bytes(b"access")), ("status", bytes(b"approved"))])
    );
    assert!(receive("truncated_zlib").is_err());
    assert!(receive("trailing_byte").is_err());
    Ok(())
}

#[test]
fn idle_tunnel_releases_consumed_large_receive_buffer() -> Result<()> {
    let (mut sender, mut receiver) = test_tunnels(&[1; 20])?;
    let channel = [3; 4];
    // Normal frames crossing the tunnel, without using the record-size limit.
    let payload = vec![7; 128 * 1024];
    let send = std::thread::spawn(move || -> Result<Tunnel> {
        sender.mux(3, channel, &payload)?;
        sender.mux(3, channel, b"queued")?;
        Ok(sender)
    });
    assert_eq!(receiver.receive()?.payload, vec![7; 128 * 1024]);
    let mut sender = send.join().expect("sender thread must finish")?;
    let before_idle = receiver.packed.capacity();
    assert!(before_idle > READ_CHUNK);
    assert!(receiver.ready(Duration::from_millis(10))?);
    assert_eq!(receiver.packed.capacity(), before_idle);
    assert_eq!(receiver.receive()?.payload, b"queued");
    assert!(!receiver.ready(Duration::from_millis(10))?);
    assert!(receiver.packed.capacity() <= READ_CHUNK);

    sender.mux(3, channel, b"after idle")?;
    assert!(receiver.ready(Duration::from_millis(10))?);
    assert_eq!(receiver.receive()?.payload, b"after idle");
    Ok(())
}

#[test]
fn idle_heartbeat_preserves_next_frame_partial_compression_and_limit() -> Result<()> {
    let (mut sender, mut receiver) = test_tunnels(&[1; 20])?;
    let channel = *b"test";
    sender.mux(5, [0; 4], &[])?;
    sender.mux(3, channel, b"next")?;
    assert_eq!(receiver.receive_idle()?.op, 5);
    assert_eq!(receiver.receive()?.payload, b"next");
    sender.mux(5, [0; 4], &[])?;
    sender.mux(3, channel, b"active")?;
    assert_eq!(receiver.receive()?.payload, b"active");

    let payload = b"fragmented".repeat(80);
    let mut inner = vec![2];
    inner.extend(((10 + payload.len()) as u32).to_be_bytes());
    inner.push(3);
    inner.extend(channel);
    inner.extend(&payload);
    let compressed = |sender: &mut Tunnel, part: &[u8]| -> Result<()> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(part)?;
        let data = encoder.finish()?;
        let mut frame = vec![2];
        frame.extend(((10 + data.len()) as u32).to_be_bytes());
        frame.extend([6, 0, 0, 0, 0]);
        frame.extend(data);
        sender.send(&frame)
    };
    compressed(&mut sender, &inner[..7])?;
    sender.mux(5, [0; 4], &[])?;
    compressed(&mut sender, &inner[7..])?;
    let received = receiver.receive_idle()?;
    assert_eq!(received.op, 3);
    assert_eq!(received.channel, channel);
    assert_eq!(received.payload, payload);

    for _ in 0..63 {
        sender.mux(5, [0; 4], &[])?;
        assert_eq!(receiver.receive_idle()?.op, 5);
    }
    sender.mux(5, [0; 4], &[])?;
    assert!(receiver
        .receive_idle()
        .err()
        .expect("heartbeat limit must be enforced")
        .to_string()
        .contains("too many consecutive tunnel heartbeats"));
    Ok(())
}

#[test]
fn encrypted_srp_negotiates_36_byte_or_ciphertext_only_credentials() -> Result<()> {
    let run = |share: [u8; 20], client: Credential, server: Credential| -> Result<(bool, bool)> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let server_thread = std::thread::spawn(move || -> Result<bool> {
            let (socket, _) = listener.accept()?;
            let mut prefix = [0; 4];
            let mut stream = Stream::Tcp(socket);
            read_exact(&mut stream, &mut prefix)?;
            ensure!(prefix == GREETING[..4], "unexpected greeting");
            let tunnel = Tunnel::accept(stream, [2; 20], |_| Some(server))?;
            Ok(tunnel.full_encryption_auth)
        });
        let socket = TcpStream::connect(addr)?;
        let tunnel = Tunnel::connect(socket, [1; 20], &share, client)?;
        let client_full = tunnel.full_encryption_auth;
        let server_full = server_thread.join().expect("server thread must finish")?;
        Ok((client_full, server_full))
    };

    let pw = random::<20>().to_vec();
    let enc = random::<16>();
    let share = random::<20>();
    let full = || Credential {
        password: pw.clone(),
        encryption_key: Some(enc),
        ciphertext_only: false,
    };
    let cipher_only = || Credential {
        password: pw.clone(),
        encryption_key: None,
        ciphertext_only: true,
    };
    let fake_plain = || Credential {
        password: pw.clone(),
        encryption_key: None,
        ciphertext_only: false,
    };

    assert_eq!(run(share, full(), full())?, (true, true));
    assert_eq!(run(share, full(), cipher_only())?, (false, false));
    assert_eq!(run(share, cipher_only(), full())?, (false, false));
    assert_eq!(run(share, cipher_only(), cipher_only())?, (false, false));
    assert!(run(share, full(), fake_plain()).is_err());
    Ok(())
}

#[test]
fn standard_tls_abrupt_tcp_close_maps_to_unexpected_eof() -> Result<()> {
    use data_encoding::BASE32_NOPAD;
    use openssl::dh::Dh;
    use openssl::ssl::{
        ErrorCode, Ssl, SslContextBuilder, SslMethod, SslOptions, SslSessionCacheMode, SslStream,
        SslVerifyMode, SslVersion,
    };

    let share = random::<20>();
    let password = random::<20>();
    let expected_identity = BASE32_NOPAD.encode(&share);
    let server_password = password;

    let open_pair = || -> Result<Tunnel> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let identity = expected_identity.clone();
        let server_thread = std::thread::spawn(move || -> Result<()> {
            let (socket, _) = listener.accept()?;
            let mut context = SslContextBuilder::new(SslMethod::tls_server())?;
            context.set_min_proto_version(Some(SslVersion::TLS1_2))?;
            context.set_max_proto_version(Some(SslVersion::TLS1_2))?;
            context.set_cipher_list("DHE-PSK-AES128-GCM-SHA256:DHE-PSK-AES256-GCM-SHA384")?;
            context.set_verify(SslVerifyMode::NONE);
            context.set_options(SslOptions::NO_TICKET | SslOptions::NO_RENEGOTIATION);
            context.set_session_cache_mode(SslSessionCacheMode::OFF);
            let dh = Dh::get_2048_256()?;
            context.set_tmp_dh(&dh)?;
            context.set_psk_server_callback(move |_, client_id, psk| {
                if client_id != Some(identity.as_bytes()) || psk.len() < server_password.len() {
                    return Ok(0);
                }
                psk[..server_password.len()].copy_from_slice(&server_password);
                Ok(server_password.len())
            });
            let mut tls = SslStream::new(Ssl::new(&context.build())?, socket)?;
            loop {
                match tls.accept() {
                    Ok(()) => break,
                    Err(error)
                        if matches!(error.code(), ErrorCode::WANT_READ | ErrorCode::WANT_WRITE) => {
                    }
                    Err(error) => bail!("server TLS accept failed: {error}"),
                }
            }
            let server_tunnel = Tunnel::accept_standard_tls(tls, [2; 20], &share)?;
            // Drop the underlying socket without sending a TLS close_notify alert.
            drop(server_tunnel);
            Ok(())
        });

        let socket = TcpStream::connect(addr)?;
        let client_tunnel = Tunnel::connect_standard_tls(socket, [1; 20], &share, &password)?;
        server_thread.join().expect("server thread must finish")?;
        Ok(client_tunnel)
    };

    let mut ready_tunnel = open_pair()?;
    let ready_err = ready_tunnel
        .ready(Duration::from_secs(2))
        .expect_err("abrupt TLS close must report EOF on ready()");
    assert_eq!(
        ready_err.downcast_ref::<io::Error>().map(io::Error::kind),
        Some(io::ErrorKind::UnexpectedEof),
        "unexpected ready() error: {ready_err:#}"
    );

    let mut read_tunnel = open_pair()?;
    let read_err = read_tunnel
        .receive()
        .err()
        .expect("abrupt TLS close must report EOF on receive()");
    assert_eq!(
        read_err.downcast_ref::<io::Error>().map(io::Error::kind),
        Some(io::ErrorKind::UnexpectedEof),
        "unexpected receive() error: {read_err:#}"
    );
    Ok(())
}

#[test]
fn bittorrent_opening_matches_only_bt_handshake_prefix() {
    assert!(is_bittorrent_opening(b"\x13Bit"));
    assert!(!is_bittorrent_opening(b"RESS"));
    assert!(!is_bittorrent_opening(&44u32.to_be_bytes()));
    assert!(!is_bittorrent_opening(&45u32.to_be_bytes()));
    assert!(!is_bittorrent_opening(b"\x16\x03\x01\x00"));
}
