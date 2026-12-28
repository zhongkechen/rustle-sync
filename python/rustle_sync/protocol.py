# SPDX-License-Identifier: MPL-2.0

"""TCP transport, standard-share authentication and multiplexed tunnel."""

import base64
from contextlib import contextmanager, suppress
from pathlib import Path
import secrets
import select
import socket
import struct
import subprocess
import tempfile
import time
import zlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .advanced import reconcile_acl
from .bandwidth import IO_CHUNK
from .codec import decode, encode, frame, number, pack, sha, sha256, uint
from .encrypted import keccak256
from .identity import generate_peer_id
from .pq_transcript import GREETING, SRP_DICTIONARY_LIMIT


MODULUS = bytes.fromhex(
    "d77946826e811914b39401d56a0a7843a8e7575d738c672a090ab1187d690dc4"
    "3872fc06a7b6a43f3b95beaec7df04b9d242ebdc481111283216ce816e004b78"
    "6c5fce856780d41837d95ad787a50bbe90bd3a9c98ac0f5fc0de744b1cde1891"
    "690894bc1f65e00de15b4b2aa6d87100c9ecc2527e45eb849deb14bb2049b163"
    "ea04187fd27c1bd9c7958cd40ce7067a9c024f9b7c5a0b4f5003686161f0605b"
)
MAX_RECORD = 16 * 1024 * 1024
MAX_SUBSTREAM_BUFFER = MAX_RECORD + 64
SESSION_BUFFER_BUDGET = 2 * MAX_SUBSTREAM_BUFFER
IO_TIMEOUT = 15.0
OPERATION_TIMEOUT = 180.0
VERSION = b"3.1.3"
HEARTBEAT_INTERVAL = 20.0
DEFAULT_COMPRESS_DELAY_SIZE = 102400
DEFAULT_COMPRESS_DELAY_TIME = 10000  # microseconds (10 ms)
_SRP_CIPHERTEXT_ONLY = 4
ADVANCED_ACCESS_REVOKED = 0x8010


def check_substream_budget(length, added, total):
    if length + added > MAX_SUBSTREAM_BUFFER:
        raise ValueError("Substream buffer exceeds the size limit")
    if total + added > SESSION_BUFFER_BUDGET:
        raise ValueError("Session substream buffer budget exceeded")


def mux_frame_length(header):
    length = uint(header[1:5])
    if header[0] != 2 or not 10 <= length <= MAX_RECORD + 10:
        raise ValueError("Invalid tunnel frame")
    opcode = header[5]
    if opcode not in range(1, 7):
        raise ValueError("Unknown multiplexed opcode")
    if opcode in (3, 6) and length == 10:
        raise ValueError("Multiplexed data frame made no progress")
    return length


class AdvancedAccessRevoked(ValueError):
    pass


class Wire:
    def __init__(self, incoming, outgoing):
        self.incoming = incoming
        self.outgoing = outgoing

    def read(self, size, *, deadline=None):
        if not 0 <= size <= MAX_RECORD:
            raise ValueError("Record exceeds prototype size limit")
        result = bytearray()
        own_deadline = time.monotonic() + 15
        deadline = own_deadline if deadline is None else min(deadline, own_deadline)
        while len(result) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.incoming], [], [], remaining)[0]:
                raise TimeoutError("Timed out waiting for peer bytes")
            chunk = self.incoming.read1(min(size - len(result), IO_CHUNK))
            if not chunk:
                raise EOFError("Peer closed the connection")
            result.extend(chunk)
        return bytes(result)

    def write(self, data):
        self.outgoing.write(data)
        self.outgoing.flush()


def socket_io(call, *args):
    try:
        return call(*args)
    except (BlockingIOError, BrokenPipeError, TimeoutError, ConnectionRefusedError) as error:
        error.peer_transient_io = True
        raise


class SocketWire:
    def __init__(self, sock, timeout=IO_TIMEOUT, *, download=None, upload=None, cancelled=None):
        self.sock = sock
        self.timeout = timeout
        self.download = download
        self.upload = upload
        self.cancelled = cancelled
        self.authenticated = False
        self.prefix = b""
        with suppress(OSError):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def content_limit(self, *, uploading):
        limiter = self.upload if uploading else self.download
        return limiter.limit if limiter is not None else -1

    def read(self, size, *, deadline=None):
        if not 0 <= size <= MAX_RECORD:
            raise ValueError("Record exceeds the size limit")
        limiter = self.download if self.authenticated else None
        data = bytearray(self.prefix[:size])
        self.prefix = self.prefix[size:]
        if deadline is None:
            deadline = time.monotonic() + self.timeout
        while len(data) < size:
            remaining = min(self.timeout, deadline - time.monotonic())
            if remaining <= 0:
                error = TimeoutError("Timed out waiting for peer bytes")
                error.peer_transient_io = True
                raise error
            socket_io(self.sock.settimeout, remaining)
            amount = min(size - len(data), IO_CHUNK)
            chunk = socket_io(self.sock.recv, min(amount, limiter.chunk_size()) if limiter is not None else amount)
            if not chunk:
                raise EOFError("Peer closed the connection")
            if limiter is not None:
                pending = len(chunk)
                while pending:
                    pending -= limiter.acquire(pending, self.cancelled)
            data.extend(chunk)
        return bytes(data)

    def write(self, data):
        socket_io(self.sock.settimeout, self.timeout)
        if not self.authenticated or self.upload is None:
            socket_io(self.sock.sendall, data)
            return
        remaining = memoryview(data)
        while remaining:
            size = self.upload.acquire(min(len(remaining), IO_CHUNK), self.cancelled)
            socket_io(self.sock.sendall, remaining[:size])
            remaining = remaining[size:]


class StreamCipher:
    def __init__(self, key, nonce):
        self.aes = Cipher(algorithms.AES(key[:16]), modes.ECB()).encryptor()
        self.counter = uint(key[16:])
        self.nonce = int.from_bytes(nonce, "little")
        self.tail = b""

    def apply(self, data):
        missing = len(data) - len(self.tail)
        if missing > 0:
            blocks = (missing + 15) // 16
            counters = b"".join(
                (self.nonce ^ (self.counter + 16 * i)).to_bytes(16, "little")
                for i in range(blocks)
            )
            self.counter += 16 * blocks
            self.tail += self.aes.update(counters)
        result = bytes(a ^ b for a, b in zip(data, self.tail))
        self.tail = self.tail[len(data):]
        return result


def _authenticate(wire, password, *, share=None):
    key = password if isinstance(password, StandardKey) else None
    if share is None:
        share = key.share if key is not None else sha(password)
    nonce = secrets.token_bytes(16)
    opening = {b"nonce": nonce, b"share": share}
    if key is not None and key.is_ciphertext_only:
        opening[b"type"] = _SRP_CIPHERTEXT_ONLY
    wire.write(GREETING + frame(opening))
    offer = read_dictionary(wire.read, limit=SRP_DICTIONARY_LIMIT)
    salt, server_pub = offer[b"salt"], offer[b"pub"]
    size, modulus = len(MODULUS), uint(MODULUS)
    if len(server_pub) > size or not 0 < uint(server_pub) < modulus or len(salt) != 16:
        raise ValueError("Invalid SRP offer")
    full_encryption_auth = False
    if key is not None:
        peer_type = offer.get(b"type")
        password = key.srp_password(peer_type)
        full_encryption_auth = (
            key.enc_key is not None
            and not key.is_ciphertext_only
            and peer_type != _SRP_CIPHERTEXT_ONLY
        )
    private = secrets.randbits(256) + modulus.bit_length()
    public = number(pow(2, private, modulus))
    multiplier = uint(sha(MODULUS + (2).to_bytes(size, "big")))
    secret = uint(sha(salt + sha(share + b":" + password)))
    scramble = uint(sha(public.rjust(size, b"\0") + server_pub.rjust(size, b"\0")))
    base = (uint(server_pub) - multiplier * pow(2, secret, modulus)) % modulus
    if base == 0 or scramble == 0:
        raise ValueError("Invalid SRP session parameters")
    premaster = number(pow(base, private + scramble * secret, modulus))
    session = sha(premaster + pack(0)) + sha(premaster + pack(1))
    group = bytes(a ^ b for a, b in zip(sha(MODULUS), sha(b"\x02")))
    proof = sha(group + sha(share) + salt + public + server_pub + session)
    wire.write(frame({b"pub": public, b"resp": proof}))
    answer = read_dictionary(wire.read, limit=SRP_DICTIONARY_LIMIT)
    if len(answer[b"nonce"]) != 16 or not secrets.compare_digest(
        answer[b"resp"], sha(public + proof + session)
    ):
        raise ValueError("SRP responder proof did not verify")
    return (
        share,
        StreamCipher(session[:20], nonce),
        StreamCipher(session[20:], answer[b"nonce"]),
        session,
        full_encryption_auth,
    )


def authenticate(wire, password, *, share=None):
    share, tx, rx, session, _ = _authenticate(wire, password, share=share)
    return share, tx, rx, session


def _authenticate_responder(wire, get_password):
    if wire.read(len(GREETING)) != GREETING:
        raise ValueError("Expected the standard-share SRP greeting")
    opening = read_dictionary(wire.read, limit=SRP_DICTIONARY_LIMIT)
    share, initiator_nonce = opening[b"share"], opening[b"nonce"]
    if len(share) not in (20, 32) or len(initiator_nonce) != 16:
        raise ValueError("Invalid SRP greeting")
    password = get_password(share)
    if password is None:
        raise ValueError("Unknown share")
    size, modulus = len(MODULUS), uint(MODULUS)
    salt = secrets.token_bytes(16)
    offer = {b"salt": salt}
    full_encryption_auth = False
    if isinstance(password, StandardKey):
        key = password
        if key.is_ciphertext_only:
            offer[b"type"] = _SRP_CIPHERTEXT_ONLY
        peer_type = opening.get(b"type")
        password = key.srp_password(peer_type)
        full_encryption_auth = (
            key.enc_key is not None
            and not key.is_ciphertext_only
            and peer_type != _SRP_CIPHERTEXT_ONLY
        )
    private = secrets.randbits(256) + modulus.bit_length()
    multiplier = uint(sha(MODULUS + (2).to_bytes(size, "big")))
    verifier = pow(2, uint(sha(salt + sha(share + b":" + password))), modulus)
    public = number((multiplier * verifier + pow(2, private, modulus)) % modulus)
    offer[b"pub"] = public
    wire.write(frame(offer))
    response = read_dictionary(wire.read, limit=SRP_DICTIONARY_LIMIT)
    peer_public = response[b"pub"]
    if len(peer_public) > size or not 0 < uint(peer_public) < modulus:
        raise ValueError("Invalid initiator public key")
    scramble = uint(sha(peer_public.rjust(size, b"\0") + public.rjust(size, b"\0")))
    if not scramble:
        raise ValueError("Invalid SRP session parameters")
    premaster = number(pow(uint(peer_public) * pow(verifier, scramble, modulus), private, modulus))
    session = sha(premaster + pack(0)) + sha(premaster + pack(1))
    group = bytes(a ^ b for a, b in zip(sha(MODULUS), sha(b"\x02")))
    proof = sha(group + sha(share) + salt + peer_public + public + session)
    if not secrets.compare_digest(proof, response[b"resp"]):
        raise ValueError("SRP initiator proof did not verify")
    nonce = secrets.token_bytes(16)
    wire.write(frame({b"nonce": nonce, b"resp": sha(peer_public + proof + session)}))
    return (
        share,
        StreamCipher(session[20:], nonce),
        StreamCipher(session[:20], initiator_nonce),
        session,
        full_encryption_auth,
    )


def authenticate_responder(wire, get_password):
    share, tx, rx, session, _ = _authenticate_responder(wire, get_password)
    return share, tx, rx, session


def read_dictionary(read, *, limit):
    size = uint(read(4))
    if not 0 < size <= limit:
        raise ValueError("Invalid dictionary length")
    value = decode(read(size))
    if not isinstance(value, dict):
        raise ValueError("Expected bencode dictionary")
    return value


def decode_record(raw):
    return decode_record_sized(raw)[0]


def decode_record_sized(raw):
    if raw.startswith(b"x"):
        inflater = zlib.decompressobj()
        raw = inflater.decompress(raw, MAX_RECORD)
        if not inflater.eof or inflater.unused_data:
            raise ValueError("Invalid compressed record")
    value = decode(raw)
    if not isinstance(value, dict):
        raise ValueError("Expected bencode dictionary")
    return value, len(raw)


class SubstreamClosed(EOFError):
    """The peer explicitly closed a single channel of the active tunnel."""


class LocalPeerError(ValueError):
    """A direct dial reached a peer with our own ID."""

    def __init__(self, address, port):
        super().__init__("Cannot sync with the local peer ID")
        self.endpoint = (str(address), port)


class Tunnel:
    compress_stream = False
    compress_delay_size = DEFAULT_COMPRESS_DELAY_SIZE
    compress_delay_time = DEFAULT_COMPRESS_DELAY_TIME
    allow_compressed_rx = True
    _tx_mux_buf = None
    _tx_mux_since = 0.0
    _rx_mux_buf = None
    extra_buffered = None
    compressed_tx_frames = 0
    compressed_rx_frames = 0
    compressed_tx_raw_bytes = 0
    compressed_tx_wire_bytes = 0

    def __init__(
        self, wire, address, port, password, peer_id=None, *,
        share=None, secure_share=None,
        verbose=True, ifp=100,
        compress_stream=False,
        compress_delay_size=DEFAULT_COMPRESS_DELAY_SIZE,
        compress_delay_time=DEFAULT_COMPRESS_DELAY_TIME,
        allow_compressed_rx=True,
    ):
        if peer_id is not None and len(peer_id) != 20:
            raise ValueError("Expected a 20-byte peer ID")
        self.wire = wire
        self.verbose = verbose
        self.on_unmatched = None
        self.compress_stream = bool(compress_stream)
        self.compress_delay_size = max(1, int(compress_delay_size))
        self.compress_delay_time = max(0, int(compress_delay_time))
        self.allow_compressed_rx = bool(allow_compressed_rx)
        self._tx_mux_buf = bytearray()
        self._tx_mux_since = 0.0
        self._rx_mux_buf = bytearray()
        self._rx_heartbeats = 0
        self.compressed_tx_frames = 0
        self.compressed_rx_frames = 0
        self.compressed_tx_raw_bytes = 0
        self.compressed_tx_wire_bytes = 0
        if secure_share is None:
            if isinstance(password, StandardKey) and password.is_master:
                # Native 3.1.3 sends plaintext manifests on 36-byte M-share SRP
                # sessions while signing the encrypted wire_main; use type=4
                # ciphertext transport until plaintext-manifest verification lands.
                password = password.for_manifest_transport()
            self.share, self.tx, self.rx, session, self.full_encryption_auth = _authenticate(
                wire, password, share=share,
            )
            self.invite_binding = sha256(session)
            if verbose:
                print("SRP proof verified", flush=True)
        else:
            self.share, self.tx, self.rx, self.full_encryption_auth = secure_share, None, None, False
            self.invite_binding = None
        self.peer = generate_peer_id() if peer_id is None else peer_id
        self.last_tx = time.monotonic()
        wire_addr = getattr(address, "ipv4_mapped", None) or address
        self.send(frame({
            b"m": b"tunnel_connect", b"a": wire_addr.packed + struct.pack("!H", port),
            b"encryption_required": 1, b"ifp": ifp, b"p": self.peer, b"v": VERSION,
        }))
        hello = read_dictionary(self.read, limit=4096)
        if hello.get(b"m") == b"error":
            code = hello.get(b"code")
            if secure_share is not None and code in (ADVANCED_ACCESS_REVOKED, 0x800F):
                raise AdvancedAccessRevoked("Advanced access revoked by the authenticated peer")
            if hello.get(b"p") == self.peer:
                raise LocalPeerError(wire_addr, port)
            detail = hello.get(b"message", b"").decode("utf-8", "replace")
            raise ValueError(f"Peer rejected tunnel_connect (code={code}): {detail}")
        if hello.get(b"m") != b"tunnel_accept" or len(hello[b"p"]) != 20:
            raise ValueError("Expected tunnel_accept")
        self.remote_peer = hello[b"p"]
        if self.remote_peer == self.peer:
            raise LocalPeerError(wire_addr, port)
        self.pending = {}
        self.extra_buffered = None
        if verbose:
            print("tunnel_accept decoded", flush=True)

    @classmethod
    def accept(
        cls, wire, get_password, peer_id, *,
        ifp=100, secure_share=None, reject_revoked=False,
        compress_stream=False,
        compress_delay_size=DEFAULT_COMPRESS_DELAY_SIZE,
        compress_delay_time=DEFAULT_COMPRESS_DELAY_TIME,
        allow_compressed_rx=True,
    ):
        tunnel = cls.__new__(cls)
        tunnel.wire = wire
        tunnel.peer = peer_id
        tunnel.verbose = False
        tunnel.on_unmatched = None
        tunnel.pending = {}
        tunnel.extra_buffered = None
        tunnel.last_tx = time.monotonic()
        tunnel.compress_stream = bool(compress_stream)
        tunnel.compress_delay_size = max(1, int(compress_delay_size))
        tunnel.compress_delay_time = max(0, int(compress_delay_time))
        tunnel.allow_compressed_rx = bool(allow_compressed_rx)
        tunnel._tx_mux_buf = bytearray()
        tunnel._tx_mux_since = 0.0
        tunnel._rx_mux_buf = bytearray()
        tunnel._rx_heartbeats = 0
        tunnel.compressed_tx_frames = 0
        tunnel.compressed_rx_frames = 0
        tunnel.compressed_tx_raw_bytes = 0
        tunnel.compressed_tx_wire_bytes = 0
        if secure_share is None:
            def transport_key(share):
                key = get_password(share)
                if isinstance(key, StandardKey) and key.is_master:
                    return key.for_manifest_transport()
                return key
            tunnel.share, tunnel.tx, tunnel.rx, session, tunnel.full_encryption_auth = _authenticate_responder(
                wire, transport_key,
            )
            tunnel.invite_binding = sha256(session)
        else:
            tunnel.share, tunnel.tx, tunnel.rx, tunnel.full_encryption_auth = secure_share, None, None, False
            tunnel.invite_binding = None
        hello = read_dictionary(tunnel.read, limit=4096)
        if hello[b"m"] != b"tunnel_connect" or len(hello[b"p"]) != 20:
            raise ValueError("Invalid tunnel_connect")
        if hello[b"p"] == peer_id:
            # The dialer knows the actual destination of a hairpin connection.
            # Reject explicitly so it can recognize itself instead of seeing EOF.
            tunnel.send(frame({b"m": b"error", b"p": peer_id}))
            raise ValueError("Invalid tunnel_connect")
        if reject_revoked:
            tunnel.send(frame({b"m": b"error", b"code": ADVANCED_ACCESS_REVOKED,
                               b"message": b"Advanced share member access has been revoked"}))
            raise EOFError("Advanced share member access has been revoked")
        tunnel.remote_peer = hello[b"p"]
        tunnel.send(frame({
            b"m": b"tunnel_accept", b"encryption_required": 1, b"ifp": ifp,
            b"p": peer_id, b"v": VERSION,
        }))
        return tunnel

    def send(self, payload):
        self.wire.write(payload if self.tx is None else self.tx.apply(payload))
        self.last_tx = time.monotonic()

    def read(self, size, *, deadline=None):
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("Tunnel receive deadline exceeded")
        if deadline is not None and isinstance(self.wire, (Wire, SocketWire)):
            data = self.wire.read(size, deadline=deadline)
        else:
            data = self.wire.read(size)
        return data if self.rx is None else self.rx.apply(data)

    def substream_buffer(self, channel):
        if channel not in self.pending and len(self.pending) >= 32:
            raise ValueError("Too many buffered outgoing substreams")
        return self.pending.setdefault(channel, bytearray())

    def append_substream(self, buffer, data):
        total = sum(map(len, self.pending.values()))
        if self.extra_buffered is not None:
            total += self.extra_buffered()
        check_substream_budget(len(buffer), len(data), total)
        buffer.extend(data)

    def has_buffered_rx(self):
        return bool(self._rx_mux_buf) or (self.rx is None and bool(self.wire.sock.pending()))

    def flush_compressed(self):
        if not self._tx_mux_buf:
            return
        raw = bytes(self._tx_mux_buf)
        self._tx_mux_buf.clear()
        self._tx_mux_since = 0.0
        compressed = zlib.compress(raw)
        if len(compressed) + 10 < len(raw):
            wire_frame = b"\x02" + pack(10 + len(compressed)) + b"\x06" + bytes(4) + compressed
            self.compressed_tx_frames += 1
            self.compressed_tx_raw_bytes += len(raw)
            self.compressed_tx_wire_bytes += len(wire_frame)
            self.send(wire_frame)
        else:
            self.send(raw)

    def mux(self, op, channel, payload=b""):
        if op == 4:
            self.pending.pop(channel, None)
        if len(payload) > MAX_RECORD + 4:
            raise ValueError("Multiplexed payload exceeds the size limit")
        if len(payload) > MAX_RECORD:
            self.mux(op, channel, payload[:MAX_RECORD])
            self.mux(op, channel, payload[MAX_RECORD:])
            return
        raw_frame = b"\x02" + pack(10 + len(payload)) + bytes([op]) + channel + payload
        if not self.compress_stream or op == 5:
            if self._tx_mux_buf:
                self.flush_compressed()
            self.send(raw_frame)
            return
        if self._tx_mux_buf and len(self._tx_mux_buf) + len(raw_frame) > MAX_RECORD:
            self.flush_compressed()
        if len(raw_frame) > MAX_RECORD:
            self.send(raw_frame)
            return
        if self._tx_mux_buf is None:
            self._tx_mux_buf = bytearray()
        now = time.monotonic()
        if not self._tx_mux_buf:
            self._tx_mux_since = now
        self._tx_mux_buf.extend(raw_frame)
        elapsed_us = (now - self._tx_mux_since) * 1_000_000
        if (
            len(self._tx_mux_buf) >= self.compress_delay_size
            or elapsed_us >= self.compress_delay_time
            or op in (1, 2, 4)
        ):
            self.flush_compressed()

    def ping(self):
        self.mux(5, bytes(4))

    def maybe_ping(self, interval=HEARTBEAT_INTERVAL):
        if time.monotonic() - self.last_tx >= interval:
            self.ping()

    def open(self):
        channel = secrets.token_bytes(4)
        self.mux(1, channel)
        self.receive(channel, 2)
        return channel

    def receive(self, channel, operation, *, deadline=None):
        if deadline is None:
            deadline = time.monotonic() + OPERATION_TIMEOUT
        for _ in range(256):
            op, source, payload = self.read_frame(deadline=deadline)
            if source == channel:
                if op == operation:
                    return payload
                if op == 4:
                    self.pending.pop(channel, None)
                    raise SubstreamClosed("Peer closed the requested substream")
            if self.on_unmatched is not None:
                self.on_unmatched(op, source, payload)
            elif op == 1:
                self.mux(2, source)
        raise ValueError("No matching tunnel frame")

    def _received_heartbeat(self):
        self._rx_heartbeats += 1
        if self._rx_heartbeats >= 64:
            raise ValueError("Too many consecutive tunnel heartbeats")

    def _fill_rx_mux(self, min_bytes, deadline):
        if self._rx_mux_buf is None:
            self._rx_mux_buf = bytearray()
        for _ in range(64):
            if len(self._rx_mux_buf) >= min_bytes:
                return
            header = self.read(10, deadline=deadline)
            length = mux_frame_length(header)
            op = header[5]
            payload = self.read(length - 10, deadline=deadline)
            if op == 5 and self._rx_mux_buf:
                # An outer heartbeat cannot become bytes of a partially
                # inflated inner frame. Finish that frame before yielding.
                self._received_heartbeat()
                continue
            if op == 6:
                if not self.allow_compressed_rx:
                    raise ValueError("Compressed tunnel frame (0x06) received without compressor")
                inflater = zlib.decompressobj()
                try:
                    decompressed = inflater.decompress(payload, MAX_RECORD)
                except zlib.error as exc:
                    raise ValueError(f"Invalid compressed tunnel frame: {exc}") from None
                if not inflater.eof or inflater.unused_data:
                    raise ValueError("Compressed tunnel frame exceeds size limit or has trailing data")
                if not decompressed:
                    raise ValueError("Compressed tunnel frame made no progress")
                if len(self._rx_mux_buf) + len(decompressed) > MAX_RECORD + 10:
                    raise ValueError("Tunnel frame buffer exceeds the size limit")
                self.compressed_rx_frames += 1
                self._rx_mux_buf.extend(decompressed)
            else:
                if len(self._rx_mux_buf) + length > MAX_RECORD + 10:
                    raise ValueError("Tunnel frame buffer exceeds the size limit")
                self._rx_mux_buf.extend(header)
                self._rx_mux_buf.extend(payload)
        raise ValueError("Too many fragmented frames or tunnel heartbeats")

    def read_frame(self, *, deadline=None, yield_heartbeat=False):
        if deadline is None:
            deadline = time.monotonic() + OPERATION_TIMEOUT
        if self._tx_mux_buf:
            self.flush_compressed()
        for _ in range(64):
            if time.monotonic() >= deadline:
                raise TimeoutError("Tunnel receive deadline exceeded")
            self._fill_rx_mux(10, deadline)
            header = bytes(self._rx_mux_buf[:10])
            length = mux_frame_length(header)
            op, channel = header[5], header[6:10]
            if op == 6:
                raise ValueError("Nested compressed tunnel frame (0x06) is invalid")
            self._fill_rx_mux(length, deadline)
            payload = bytes(self._rx_mux_buf[10:length])
            del self._rx_mux_buf[:length]
            if op == 5:
                self._received_heartbeat()
                if yield_heartbeat:
                    return op, channel, payload
                continue
            self._rx_heartbeats = 0
            return op, channel, payload
        raise ValueError("Too many consecutive tunnel heartbeats")

    def message(self, channel, value):
        self.mux(3, channel, frame(value))

    def raw_record(self, channel, *, deadline=None, strict=False):
        buf = self.substream_buffer(channel)
        if deadline is None:
            deadline = time.monotonic() + OPERATION_TIMEOUT
        while len(buf) < 4 or len(buf) < 4 + uint(buf[:4]):
            if strict:
                op, source, payload = self.read_frame(deadline=deadline)
                if op != 3 or source != channel:
                    raise ValueError("Unexpected invitation substream record")
            else:
                payload = self.receive(channel, 3, deadline=deadline)
            self.append_substream(buf, payload)
            if len(buf) > MAX_RECORD + 4 or (len(buf) >= 4 and uint(buf[:4]) > MAX_RECORD):
                raise ValueError("Invalid record length")
        end = 4 + uint(buf[:4])
        if strict and len(buf) != end:
            raise ValueError("Unexpected trailing invitation record")
        raw = bytes(buf[4:end])
        del buf[:end]
        if not buf:
            self.pending.pop(channel, None)
        return raw

    def record(self, channel, **options):
        return decode_record(self.raw_record(channel, **options))

    def expect(self, channel, name):
        for _ in range(32):
            msg = self.record(channel)
            if msg.get(b"m") == b"error":
                code = msg.get(b"code")
                detail = msg.get(b"message", b"").decode("utf-8", "replace")
                raise ValueError(f"Peer returned error (code={code}): {detail}")
            if msg.get(b"m") == name:
                if self.verbose:
                    print(name.decode("ascii"), flush=True)
                return msg
        raise ValueError(f"Peer did not return {name!r}")


def open_state(tunnel, public, password, local_root=None, *, version=VERSION,
               share_public=None, verify_public=None, name=b"rslsync-wire-pull", max_time_diff=0,
               advanced_key=None, on_identity=None):
    if local_root is None:
        local_root = bytes(len(tunnel.share))
    channel = tunnel.open()
    tunnel.message(channel, {
        b"m": b"id", b"name": name, b"peer": tunnel.peer,
        b"pk": public, b"share": tunnel.share, b"tags": [], b"v": version,
    })
    sent_time = int(time.time())
    root_request = {
        b"m": b"get_root", b"hash": local_root, b"force_full_merge": 1,
        b"extra": {}, b"time": sent_time,
    }
    if advanced_key is not None:
        root_request[b"acl_hash"] = advanced_key.acl[b"hash"]
    tunnel.message(channel, root_request)
    remote = tunnel.expect(channel, b"id")
    if remote[b"peer"] != tunnel.remote_peer or remote[b"share"] != tunnel.share:
        raise ValueError("Remote identity does not match the authorized share")
    if advanced_key is None:
        hash_fn = sha256 if len(password) == 32 else sha
        check_pk = (lambda pk: len(pk) == 32 and hash_fn(pk) == password) if verify_public is None else verify_public
        remote_public = remote[b"pk"]
        if not check_pk(remote_public):
            if share_public is None or not check_pk(share_public):
                raise ValueError("Remote identity does not match the authorized share")
            remote_public = share_public
        verifier = Ed25519PublicKey.from_public_bytes(remote_public)
    else:
        verifier = advanced_key
    root_msg = tunnel.expect(channel, b"root")
    if max_time_diff > 0 and isinstance(root_msg.get(b"time"), int):
        now = int(time.time())
        your_time = root_msg.get(b"your_time")
        rtt = max(0, now - your_time) if isinstance(your_time, int) else 0
        skew = abs(now - (root_msg[b"time"] + rtt))
        if skew > max_time_diff:
            tunnel.mux(4, channel)
            raise ValueError(f"Peer clock skew ({skew}s) exceeds sync_max_time_diff ({max_time_diff}s)")
    if advanced_key is not None:
        root_msg = reconcile_acl(tunnel, channel, advanced_key, root_request, root_msg)
    tree_hash = root_msg[b"hash"]
    if on_identity is not None:
        on_identity(remote)
    return channel, verifier, tree_hash


def key_body(key):
    if isinstance(key, str):
        key = key.encode("ascii")
    prefix = key[:1]
    if prefix in (b"A", b"B", b"D", b"F", b"M"):
        if len(key) != 33:
            raise ValueError("Expected a 33-character A, B, D, F, or M share key")
        raw = base64.b32decode(key[1:])
        if len(raw) != 20:
            raise ValueError("Invalid share key payload length")
        return raw
    if prefix == b"E":
        if len(key) != 59:
            raise ValueError("Expected a 59-character encrypted read-only E share key")
        raw = base64.b32decode(key[1:] + b"======")
        if len(raw) != 36:
            raise ValueError("Invalid E share key payload length")
        return raw
    if prefix in (b"G", b"H"):
        if len(key) != 53:
            raise ValueError("Expected a 53-character SHA-256 standard G or H share key")
        raw = base64.b32decode(key[1:] + b"====")
        if len(raw) != 32:
            raise ValueError("Invalid G or H share key payload length")
        return raw
    raise ValueError("Expected a standard (A/B, G/H), encrypted (D/E/F), or master (M) share key")


def load_or_create_peer_id(path):
    """Load a persisted 20-byte peer ID (raw or 40-char hex), or create one."""
    target = Path(path)
    if target.exists():
        if target.is_symlink() or not target.is_file():
            raise ValueError("Peer ID path must be a regular file")
        raw = target.read_bytes()
        if len(raw) == 20:
            return raw
        text = raw.strip()
        if len(text) == 40:
            try:
                return bytes.fromhex(text.decode("ascii"))
            except (UnicodeDecodeError, ValueError) as error:
                raise ValueError("Peer ID file must contain 20 raw bytes or 40 hex characters") from error
        raise ValueError("Peer ID file must contain 20 raw bytes or 40 hex characters")
    peer_id = generate_peer_id()
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as temp:
        replacement = Path(temp.name)
        try:
            temp.write(peer_id.hex().encode("ascii") + b"\n")
            temp.close()
            replacement.replace(target)
        finally:
            replacement.unlink(missing_ok=True)
    return peer_id


class StandardKey:
    def __init__(self, key):
        raw_key = key.encode("ascii") if isinstance(key, str) else key
        self.key = raw_key.strip()
        body = key_body(self.key)
        self.kind = self.key[:1].decode("ascii")
        self.encrypted = self.kind in ("D", "E", "F", "M")
        self.is_master = self.kind == "M"
        self.is_ciphertext_only = self.kind == "F"
        self.v4 = self.kind in ("G", "H")
        self.version = 4 if self.v4 else (3 if self.encrypted else 2)
        self.digest_size = 32 if self.v4 else 20
        self.hash_fn = sha256 if self.v4 else sha
        self.sign_raw = self.v4
        self.signer = None
        self.public = None
        self.enc_key = None
        if self.kind == "A":
            self.signer = Ed25519PrivateKey.from_private_bytes(body + bytes(12))
            self.public = self.signer.public_key().public_bytes_raw()
            self.password = sha(self.public)
            self.share = sha(self.password)
        elif self.kind == "B":
            self.password = body
            self.share = sha(self.password)
        elif self.kind in ("D", "M"):
            self.signer = Ed25519PrivateKey.from_private_bytes(body + bytes(12))
            self.public = self.signer.public_key().public_bytes_raw()
            self.password = keccak256(self.public)[:20]
            self.enc_key = keccak256(body)[:16]
            self.share = keccak256(self.password)[:20]
        elif self.kind == "E":
            self.password = body[:20]
            self.enc_key = body[20:36]
            self.share = keccak256(self.password)[:20]
        elif self.kind == "F":
            self.password = body
            self.share = keccak256(self.password)[:20]
        elif self.kind == "G":
            self.signer = Ed25519PrivateKey.from_private_bytes(body)
            self.public = self.signer.public_key().public_bytes_raw()
            self.password = sha256(self.public)
            self.share = sha256(self.password)
        elif self.kind == "H":
            self.password = body
            self.share = sha256(self.password)

    @classmethod
    def generate(cls, *, encrypted=None, version=None, master=False):
        """Generate D by default; explicit formats and encrypted=False retain their meaning."""
        if master:
            if version not in (None, 3):
                raise ValueError("Master identity shares (M) require version 3")
            return cls(b"M" + base64.b32encode(secrets.token_bytes(20)))
        if encrypted is None:
            encrypted = version is None
        if version is not None:
            if version == 4:
                if encrypted:
                    raise ValueError("Encrypted shares do not support version 4 (G/H)")
                return cls(b"G" + base64.b32encode(secrets.token_bytes(32)).rstrip(b"="))
            if version == 3:
                encrypted = True
            elif version == 2:
                if encrypted:
                    raise ValueError("Encrypted shares require version 3 (D/E/F)")
            else:
                raise ValueError(f"Unsupported share key version: {version}")
        prefix = b"D" if encrypted else b"A"
        return cls(prefix + base64.b32encode(secrets.token_bytes(20)))

    def srp_password(self, peer_type):
        if self.enc_key is not None and peer_type != _SRP_CIPHERTEXT_ONLY:
            return self.password + self.enc_key
        return self.password

    def for_manifest_transport(self):
        # The tunnel exchanges ciphertext manifests. Folder operations keep the original key
        # for signing and decryption.
        return StandardKey(self.encrypt_key) if self.enc_key is not None else self

    def verify_public(self, public):
        if not isinstance(public, bytes) or len(public) != 32:
            return False
        digest = keccak256(public)[:20] if self.encrypted else self.hash_fn(public)
        return digest == self.password

    def sign_manifest(self, wire_main):
        if self.signer is None:
            raise ValueError("Signing requires a read/write share key")
        raw = encode(wire_main)
        return self.signer.sign(raw if self.sign_raw else self.hash_fn(raw))

    def verify_manifest(self, verifier, signature, wire_main):
        raw = encode(wire_main)
        verifier.verify(signature, raw if self.sign_raw else self.hash_fn(raw))

    @property
    def read_key(self):
        if self.v4:
            return (b"H" + base64.b32encode(self.password).rstrip(b"=")).decode("ascii")
        if not self.encrypted:
            return (b"B" + base64.b32encode(self.password)).decode("ascii")
        if self.enc_key is not None:
            return (b"E" + base64.b32encode(self.password + self.enc_key).rstrip(b"=")).decode("ascii")
        return (b"F" + base64.b32encode(self.password)).decode("ascii")

    @property
    def encrypt_key(self):
        if not self.encrypted:
            return None
        return (b"F" + base64.b32encode(self.password)).decode("ascii")


ShareKey = StandardKey


def open_share(wire, address, port, key, *, peer_id=None, verbose=True):
    material = StandardKey(key)
    public = material.public or Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    tunnel = Tunnel(wire, address, port, material, peer_id=peer_id, verbose=verbose)
    channel, verifier, tree_hash = open_state(
        tunnel, public, material.password, bytes(material.digest_size),
        verify_public=material.verify_public,
    )
    return tunnel, channel, verifier, tree_hash


@contextmanager
def transport(address, port, network=None, *, relay_address=None):
    if network:
        internal = subprocess.check_output(
            ["docker", "network", "inspect", "--format", "{{.Internal}}", network],
            text=True,
        ).strip()
        if internal != "true":
            raise ValueError("The lab relay requires an internal Docker network")
        argv = [
            "docker", "run", "-i", "--rm", "--pull=never", "--network", network,
        ]
        if relay_address is not None:
            argv.extend(["--ip", str(relay_address)])
        argv.extend([
            "ubuntu:24.04", "bash", "-c",
            'exec 3<>/dev/tcp/$1/$2; cat <&3 & cat >&3',
            "relay", str(address), str(port),
        ])
        with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
            try:
                yield Wire(process.stdout, process.stdin)
            finally:
                with suppress(BrokenPipeError):
                    process.stdin.close()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.terminate()
                    process.wait(timeout=5)
    else:
        if relay_address is not None:
            raise ValueError("A relay address requires an internal Docker network")
        with socket.create_connection((str(address), port), timeout=15) as sock:
            sock.settimeout(None)
            with sock.makefile("rb") as incoming, sock.makefile("wb") as outgoing:
                yield Wire(incoming, outgoing)
