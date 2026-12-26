// SPDX-License-Identifier: MPL-2.0

use std::fs::File;
use std::io::Write;
use std::os::unix::fs::FileExt;

use anyhow::{bail, ensure, Context, Result};

use crate::bencode::{bytes, decode, decode_prefix, dict, encode, frame, int, Value, MAX_RECORD};
use crate::crypto::{
    crypt_piece, decrypt_path, decrypt_piece_hashes, encrypt_piece_hashes, sha1, ShareKey,
};
use crate::folder::{stamp, verified_range, Pieces, Stamp};
use crate::peer::Session;
use crate::wire::{ChannelId, PeerId};

pub(crate) const V2: &[u8] = b"\x13BitTorrent proto v2";
pub(crate) const V3: &[u8] = b"\x13BitTorrent proto v3";
const METADATA_BLOCK: usize = 16_384;
const METADATA_EXTENSION: u8 = 2;
const MAX_REQUEST: usize = 131_072;

pub(crate) fn piece_length(size: usize) -> usize {
    let mut length = 32_768;
    while length < 2_097_152 && length < size / 1024 {
        length *= 2;
    }
    length
}

pub(crate) fn make_info(file: &File, expected: Stamp, key: &ShareKey) -> Result<Value> {
    let size = usize::try_from(expected.size)?;
    let length = piece_length(size);
    let mut plain = Vec::new();
    let mut hashes = Vec::new();
    let mut checksums = Vec::new();
    let mut data = vec![0; length];
    for start in (0..size).step_by(length) {
        let data = &mut data[..length.min(size - start)];
        file.read_exact_at(data, start as u64)?;
        if let Some(encryption) = &key.encryption {
            let digest = sha1(&[data]);
            plain.extend(digest);
            crypt_piece(data, encryption, &digest, start as u64, 0);
        } else {
            checksums.extend(rolling_checksum(data));
        }
        hashes.extend(key.hash(data));
    }
    ensure!(
        stamp(&file.metadata()?) == expected,
        "file changed during indexing"
    );
    let mut info = dict([
        ("length", int(size)),
        ("piece length", int(length)),
        ("pieces", bytes(hashes)),
    ]);
    if let Some(encryption) = &key.encryption {
        info.put("epieces", bytes(encrypt_piece_hashes(&plain, encryption)));
    } else {
        info.put("rp", bytes(checksums));
    }
    ensure!(
        encode(&info).len() <= MAX_RECORD,
        "file metadata exceeds the wire limit"
    );
    Ok(info)
}

fn rolling_checksum(data: &[u8]) -> [u8; 4] {
    let mut lo = 0_u16;
    let mut hi = 0_u16;
    for &byte in data {
        lo = lo.wrapping_add(u16::from(byte) + 31);
        hi = hi.wrapping_add(lo);
    }
    ((u32::from(hi) << 16) | u32::from(lo)).to_be_bytes()
}

pub(crate) fn content_hash(info: &Value, key: &ShareKey) -> Result<Vec<u8>> {
    if key.encrypted() {
        Ok(key.hash(&encode(&dict([("info", info.clone())]))))
    } else {
        Ok(key.hash(info.data("pieces")?))
    }
}

fn is_plain_info_field(name: &[u8]) -> bool {
    matches!(name, b"length" | b"piece length" | b"pieces" | b"rp")
}

pub(crate) fn validate_info(info: &Value, entry: &Value, key: &ShareKey) -> Result<(usize, usize)> {
    let main = entry.field("main")?;
    let length = info.field("piece length")?.size()?;
    let size = info.field("length")?.size()?;
    ensure!(
        (1..=MAX_RECORD).contains(&length) && size > 0 && size == main.field("size")?.size()?,
        "invalid file or piece length"
    );
    let count = size.div_ceil(length);
    ensure!(
        count == main.field("npieces")?.size()?
            && count.checked_mul(key.digest_size()) == Some(info.data("pieces")?.len()),
        "piece count differs from the signed manifest"
    );
    if !key.encrypted() {
        ensure!(
            info.map()?.keys().all(|name| is_plain_info_field(name)),
            "unexpected plain piece metadata fields"
        );
        if let Some(checksums) = info.get("rp") {
            ensure!(
                count.checked_mul(4) == Some(checksums.bytes()?.len()),
                "invalid rolling piece checksum length"
            );
        }
    }
    ensure!(
        !key.encrypted()
            || (info.data("epieces")?.len() >= 32 && (info.data("epieces")?.len() - 16) % 16 == 0),
        "invalid encrypted piece metadata"
    );
    ensure!(
        content_hash(info, key)? == main.data("hash")?,
        "metadata does not match the signed manifest"
    );
    Ok((size, length))
}

pub(crate) fn login(entry: &Value, key: &ShareKey, peer: Option<PeerId>) -> Result<Value> {
    let main = entry.field("main")?;
    let path = crate::crypto::read_path(main.field("path")?)?;
    let hash = key.hash(&[&key.share, &path.join(&0), main.data("hash")?].concat());
    let mut login = dict([
        ("f", bytes(path.join(&b'/'))),
        ("i", bytes(hash)),
        ("sig", entry.field("sig")?.clone()),
    ]);
    if let Some(peer) = peer {
        login.put("p", bytes(peer));
        login.put("s", bytes(&key.share));
    }
    Ok(login)
}

pub(crate) struct Upload {
    source: Source,
    info: Value,
    metadata: Vec<u8>,
    size: usize,
    length: usize,
    encryption: Option<[u8; 16]>,
    plain_digests: Vec<u8>,
    plain_pieces: bool,
    extension: Option<u8>,
}

enum Source {
    File(File, Stamp),
    Pieces {
        stage: Option<File>,
        marker: Option<File>,
        have: Vec<bool>,
        width: usize,
    },
}

impl Upload {
    pub(crate) fn new(
        file: File,
        stamp: Stamp,
        info: Value,
        entry: &Value,
        key: &ShareKey,
    ) -> Result<Self> {
        let (size, length) = validate_info(&info, entry, key)?;
        let plain_digests = key
            .encryption
            .as_ref()
            .map(|key| decrypt_piece_hashes(&info, key))
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            source: Source::File(file, stamp),
            metadata: encode(&info),
            size,
            length,
            info,
            encryption: key.encryption,
            plain_digests,
            plain_pieces: false,
            extension: None,
        })
    }

    pub(crate) fn partial(
        stage: Option<File>,
        marker: Option<File>,
        have: Vec<bool>,
        info: Value,
        entry: &Value,
        key: &ShareKey,
    ) -> Result<Self> {
        let (size, length) = validate_info(&info, entry, key)?;
        ensure!(
            have.len() == size.div_ceil(length),
            "invalid upload availability count"
        );
        let plain_digests = key
            .encryption
            .as_ref()
            .map(|key| decrypt_piece_hashes(&info, key))
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            source: Source::Pieces {
                stage,
                marker,
                have,
                width: key.digest_size(),
            },
            metadata: encode(&info),
            info,
            size,
            length,
            encryption: key.encryption,
            plain_digests,
            plain_pieces: false,
            extension: None,
        })
    }

    pub(crate) fn with_plain_pieces(mut self, plain_pieces: bool) -> Self {
        self.plain_pieces = plain_pieces;
        self
    }

    fn read_block(&self, index: usize, offset: usize, amount: usize) -> Result<Vec<u8>> {
        ensure!(
            amount > 0 && offset < self.length && amount <= self.length - offset,
            "invalid piece range"
        );
        let start = index
            .checked_mul(self.length)
            .filter(|&start| start < self.size)
            .ok_or_else(|| anyhow::anyhow!("piece index is out of range"))?;
        ensure!(
            offset <= self.size - start && amount <= self.size - start - offset,
            "invalid file range"
        );
        let (file, expected) = match &self.source {
            Source::File(file, expected) => (file, expected),
            Source::Pieces {
                stage,
                marker,
                have,
                width,
            } => {
                ensure!(have[index], "piece is not in the local cache");
                let size = self.length.min(self.size - start);
                let expected = &self.info.data("pieces")?[index * *width..(index + 1) * *width];
                let plain = self.encryption.map(|_| self.plain_digests.as_slice());
                for file in stage.iter().chain(marker.iter()) {
                    if let Some(piece) = verified_range(
                        file,
                        start as u64,
                        size,
                        index,
                        expected,
                        (self.encryption.as_ref(), plain),
                    )? {
                        return Ok(piece[offset..offset + amount].to_vec());
                    }
                }
                bail!("cached piece failed upload verification");
            }
        };
        let mut data = vec![0; amount];
        file.read_exact_at(&mut data, (start + offset) as u64)?;
        ensure!(
            stamp(&file.metadata()?) == *expected,
            "file changed during upload"
        );
        if let Some(key) = &self.encryption {
            let digest = &self.plain_digests[20 * index..20 * (index + 1)];
            crypt_piece(&mut data, key, digest, start as u64, offset);
        }
        Ok(data)
    }

    pub(crate) fn v3_reply(&self) -> Result<Value> {
        ensure!(
            self.size + self.metadata.len() + 64 <= MAX_RECORD,
            "file exceeds the v3 size limit"
        );
        let mut data = Vec::with_capacity(self.size);
        for (index, start) in (0..self.size).step_by(self.length).enumerate() {
            data.extend(self.read_block(index, 0, self.length.min(self.size - start))?);
        }
        Ok(dict([
            ("data", bytes(data)),
            ("meta", bytes(encode(&dict([("info", self.info.clone())])))),
        ]))
    }

    pub(crate) fn v3_reply_plain(&self) -> Result<Value> {
        let Some(key) = &self.encryption else {
            return self.v3_reply();
        };
        ensure!(
            matches!(self.source, Source::File(..)),
            "partial encrypted sources require a v2 data stream"
        );
        ensure!(
            self.size + self.metadata.len() + 64 <= MAX_RECORD,
            "file exceeds the v3 size limit"
        );
        let mut data = Vec::with_capacity(self.size);
        for (index, start) in (0..self.size).step_by(self.length).enumerate() {
            let amount = self.length.min(self.size - start);
            let mut piece = self.read_block(index, 0, amount)?;
            let digest = &self.plain_digests[20 * index..20 * (index + 1)];
            crypt_piece(&mut piece, key, digest, start as u64, 0);
            ensure!(
                sha1(&[&piece]) == digest,
                "decrypted v3 piece hash mismatch"
            );
            data.extend(piece);
        }
        Ok(dict([
            ("data", bytes(data)),
            ("meta", bytes(encode(&dict([("info", self.info.clone())])))),
        ]))
    }

    pub(crate) fn v2_greeting(&self, login: &Value) -> Result<Vec<Vec<u8>>> {
        let mut handshake = vec![0];
        handshake.extend(encode(&dict([
            (
                "m",
                dict([("ut_metadata", int(METADATA_EXTENSION as usize))]),
            ),
            ("metadata_size", int(self.metadata.len())),
            ("reqq", int(64)),
            ("max_req", int(self.length.min(MAX_REQUEST))),
        ])));
        Ok(vec![
            [V2, &frame(login)?].concat(),
            packet(20, &handshake),
            match &self.source {
                Source::File(..) => packet(14, &[]),
                Source::Pieces { have, .. } => {
                    let mut bitmap = vec![0; have.len().div_ceil(8)];
                    for (index, &present) in have.iter().enumerate() {
                        if present {
                            bitmap[index / 8] |= 0x80 >> (index % 8);
                        }
                    }
                    packet(5, &bitmap)
                }
            },
        ])
    }

    pub(crate) fn handle(&mut self, data: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(hello) = data.strip_prefix(&[20, 0]) {
            self.extension = Some(extension(&decode(hello)?)?);
        } else if let Some(request) = data.strip_prefix(&[20, METADATA_EXTENSION]) {
            let request = decode(request)?;
            let index = request.field("piece")?.size()?;
            ensure!(
                request.num("msg_type")? == 0
                    && index < self.metadata.len().div_ceil(METADATA_BLOCK),
                "invalid metadata block request"
            );
            let extension = self
                .extension
                .ok_or_else(|| anyhow::anyhow!("missing metadata handshake"))?;
            let start = index * METADATA_BLOCK;
            let header = encode(&dict([
                ("msg_type", int(1)),
                ("piece", int(index)),
                ("total_size", int(self.metadata.len())),
            ]));
            let block = &self.metadata[start..(start + METADATA_BLOCK).min(self.metadata.len())];
            return Ok(Some(packet(
                20,
                &[&[extension], &header[..], block].concat(),
            )));
        } else if let Some(request) = data.strip_prefix(&[6]) {
            ensure!(request.len() == 12, "invalid piece request");
            let index = read_u32(&request[..4]);
            let offset = read_u32(&request[4..8]);
            let size = read_u32(&request[8..]);
            ensure!(
                size <= MAX_REQUEST,
                "piece request exceeds the upload limit"
            );
            let result = match self.read_block(index, offset, size) {
                Ok(mut block) => {
                    if self.plain_pieces {
                        if let Some(key) = &self.encryption {
                            let start = index * self.length;
                            let digest = &self.plain_digests[20 * index..20 * (index + 1)];
                            crypt_piece(&mut block, key, digest, start as u64, offset);
                        }
                    }
                    packet(7, &[&request[..8], &block].concat())
                }
                Err(_) => packet(16, request),
            };
            return Ok(Some(result));
        }
        Ok(None)
    }
}

pub(crate) fn read_u32(data: &[u8]) -> usize {
    u32::from_be_bytes(data.try_into().expect("four-byte wire integer")) as usize
}

fn packet(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(5 + payload.len());
    data.extend(((payload.len() + 1) as u32).to_be_bytes());
    data.push(kind);
    data.extend(payload);
    data
}

fn extension(hello: &Value) -> Result<u8> {
    let id = u8::try_from(hello.field("m")?.num("ut_metadata")?)?;
    ensure!(id != 0, "invalid metadata extension");
    Ok(id)
}

struct Availability {
    count: usize,
    pieces: Option<Vec<bool>>,
}

impl Availability {
    fn observe(&mut self, packet: &[u8]) -> Result<()> {
        match packet {
            [5, bitmap @ ..] => {
                ensure!(
                    bitmap.len() == self.count.div_ceil(8),
                    "invalid piece availability bitmap"
                );
                self.pieces = Some(
                    (0..self.count)
                        .map(|index| bitmap[index / 8] & (0x80 >> (index % 8)) != 0)
                        .collect(),
                );
            }
            [14] => self.pieces = Some(vec![true; self.count]),
            [15] => self.pieces = Some(vec![false; self.count]),
            [4, piece @ ..] if piece.len() == 4 => {
                let index = read_u32(piece);
                ensure!(index < self.count, "invalid piece availability index");
                self.pieces.get_or_insert_with(|| vec![false; self.count])[index] = true;
            }
            _ => {}
        }
        Ok(())
    }
}

fn next_packet(
    session: &mut Session,
    channel: ChannelId,
    prefix: &[u8],
    available: &mut Availability,
) -> Result<Vec<u8>> {
    for _ in 0..128 {
        let data = session.packet(channel)?;
        available.observe(&data)?;
        if data.starts_with(prefix) {
            return Ok(data);
        }
        ensure!(!data.starts_with(&[16]), "peer rejected a piece request");
    }
    bail!("no matching data packet")
}

fn fetch_info(
    session: &mut Session,
    channel: ChannelId,
    available: &mut Availability,
) -> Result<(Value, usize)> {
    let hello = next_packet(session, channel, &[20, 0], available)?;
    let hello = decode(&hello[2..])?;
    let size = hello.field("metadata_size")?.size()?;
    let max = hello.number_or("max_req", 32768)?.clamp(1, 32768) as usize;
    let remote_extension = extension(&hello)?;
    ensure!(
        (1..=MAX_RECORD).contains(&size),
        "metadata size exceeds the wire limit"
    );
    let mut metadata = Vec::with_capacity(size);
    for (index, start) in (0..size).step_by(METADATA_BLOCK).enumerate() {
        let request = encode(&dict([("msg_type", int(0)), ("piece", int(index))]));
        session.send(
            channel,
            &packet(20, &[&[remote_extension], &request[..]].concat()),
        )?;
        let response = next_packet(session, channel, &[20, METADATA_EXTENSION], available)?;
        let mut block = &response[2..];
        let fields = decode_prefix(&mut block)?;
        ensure!(
            fields.num("msg_type")? == 1
                && fields.num("piece")? == index as i64
                && fields.num("total_size")? == size as i64
                && block.len() == METADATA_BLOCK.min(size - start),
            "unexpected metadata block"
        );
        metadata.extend(block);
    }
    let value = decode(&metadata)?;
    Ok((value.get("info").cloned().unwrap_or(value), max))
}

struct VerifiedPieces<'a> {
    key: &'a ShareKey,
    size: usize,
    length: usize,
    hashes: &'a [u8],
    plain: Option<Vec<u8>>,
}

impl<'a> VerifiedPieces<'a> {
    fn new(info: &'a Value, entry: &Value, key: &'a ShareKey) -> Result<Self> {
        let (size, length) = validate_info(info, entry, key)?;
        let plain = key
            .encryption
            .as_ref()
            .map(|key| decrypt_piece_hashes(info, key))
            .transpose()?;
        ensure!(
            plain.is_none() || length % 16 == 0 || size <= length,
            "unaligned encrypted piece length"
        );
        Ok(Self {
            key,
            size,
            length,
            hashes: info.data("pieces")?,
            plain,
        })
    }

    fn digest(&self, index: usize) -> &[u8] {
        let size = self.key.digest_size();
        &self.hashes[index * size..(index + 1) * size]
    }

    fn decrypt(&self, piece: &mut [u8], index: usize, offset: usize) -> Result<()> {
        if let (Some(key), Some(hashes)) = (&self.key.encryption, &self.plain) {
            let hash = &hashes[index * 20..(index + 1) * 20];
            crypt_piece(piece, key, hash, offset as u64, 0);
            ensure!(sha1(&[piece]) == hash, "plaintext piece hash mismatch");
        }
        Ok(())
    }
}

pub(crate) fn download(
    session: &mut Session,
    entry: &Value,
    key: &ShareKey,
    output: impl Write,
) -> Result<Value> {
    download_from(session, entry, key, None, output)?
        .context("the source does not have the complete file")
}

pub(crate) fn download_cached(
    session: &mut Session,
    entry: &Value,
    key: &ShareKey,
    cache: &Pieces,
) -> Result<Option<Value>> {
    download_from(session, entry, key, Some(cache), std::io::sink())
}

fn download_from(
    session: &mut Session,
    entry: &Value,
    key: &ShareKey,
    cache: Option<&Pieces>,
    mut output: impl Write,
) -> Result<Option<Value>> {
    // Python's v2 downloader sends only the fields tied to the signed manifest.
    let plain_encrypted = session.plain_manifest();
    let mut login = login(entry, key, None)?;
    if plain_encrypted {
        if let Some(enc_key) = &key.encryption {
            let wire_path = crate::crypto::read_path(entry.field("main")?.field("path")?)?;
            let plain_path = decrypt_path(&wire_path, enc_key)?;
            login.put("f", bytes(plain_path.join(&b'/')));
        }
    }
    let mut channel = session.open()?;
    let result = (|| {
        session.start_file_login(&mut channel, &[V2, &frame(&login)?].concat())?;
        ensure!(
            decode(&session.packet(channel)?)? == login,
            "v2 login did not verify"
        );
        let hello = encode(&dict([
            (
                "m",
                dict([("ut_metadata", int(METADATA_EXTENSION as usize))]),
            ),
            ("reqq", int(64)),
            ("max_req", int(32768)),
        ]));
        session.send(channel, &packet(20, &[&[0], &hello[..]].concat()))?;
        session.send(channel, &packet(15, &[]))?;
        let count = entry.field("main")?.field("npieces")?.size()?;
        ensure!(
            count <= MAX_RECORD / key.digest_size(),
            "too many pieces in manifest"
        );
        let mut available = Availability {
            count,
            pieces: None,
        };
        let (info, max) = fetch_info(session, channel, &mut available)?;
        let max = session.download_chunk_size(max);
        let checked = VerifiedPieces::new(&info, entry, key)?;
        if let Some(cache) = cache {
            cache.metadata(entry, &info, key)?;
        }
        if available.pieces.is_none() && entry.number_or("have", 0)? < count as i64 {
            for _ in 0..64 {
                available.observe(&session.packet(channel)?)?;
                if available.pieces.is_some() {
                    break;
                }
            }
            ensure!(
                available.pieces.is_some(),
                "partial source did not announce its pieces"
            );
        }
        let mut incomplete = false;
        for (index, start) in (0..checked.size).step_by(checked.length).enumerate() {
            let amount = checked.length.min(checked.size - start);
            let digest = checked.digest(index);
            if let Some(cache) = cache {
                if cache.get(index, amount, digest, key)?.is_some() {
                    continue;
                }
            }
            if available
                .pieces
                .as_ref()
                .is_some_and(|pieces| !pieces[index])
            {
                incomplete = true;
                continue;
            }
            let _claim = if let Some(cache) = cache {
                let Some(claim) = cache.claim(index)? else {
                    incomplete = true;
                    continue;
                };
                if cache.get(index, amount, digest, key)?.is_some() {
                    continue;
                }
                Some(claim)
            } else {
                None
            };
            let plain_digest = if plain_encrypted {
                checked
                    .plain
                    .as_deref()
                    .map(|hashes| &hashes[index * 20..(index + 1) * 20])
            } else {
                None
            };
            let plain_crypt = if plain_encrypted {
                key.encryption.as_ref().zip(plain_digest)
            } else {
                None
            };
            let mut piece = cache
                .map(|cache| cache.prefix(index, amount))
                .transpose()?
                .unwrap_or_default();
            if let Some((enc_key, pd)) = plain_crypt {
                if !piece.is_empty() {
                    crypt_piece(&mut piece, enc_key, pd, start as u64, 0);
                }
            }
            let expected_piece_digest = plain_digest.unwrap_or(digest);
            let resumed = !piece.is_empty();
            receive_blocks(
                session,
                channel,
                index,
                start,
                amount,
                max,
                &mut available,
                cache,
                plain_crypt,
                &mut piece,
            )?;
            if key.hash(&piece) != expected_piece_digest && resumed {
                if let Some(cache) = cache {
                    let _commit = session.download_commit()?;
                    cache.clear_prefix(index)?;
                }
                piece.clear();
                receive_blocks(
                    session,
                    channel,
                    index,
                    start,
                    amount,
                    max,
                    &mut available,
                    cache,
                    plain_crypt,
                    &mut piece,
                )?;
            }
            if key.hash(&piece) != expected_piece_digest {
                if let Some(cache) = cache {
                    let _commit = session.download_commit()?;
                    cache.clear_prefix(index)?;
                }
                bail!("piece hash mismatch");
            }
            if let Some(cache) = cache {
                if let Some((enc_key, pd)) = plain_crypt {
                    crypt_piece(&mut piece, enc_key, pd, start as u64, 0);
                    ensure!(key.hash(&piece) == digest, "piece hash mismatch");
                }
                let _commit = session.download_commit()?;
                cache.put(index, &piece)?;
            } else {
                if !plain_encrypted {
                    checked.decrypt(&mut piece, index, start)?;
                }
                output.write_all(&piece)?;
            }
        }
        if incomplete {
            if let Some(cache) = cache {
                incomplete = false;
                for (index, start) in (0..checked.size).step_by(checked.length).enumerate() {
                    let amount = checked.length.min(checked.size - start);
                    if cache
                        .get(index, amount, checked.digest(index), key)?
                        .is_none()
                    {
                        incomplete = true;
                        break;
                    }
                }
            }
        }
        Ok((!incomplete).then_some(info))
    })();
    let closed = session.close(channel);
    let info = result?;
    // Once all signed pieces have been verified, losing the transport during
    // channel shutdown cannot invalidate the completed download.
    if let Err(error) = closed {
        if !error.is::<std::io::Error>() {
            return Err(error);
        }
    }
    Ok(info)
}

#[allow(clippy::too_many_arguments)]
fn receive_blocks(
    session: &mut Session,
    channel: ChannelId,
    index: usize,
    start: usize,
    amount: usize,
    max: usize,
    available: &mut Availability,
    cache: Option<&Pieces>,
    plain_crypt: Option<(&[u8; 16], &[u8])>,
    piece: &mut Vec<u8>,
) -> Result<()> {
    let initial = piece.len();
    let result = (|| {
        while piece.len() < amount {
            let offset = piece.len();
            let size = max.min(amount - offset);
            let request = [
                (index as u32).to_be_bytes(),
                (offset as u32).to_be_bytes(),
                (size as u32).to_be_bytes(),
            ]
            .concat();
            session.send(channel, &packet(6, &request))?;
            let response = next_packet(session, channel, &[7], available)?;
            ensure!(
                response.len() == 9 + size && response[1..9] == request[..8],
                "unexpected piece block"
            );
            session.wait_download(size)?;
            piece.extend(&response[9..]);
        }
        Ok(())
    })();
    if result.is_err() && piece.len() > initial && piece.len() < amount {
        if let Some(cache) = cache {
            // A network error may preserve a received prefix, but never
            // publish new progress after a successful pause acknowledgement.
            if let Ok(_commit) = session.download_commit() {
                if let Some((enc_key, pd)) = plain_crypt {
                    let mut staged = piece[initial..].to_vec();
                    crypt_piece(&mut staged, enc_key, pd, start as u64, initial);
                    let _ = cache.append(index, initial, &staged);
                } else {
                    let _ = cache.append(index, initial, &piece[initial..]);
                }
            }
        }
    }
    result
}

#[derive(Debug)]
pub(crate) struct CachedPieceLost;

impl std::fmt::Display for CachedPieceLost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("verified piece was lost before file assembly")
    }
}

impl std::error::Error for CachedPieceLost {}

pub(crate) fn assemble(
    cache: &Pieces,
    entry: &Value,
    info: &Value,
    key: &ShareKey,
    mut output: impl Write,
) -> Result<()> {
    let checked = VerifiedPieces::new(info, entry, key)?;
    for (index, start) in (0..checked.size).step_by(checked.length).enumerate() {
        let size = checked.length.min(checked.size - start);
        let mut piece = if let Some(piece) = cache.get(index, size, checked.digest(index), key)? {
            piece
        } else if let Some(_claim) = cache.claim(index)? {
            // A same-version writer could finish after the first read. Recheck
            // with a claim before clearing stale advertised progress.
            match cache.get(index, size, checked.digest(index), key)? {
                Some(piece) => piece,
                None => {
                    cache.clear_prefix(index)?;
                    return Err(CachedPieceLost.into());
                }
            }
        } else {
            return Err(CachedPieceLost.into());
        };
        checked.decrypt(&mut piece, index, start)?;
        output.write_all(&piece)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_info_schema_accepts_historical_metadata_with_or_without_checksums() {
        let key = ShareKey::parse(&format!("B{}", "A".repeat(32))).unwrap();
        let piece = b"verified historical metadata";
        let hashes = key.hash(piece);
        let mut info = dict([
            ("length", int(piece.len())),
            ("piece length", int(piece.len())),
            ("pieces", bytes(&hashes)),
        ]);
        let entry = dict([(
            "main",
            dict([
                ("size", int(piece.len())),
                ("npieces", int(1)),
                ("hash", bytes(key.hash(&hashes))),
            ]),
        )]);
        assert_eq!(
            validate_info(&info, &entry, &key).unwrap(),
            (piece.len(), piece.len())
        );
        info.put("rp", bytes(rolling_checksum(piece)));
        assert_eq!(
            validate_info(&info, &entry, &key).unwrap(),
            (piece.len(), piece.len())
        );
        assert!(!is_plain_info_field(b"extension"));
    }

    #[test]
    fn file_login_matches_python_v2_and_extended_fields() {
        let key = ShareKey::parse(&format!("B{}", "A".repeat(32))).unwrap();
        let entry = dict([
            (
                "main",
                dict([
                    (
                        "path",
                        Value::List(vec![bytes(b"nested"), bytes(b"file.bin")]),
                    ),
                    ("hash", bytes([0x2a; 20])),
                ]),
            ),
            ("sig", bytes([0x5a; 64])),
        ]);
        let mut expected = dict([
            ("f", bytes(b"nested/file.bin")),
            (
                "i",
                bytes(hex::decode("2dc6eec53a12c8bd7fd28f918cc539a7bbee6981").unwrap()),
            ),
            ("sig", bytes([0x5a; 64])),
        ]);
        assert_eq!(login(&entry, &key, None).unwrap(), expected);

        let peer = [0x11; 20];
        expected.put("p", bytes(peer));
        expected.put("s", bytes(&key.share));
        assert_eq!(login(&entry, &key, Some(peer)).unwrap(), expected);
    }
}
