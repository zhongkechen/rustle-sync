// SPDX-License-Identifier: MPL-2.0

//! Portable F-share recovery generations (ADR 0001).

use std::io::{self, Read};
use std::path::Path;

use anyhow::{ensure, Context, Result};
use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};

use crate::bencode::{bytes, decode, dict, encode, int, Value, MAX_RECORD};
use crate::crypto::{path_value, read_path, sha1, RelativePath, ShareKey};
use crate::folder::{open_share_file, visible_name, OpenDirectory, RootIdentity};
use crate::transfer::validate_info;

use super::ReplicaEntry;

struct Piece {
    length: usize,
    signed: [u8; 20],
}

struct Block {
    piece: Piece,
    digest: [u8; 32],
}

fn bounded_read(directory: &OpenDirectory, name: &[u8], maximum: usize) -> Result<Vec<u8>> {
    let file = directory.open_file(name)?;
    ensure!(
        file.metadata()?.len() <= maximum as u64,
        "portable recovery object exceeds size limit"
    );
    let mut result = Vec::new();
    file.take(maximum as u64 + 1).read_to_end(&mut result)?;
    ensure!(
        result.len() <= maximum,
        "portable recovery object exceeds size limit"
    );
    Ok(result)
}

fn check_entry(
    key: &ShareKey,
    public: &VerifyingKey,
    path: &RelativePath,
    entry: &Value,
    info: Option<&Value>,
) -> Result<Vec<Piece>> {
    ensure!(entry.map()?.len() == 2, "malformed portable recovery entry");
    let main = entry.field("main")?;
    ensure!(
        path.iter().all(|part| visible_name(part))
            && path == &read_path(main.field("path")?)?
            && main.get("epart").is_some(),
        "portable recovery path differs from signed encrypted manifest"
    );
    key.verify(public, entry)?;
    let state = main.num("state")?;
    let kind = main.num("type")?;
    let size: usize = main.number_or("size", 0)?.try_into()?;
    ensure!(
        matches!(state, 1 | 2) && matches!(kind, 1 | 2 | 5) && (kind != 2 || size == 0),
        "unsupported encrypted recovery record"
    );
    if state == 1 && size != 0 {
        let info = info.context("missing signed encrypted metadata")?;
        let (size, length) = validate_info(info, entry, key)?;
        ensure!(length % 16 == 0, "invalid encrypted piece boundaries");
        return info
            .data("pieces")?
            .chunks_exact(20)
            .enumerate()
            .map(|(i, digest)| {
                Ok(Piece {
                    length: length.min(size - i * length),
                    signed: digest.try_into()?,
                })
            })
            .collect();
    }
    ensure!(
        info.is_none(),
        "unexpected piece metadata for empty or deleted recovery entry"
    );
    Ok(Vec::new())
}

pub(crate) fn wire_source(path: &RelativePath, main: &Value) -> Result<RelativePath> {
    if main.num("type")? == 5 {
        // See #451: F-only streams have independent ciphertext storage.
        return Ok(vec![
            b".sync".to_vec(),
            b"EncryptedStreams".to_vec(),
            hex::encode(Sha256::digest(encode(&path_value(path)))).into_bytes(),
        ]);
    }
    Ok(path.clone())
}

fn save_block(directory: &OpenDirectory, data: &[u8]) -> Result<Value> {
    let digest = Sha256::digest(data);
    let name = hex::encode(digest);
    if directory.status(name.as_bytes())?.is_some() {
        ensure!(
            bounded_read(directory, name.as_bytes(), data.len())? == data,
            "existing portable recovery block is damaged"
        );
    } else {
        directory.save(name.as_bytes(), data)?;
    }
    Ok(Value::List(vec![int(data.len()), bytes(digest)]))
}

/// Keep the prior selection if publication fails. Never rely on mutable  live paths.
pub(crate) fn publish<'a>(
    root: &Path,
    key: &ShareKey,
    public: &VerifyingKey,
    expected_identity: RootIdentity,
    records: impl IntoIterator<Item = (&'a RelativePath, &'a Value, Option<&'a Value>)>,
) -> Result<()> {
    ensure!(
        key.kind == b'F' && key.verify_public(public.as_bytes()).is_some(),
        "portable publication requires an F key and its verification key"
    );
    let root_dir = OpenDirectory::root(root)?;
    ensure!(
        root_dir.root_identity()? == expected_identity,
        "F recovery share root changed"
    );
    let sync = root_dir.child(b".sync", true)?;
    let recovery = sync.child(b"Recovery", true)?;
    let block_dir = recovery.child(b"blocks", true)?;
    let mut rows = Vec::new();
    for (path, original, info) in records {
        let entry = dict([
            ("main", original.field("main")?.clone()),
            ("sig", original.field("sig")?.clone()),
        ]);
        let main = entry.field("main")?;
        let live = main.num("state")? == 1;
        let size: usize = main.number_or("size", 0)?.try_into()?;
        let info = if live && size != 0 { info } else { None };
        let pieces = check_entry(key, public, path, &entry, info)?;
        let mut blocks = Vec::new();
        if live && matches!(main.num("type")?, 1 | 5) {
            let mut input = open_share_file(root, &wire_source(path, main)?)?;
            ensure!(
                input.metadata()?.len() == size as u64,
                "replica ciphertext size differs from signed recovery entry"
            );
            for piece in pieces {
                let mut data = vec![0; piece.length];
                input.read_exact(&mut data)?;
                ensure!(
                    sha1(&[&data]) == piece.signed,
                    "replica ciphertext differs from signed piece hashes"
                );
                blocks.push(save_block(&block_dir, &data)?);
            }
            ensure!(
                input.read(&mut [0])? == 0,
                "ciphertext grew during recovery publication"
            );
        }
        let mut row = dict([
            ("path", path_value(path)),
            ("entry", entry),
            ("blocks", Value::List(blocks)),
        ]);
        if let Some(info) = info {
            row.put("info", info.clone());
        }
        rows.push(row);
    }
    ensure!(
        !rows.is_empty(),
        "portable F recovery requires at least one signed record"
    );
    let raw = encode(&dict([
        ("format", bytes(b"F")),
        ("share_id", bytes(&key.share)),
        ("public", bytes(public.as_bytes())),
        ("entries", Value::List(rows)),
    ]));
    ensure!(
        raw.len() <= MAX_RECORD,
        "portable recovery index exceeds size limit"
    );
    decode(&raw)?;
    block_dir.sync_all()?;
    let generation = hex::encode(Sha256::digest(&raw));
    recovery
        .child(generation.as_bytes(), true)?
        .save(b"index", &raw)?;
    recovery.sync_all()?;
    sync.sync_all()?;
    root_dir.sync_all()?;
    ensure!(
        OpenDirectory::root(root)?.root_identity()? == expected_identity,
        "F recovery share root changed"
    );
    recovery.save(b"CURRENT", format!("{generation}\n").as_bytes())?;
    Ok(())
}

fn parse_blocks(row: &Value, pieces: Vec<Piece>) -> Result<Vec<Block>> {
    let refs = row.field("blocks")?.list()?;
    ensure!(
        refs.len() == pieces.len(),
        "recovery blocks differ from signed piece metadata"
    );
    pieces
        .into_iter()
        .zip(refs)
        .map(|(piece, reference)| {
            let pair = reference.list()?;
            ensure!(
                pair.len() == 2 && pair[0].size()? == piece.length,
                "invalid recovery block reference"
            );
            Ok(Block {
                piece,
                digest: pair[1].bytes()?.try_into()?,
            })
        })
        .collect()
}

struct Blocks<'a> {
    directory: &'a OpenDirectory,
    blocks: std::vec::IntoIter<Block>,
    buffer: Vec<u8>,
    offset: usize,
}

impl Read for Blocks<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if self.offset == self.buffer.len() {
            let Some(block) = self.blocks.next() else {
                return Ok(0);
            };
            let data = bounded_read(
                self.directory,
                hex::encode(block.digest).as_bytes(),
                block.piece.length,
            )
            .map_err(|error| io::Error::other(error.to_string()))?;
            if data.len() != block.piece.length
                || Sha256::digest(&data).as_slice() != block.digest
                || sha1(&[&data]) != block.piece.signed
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "portable ciphertext failed verification",
                ));
            }
            self.buffer = data;
            self.offset = 0;
        }
        let amount = output.len().min(self.buffer.len() - self.offset);
        output[..amount].copy_from_slice(&self.buffer[self.offset..self.offset + amount]);
        self.offset += amount;
        Ok(amount)
    }
}

pub(super) fn restore(
    replica: &Path,
    key: &ShareKey,
    explicit_public: Option<VerifyingKey>,
    mut export: impl FnMut(ReplicaEntry, &mut dyn Read) -> Result<()>,
) -> Result<()> {
    let recovery = OpenDirectory::root(replica)?
        .child(b".sync", false)?
        .child(b"Recovery", false)?;
    let selector = bounded_read(&recovery, b"CURRENT", 65)?;
    ensure!(
        selector.len() == 65
            && selector[64] == b'\n'
            && selector[..64]
                .iter()
                .all(|byte| b"0123456789abcdef".contains(byte)),
        "invalid portable recovery CURRENT selector"
    );
    let raw = bounded_read(
        &recovery.child(&selector[..64], false)?,
        b"index",
        MAX_RECORD,
    )?;
    ensure!(
        hex::encode(Sha256::digest(&raw)).as_bytes() == &selector[..64],
        "portable recovery index differs from selected generation"
    );
    let index = decode(&raw)?;
    ensure!(
        encode(&index) == raw,
        "noncanonical portable recovery index"
    );
    ensure!(
        index.map()?.len() == 4
            && index.data("format")? == b"F"
            && index.data("share_id")? == key.share,
        "portable recovery index differs from share identity"
    );
    let public = key
        .verify_public(index.data("public")?)
        .context("invalid portable recovery signing key")?;
    ensure!(
        explicit_public.is_none_or(|expected| expected == public),
        "wrong portable recovery signing key"
    );
    let block_dir = recovery.child(b"blocks", false)?;
    let mut previous: Option<RelativePath> = None;
    let rows = index.field("entries")?.list()?;
    ensure!(
        !rows.is_empty(),
        "portable F recovery requires at least one signed record"
    );
    for row in rows {
        ensure!(
            row.map()?
                .keys()
                .all(|key| matches!(key.as_slice(), b"path" | b"entry" | b"info" | b"blocks")),
            "malformed portable recovery row"
        );
        let path = read_path(row.field("path")?)?;
        ensure!(
            previous.as_ref().is_none_or(|old| old < &path),
            "duplicate or unsorted recovery wire path"
        );
        let signed = row.field("entry")?;
        let info = row.get("info");
        let pieces = check_entry(key, &public, &path, signed, info)?;
        let blocks = parse_blocks(row, pieces)?;
        previous = Some(path.clone());
        let main = signed.field("main")?;
        let logical = key.logical(main)?;
        ensure!(
            logical.num("type")? != 3 || main.number_or("size", 0)? == 0,
            "nonempty encrypted symbolic link"
        );
        if main.num("state")? == 1 {
            let entry = ReplicaEntry {
                wire: path,
                logical,
                info: info.cloned(),
                external: true,
            };
            let mut source = Blocks {
                directory: &block_dir,
                blocks: blocks.into_iter(),
                buffer: Vec::new(),
                offset: 0,
            };
            // Existing offline export reports xattrs skipped (#451), but
            // authenticate their ciphertext pieces too.
            if entry.logical.num("type")? == 5 {
                io::copy(&mut source, &mut io::sink())?;
            }
            export(entry, &mut source)?;
            ensure!(
                source.read(&mut [0])? == 0,
                "unconsumed portable recovery ciphertext"
            );
        }
    }
    Ok(())
}
