// SPDX-License-Identifier: MPL-2.0
//! Bounded v1 protected-object codec. Not wired into daemon sidecar paths.

use crate::volume_key::{derive, VolumeKey};
use anyhow::{ensure, Context, Result};
use openssl::{
    rand::rand_bytes,
    symm::{decrypt_aead, encrypt_aead, Cipher},
};
use std::io::{Read, Write};

const MAGIC: &[u8; 8] = b"RSLSOF\0\x01";
const CHUNK: usize = 1 << 20;
const HEADER_SIZE: usize = 81;
const MAX_EXTENT: u64 = 1 << 36;
/// Four decoder nodes per part plus the outer list.
pub const MAX_REFERENCE_PARTS: usize = 65_535;

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Purpose {
    Partial = 1,
    Archive = 2,
    DeviceLink = 3,
    Transfer = 4,
}

fn derive_object(key: &VolumeKey, header: &[u8; HEADER_SIZE]) -> Result<[u8; 32]> {
    let label = [b"immutable-object/".as_slice(), header].concat();
    derive(&key.files_key()?, &key.volume_id, &label)
}

fn auth(header: &[u8; HEADER_SIZE], volume_id: &[u8; 16], index: u64) -> ([u8; 12], Vec<u8>) {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&index.to_be_bytes());
    let aad = [volume_id.as_slice(), header, &nonce].concat();
    (nonce, aad)
}

fn write_chunk(
    output: &mut impl Write,
    key: &[u8; 32],
    header: &[u8; HEADER_SIZE],
    volume_id: &[u8; 16],
    index: u64,
    data: &[u8],
) -> Result<()> {
    let (nonce, aad) = auth(header, volume_id, index);
    let mut tag = [0; 16];
    let encrypted = encrypt_aead(
        Cipher::aes_256_gcm(),
        key,
        Some(&nonce),
        &aad,
        data,
        &mut tag,
    )?;
    output.write_all(&encrypted)?;
    output.write_all(&tag)?;
    Ok(())
}

fn read_chunk(
    source: &mut impl Read,
    key: &[u8; 32],
    header: &[u8; HEADER_SIZE],
    volume_id: &[u8; 16],
    index: u64,
    size: usize,
) -> Result<Vec<u8>> {
    let mut ciphertext = vec![0; size];
    let mut tag = [0; 16];
    source.read_exact(&mut ciphertext)?;
    source.read_exact(&mut tag)?;
    let (nonce, aad) = auth(header, volume_id, index);
    decrypt_aead(
        Cipher::aes_256_gcm(),
        key,
        Some(&nonce),
        &aad,
        &ciphertext,
        &tag,
    )
    .context("Protected object authentication failed")
}

/// Write a fresh immutable generation to an uncommitted ciphertext file.
/// Fsync it and publish its reference only on success. Never reopen it to
/// append or overwrite, and never derive the opaque object ID from a path.
pub fn seal(
    mut source: impl Read,
    mut output: impl Write,
    key: &VolumeKey,
    purpose: Purpose,
    object_id: &[u8; 32],
    length: u64,
) -> Result<[u8; 32]> {
    ensure!(length <= MAX_EXTENT, "Invalid protected object extent");
    let mut header = [0; HEADER_SIZE];
    let mut generation = [0; 32];
    rand_bytes(&mut generation)?;
    header[..8].copy_from_slice(MAGIC);
    header[8] = purpose as u8;
    header[9..41].copy_from_slice(object_id);
    header[41..73].copy_from_slice(&generation);
    header[73..].copy_from_slice(&length.to_be_bytes());
    let object_key = derive_object(key, &header)?;
    output.write_all(&header)?;
    write_chunk(&mut output, &object_key, &header, &key.volume_id, 0, &[])?;
    let (mut left, mut i) = (length, 1);
    let mut buf = vec![0; left.min(CHUNK as u64) as usize];
    while left > 0 {
        let size = left.min(CHUNK as u64) as usize;
        let chunk = &mut buf[..size];
        source.read_exact(chunk)?;
        write_chunk(&mut output, &object_key, &header, &key.volume_id, i, chunk)?;
        i += 1;
        left -= size as u64;
    }
    ensure!(
        source.read(&mut [0u8])? == 0,
        "Protected object source exceeds expected extent"
    );
    Ok(generation)
}

/// Verify and decrypt to an uncommitted private temporary file. Expose or
/// install the plaintext only after verification of the entire object. Supply
/// the expected extent from the owning reference, not the file header.
pub fn open_object(
    mut source: impl Read,
    mut output: impl Write,
    key: &VolumeKey,
    purpose: Purpose,
    object_id: &[u8; 32],
    generation: &[u8; 32],
    expected_length: u64,
) -> Result<()> {
    let mut header = [0; HEADER_SIZE];
    source.read_exact(&mut header)?;
    let length = u64::from_be_bytes(header[73..].try_into()?);
    ensure!(
        &header[..8] == MAGIC
            && header[8] == purpose as u8
            && &header[9..41] == object_id
            && &header[41..73] == generation
            && length <= MAX_EXTENT,
        "Invalid protected object header"
    );
    ensure!(
        length == expected_length,
        "Protected object extent differs from its reference"
    );
    let object_key = derive_object(key, &header)?;
    read_chunk(&mut source, &object_key, &header, &key.volume_id, 0, 0)?;
    let (mut left, mut i) = (length, 1);
    while left > 0 {
        let size = left.min(CHUNK as u64) as usize;
        let chunk = read_chunk(&mut source, &object_key, &header, &key.volume_id, i, size)?;
        output.write_all(&chunk)?;
        i += 1;
        left -= size as u64;
    }
    ensure!(
        source.read(&mut [0u8])? == 0,
        "Trailing encrypted object data"
    );
    Ok(())
}

/// Stage an immutable encrypted generation, sync it to disk, and publish
/// its opaque name without replacing another generation. Only then may the
/// caller commit a database reference. An error after publication can leave
/// an unreferenced ciphertext object; it cannot remove a prior generation.
pub fn seal_durable(
    source: impl Read,
    directory: &std::path::Path,
    key: &VolumeKey,
    purpose: Purpose,
    object_id: &[u8; 32],
    length: u64,
) -> Result<[u8; 32]> {
    use rustix::fs::{linkat, mkdirat, open, openat, unlinkat, AtFlags, Mode, OFlags};
    use rustix::io::Errno;
    use std::fs::File;

    // Pin the trusted store before creating anything. The temporary name,
    // directory, immutable link and cleanup all use that descriptor.
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let root = File::from(open(directory, flags, Mode::empty())?);
    let mut suffix = [0u8; 16];
    rand_bytes(&mut suffix)?;
    let name = format!(".sealed-{}", hex::encode(suffix));
    let mut stage = File::from(openat(
        &root,
        name.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )?);
    let result = (|| -> Result<[u8; 32]> {
        let generation = seal(source, &mut stage, key, purpose, object_id, length)?;
        stage.sync_all()?;
        let target = hex::encode(object_id);
        match mkdirat(&root, target.as_str(), Mode::from_bits_truncate(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(error) => return Err(error.into()),
        }
        let parent = File::from(openat(&root, target.as_str(), flags, Mode::empty())?);
        linkat(
            &root,
            name.as_str(),
            &parent,
            hex::encode(generation).as_str(),
            AtFlags::empty(),
        )?;
        parent.sync_all()?;
        Ok(generation)
    })();
    drop(stage);
    let cleanup = unlinkat(&root, name.as_str(), AtFlags::empty());
    let generation = result?;
    cleanup?;
    root.sync_all()?;
    Ok(generation)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectPart {
    pub object_id: [u8; 32],
    pub generation: [u8; 32],
    pub length: u64,
}

/// Encode the ordered v1 object_refs.parts column; this does not open files.
pub fn encode_parts(parts: &[ObjectPart], max_parts: usize) -> Result<Vec<u8>> {
    use crate::bencode::{bytes, encode, Value};
    ensure!(
        !parts.is_empty() && parts.len() <= max_parts.min(MAX_REFERENCE_PARTS),
        "Invalid protected object part count"
    );
    let mut values = Vec::with_capacity(parts.len());
    for part in parts {
        ensure!(
            part.length <= MAX_EXTENT && (part.length != 0 || parts.len() == 1),
            "Invalid protected object reference"
        );
        values.push(Value::List(vec![
            bytes(part.object_id),
            bytes(part.generation),
            Value::Int(part.length as i64),
        ]));
    }
    Ok(encode(&Value::List(values)))
}

/// Validate a bounded reference list before returning any of its records.
pub fn decode_parts(raw: &[u8], max_parts: usize) -> Result<Vec<ObjectPart>> {
    use crate::bencode::decode;
    ensure!(
        max_parts >= 1 && raw.len() <= max_parts.min(MAX_REFERENCE_PARTS) * 90 + 2,
        "Protected object reference list exceeds its limit"
    );
    let parsed = decode(raw)?;
    let values = parsed.list()?;
    ensure!(
        !values.is_empty() && values.len() <= max_parts,
        "Invalid protected object part count"
    );
    let parts = values
        .iter()
        .map(|value| -> Result<_> {
            let [id, generation, length] = value.list()? else {
                anyhow::bail!("Invalid protected object reference");
            };
            Ok(ObjectPart {
                object_id: id.bytes()?.try_into()?,
                generation: generation.bytes()?.try_into()?,
                length: length.int()?.try_into()?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        encode_parts(&parts, max_parts)? == raw,
        "Noncanonical protected object reference list"
    );
    Ok(parts)
}

/// Encode the canonical object_refs.data dictionary.
pub fn encode_reference_record(parts: &[ObjectPart], max_parts: usize) -> Result<Vec<u8>> {
    let body = encode_parts(parts, max_parts)?;
    let mut raw = b"d5:parts".to_vec();
    raw.extend_from_slice(&body);
    raw.push(b'e');
    Ok(raw)
}

/// Decode only the defined fields and preserve the caller's extent budget.
pub fn decode_reference_record(raw: &[u8], max_parts: usize) -> Result<Vec<ObjectPart>> {
    let body = raw
        .strip_prefix(b"d5:parts")
        .and_then(|rest| rest.strip_suffix(b"e"))
        .ok_or_else(|| anyhow::anyhow!("Invalid protected object reference record"))?;
    decode_parts(body, max_parts)
}

fn bounded_parts(record: &[u8], max_parts: usize, max_bytes: u64) -> Result<Vec<ObjectPart>> {
    let parts = decode_reference_record(record, max_parts)?;
    let mut remaining = max_bytes;
    for part in &parts {
        remaining = remaining
            .checked_sub(part.length)
            .context("Protected object total exceeds its limit")?;
    }
    Ok(parts)
}

fn read_referenced(
    objects: &std::path::Path,
    mut output: impl Write,
    key: &VolumeKey,
    purpose: Purpose,
    parts: Vec<ObjectPart>,
) -> Result<()> {
    use rustix::fs::{open, openat, Mode, OFlags};
    let directory_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let leaf_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let root = open(objects, directory_flags, Mode::empty())?;
    for part in parts {
        let parent = openat(
            &root,
            hex::encode(part.object_id),
            directory_flags,
            Mode::empty(),
        )?;
        let source = std::fs::File::from(openat(
            &parent,
            hex::encode(part.generation),
            leaf_flags,
            Mode::empty(),
        )?);
        ensure!(
            source.metadata()?.is_file(),
            "Protected generation is not a regular file"
        );
        open_object(
            source,
            &mut output,
            key,
            purpose,
            &part.object_id,
            &part.generation,
            part.length,
        )?;
    }
    Ok(())
}

/// Authenticate every referenced extent without staging any plaintext.
/// Hold the volume lock and supply an already validated owner reference and
/// object store. This verifies bytes only, not ownership or collection
/// eligibility; it never modifies the object store.
pub fn verify_referenced(
    objects: &std::path::Path,
    key: &VolumeKey,
    purpose: Purpose,
    record: &[u8],
    max_parts: usize,
    max_bytes: u64,
) -> Result<()> {
    let parts = bounded_parts(record, max_parts, max_bytes)?;
    read_referenced(objects, std::io::sink(), key, purpose, parts)
}

/// Return a private, rewound file only after authenticating every extent.
/// Hold the volume lock and pass trusted object-store and destination roots.
/// The temporary plaintext belongs in the destination, never the store.
pub fn stage_referenced(
    objects: &std::path::Path,
    destination_directory: &std::path::Path,
    key: &VolumeKey,
    purpose: Purpose,
    record: &[u8],
    max_parts: usize,
    max_bytes: u64,
) -> Result<std::fs::File> {
    use std::io::{Seek, SeekFrom};
    let parts = bounded_parts(record, max_parts, max_bytes)?;
    let mut output = tempfile::tempfile_in(destination_directory)?;
    read_referenced(objects, &mut output, key, purpose, parts)?;
    output.seek(SeekFrom::Start(0))?;
    Ok(output)
}
