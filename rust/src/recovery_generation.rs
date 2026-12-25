// SPDX-License-Identifier: MPL-2.0

//! Read the selected offline v5 recovery index without trusting its content.

use crate::encrypted_objects::{open_piece, ObjectKind, PieceRef, MAX_PIECE, TAG_SIZE};
use anyhow::{ensure, Result};
use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::{
    fstat, fsync, linkat, mkdirat, open, openat, renameat, unlinkat, AtFlags, FileType, Mode,
    OFlags,
};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

fn generation(selector: &[u8]) -> Result<&str> {
    ensure!(
        selector.len() == 65
            && selector[64] == b'\n'
            && selector[..64]
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)),
        "Invalid recovery selector"
    );
    Ok(std::str::from_utf8(&selector[..64])?)
}

fn directory_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

fn directory(parent: &OwnedFd, name: &str) -> Result<OwnedFd> {
    Ok(openat(parent, name, directory_flags(), Mode::empty())?)
}

fn regular_file(parent: &OwnedFd, name: &str) -> Result<File> {
    let fd = openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    ensure!(
        FileType::from_raw_mode(fstat(fd.as_fd())?.st_mode) == FileType::RegularFile,
        "Recovery entry is not a regular file"
    );
    Ok(File::from(fd))
}

fn file(parent: &OwnedFd, name: &str, maximum: u64) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    regular_file(parent, name)?
        .take(maximum + 1)
        .read_to_end(&mut output)?;
    ensure!(
        output.len() as u64 <= maximum,
        "Recovery entry exceeds its size limit"
    );
    Ok(output)
}

/// Return opaque index bytes; this does not authenticate or restore a snapshot.
///
/// Read the selector once from a stopped replica. Never inspect other
/// generations when the selected one is missing or invalid.
pub fn selected_index(share_root: &Path, max_index_bytes: u64) -> Result<(String, Vec<u8>)> {
    ensure!(
        max_index_bytes < i64::MAX as u64,
        "Invalid recovery index limit"
    );
    let recovery = recovery_directory(share_root)?;
    let selector = file(&recovery, "CURRENT", 65)?;
    let id = generation(&selector)?;
    let index = file(&directory(&recovery, id)?, "index", max_index_bytes)?;
    Ok((id.to_owned(), index))
}

/// Create and sync empty recovery directories under an existing share root.
/// Caller holds the share lock and has identified a replica. Never follow
/// symlinks, select a generation or modify existing files. Retry safely after
/// interruption; partial directories grant no recovery authority.
pub fn prepare_recovery_layout(share_root: &Path) -> Result<()> {
    let root = open(share_root, directory_flags(), Mode::empty())?;
    let mut parents = vec![root];
    for name in [".sync", "Recovery", "blocks"] {
        let parent = parents.last().expect("share root is present");
        match mkdirat(parent, name, Mode::RUSR | Mode::WUSR | Mode::XUSR) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(error) => return Err(error.into()),
        }
        parents.push(directory(parent, name)?);
    }
    for parent in parents.iter().rev() {
        fsync(parent)?;
    }
    Ok(())
}

fn recovery_directory(share_root: &Path) -> Result<OwnedFd> {
    let root = open(share_root, directory_flags(), Mode::empty())?;
    directory(&directory(&root, ".sync")?, "Recovery")
}

/// Verify a block against a reference authenticated by the caller.
///
/// A local match proves only ciphertext length and digest. It does not
/// authenticate an index, decrypt or install data, or establish that a
/// generation is complete. Future consumers must reverify on use.
pub fn verify_ciphertext_block(share_root: &Path, length: u64, digest: &[u8; 32]) -> Result<()> {
    let recovery = recovery_directory(share_root)?;
    let blocks = directory(&recovery, "blocks")?;
    let mut stream = regular_file(&blocks, &hex::encode(digest))?;
    verify_stream(&mut stream, length, digest)
}

fn verify_stream(stream: &mut File, length: u64, digest: &[u8; 32]) -> Result<()> {
    verify_and_copy(stream, length, digest, &mut std::io::sink())
}

fn verify_and_copy(
    stream: &mut impl Read,
    length: u64,
    digest: &[u8; 32],
    sink: &mut impl Write,
) -> Result<()> {
    ensure!(length <= i64::MAX as u64, "Invalid recovery object length");
    let mut actual = Sha256::new();
    let mut remaining = length;
    let mut buffer = [0; 65_536];
    while remaining != 0 {
        let size = remaining.min(buffer.len() as u64) as usize;
        let count = stream.read(&mut buffer[..size])?;
        ensure!(count != 0, "Recovery block length mismatch");
        actual.update(&buffer[..count]);
        sink.write_all(&buffer[..count])?;
        remaining -= count as u64;
    }
    ensure!(
        stream.read(&mut buffer[..1])? == 0,
        "Recovery block length mismatch"
    );
    let actual: [u8; 32] = actual.finalize().into();
    ensure!(&actual == digest, "Recovery block digest mismatch");
    Ok(())
}

pub struct RecoveryReference {
    pub length: u64,
    pub digest: [u8; 32],
}

/// Stream and publish one authenticated reference without replacing a block.
/// The caller holds the share lock and bounds the source. This does not
/// change CURRENT or establish completeness or freshness.
pub fn stage_ciphertext_block(
    share_root: &Path,
    source: &mut impl Read,
    block: &RecoveryReference,
) -> Result<()> {
    ensure!(
        block.length <= i64::MAX as u64,
        "Invalid recovery object length"
    );
    let recovery = recovery_directory(share_root)?;
    let blocks = directory(&recovery, "blocks")?;
    let target = hex::encode(block.digest);
    stage_immutable_file(&blocks, &target, ".block-", source, block, || Ok(()))
}

fn stage_immutable_file(
    parent: &OwnedFd,
    target: &str,
    prefix: &str,
    source: &mut impl Read,
    block: &RecoveryReference,
    before_publish: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let mut nonce = [0u8; 16];
    openssl::rand::rand_bytes(&mut nonce)?;
    let temporary = format!("{prefix}{}", hex::encode(nonce));
    let fd = openat(
        parent,
        temporary.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?;
    let result = (|| -> Result<()> {
        let mut sink = File::from(fd);
        verify_and_copy(source, block.length, &block.digest, &mut sink)?;
        sink.sync_all()?;
        before_publish()?;
        match linkat(parent, temporary.as_str(), parent, target, AtFlags::empty()) {
            Ok(()) => {}
            Err(rustix::io::Errno::EXIST) => {
                let mut existing = regular_file(parent, target)?;
                verify_stream(&mut existing, block.length, &block.digest)?;
                existing.sync_all()?;
            }
            Err(e) => return Err(e.into()),
        }
        Ok(())
    })();
    let cleanup = unlinkat(parent, temporary.as_str(), AtFlags::empty());
    result?;
    cleanup?;
    fsync(parent)?;
    Ok(())
}

/// Stage caller-authenticated opaque index bytes without selecting them.
/// Hold the share lock. Never repair a selected generation here; selection
/// independently verifies every block. Failures may leave an unselected
/// directory, but never publish an index with unverified contents.
pub fn stage_recovery_index(
    share_root: &Path,
    generation: &[u8; 32],
    expected_current: Option<&[u8; 32]>,
    source: &mut impl Read,
    index: &RecoveryReference,
) -> Result<()> {
    ensure!(
        Some(generation) != expected_current,
        "Invalid recovery staging generation"
    );
    ensure!(
        index.length <= i64::MAX as u64,
        "Invalid recovery object length"
    );
    let root = open(share_root, directory_flags(), Mode::empty())?;
    let metadata = directory(&root, ".sync")?;
    let recovery = directory(&metadata, "Recovery")?;
    require_current(&recovery, expected_current)?;
    let name = hex::encode(generation);
    match mkdirat(
        &recovery,
        name.as_str(),
        Mode::RUSR | Mode::WUSR | Mode::XUSR,
    ) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => (),
        Err(e) => return Err(e.into()),
    }
    let staged = directory(&recovery, &name)?;
    stage_immutable_file(&staged, "index", ".index-", source, index, || {
        require_current(&recovery, expected_current)
    })?;
    fsync(&recovery)?;
    fsync(&metadata)?;
    fsync(&root)?;
    Ok(())
}

fn require_current(recovery: &OwnedFd, expected_current: Option<&[u8; 32]>) -> Result<()> {
    let current = match file(recovery, "CURRENT", 65) {
        Ok(raw) => Some(generation(&raw)?.to_owned()),
        Err(e) if e.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT) => None,
        Err(e) => return Err(e),
    };
    ensure!(
        current == expected_current.map(hex::encode),
        "Recovery selector changed"
    );
    Ok(())
}

fn validate_budget(
    index_length: u64,
    blocks: &[RecoveryReference],
    max_references: u64,
    max_declared_bytes: u64,
) -> Result<()> {
    ensure!(
        max_references <= i64::MAX as u64 && max_declared_bytes <= i64::MAX as u64,
        "Invalid recovery verification budget"
    );
    ensure!(
        u64::try_from(blocks.len())? <= max_references,
        "Invalid or excessive recovery references"
    );
    ensure!(
        index_length <= i64::MAX as u64,
        "Invalid recovery object length"
    );
    let mut remaining = max_declared_bytes
        .checked_sub(index_length)
        .ok_or_else(|| anyhow::anyhow!("Recovery verification byte budget exhausted"))?;
    for block in blocks {
        ensure!(
            block.length <= i64::MAX as u64,
            "Invalid recovery object length"
        );
        remaining = remaining
            .checked_sub(block.length)
            .ok_or_else(|| anyhow::anyhow!("Recovery verification byte budget exhausted"))?;
    }
    Ok(())
}

/// Check that the authenticated index is still selected and its blocks exist.
///
/// The caller has verified the exact index bytes, share, history, signatures
/// and inventory, and extracted the complete reference list.
/// Caller-selected budgets bound the count and declared bytes (index plus
/// each reference, including repetitions) before any disk access.
/// Keep the replica stopped. This is read-only preflight, not installation,
/// freshness or authorization; verify block bytes again when consuming them.
pub fn verify_selected_generation(
    share_root: &Path,
    id: &[u8; 32],
    authenticated_index: &[u8],
    blocks: &[RecoveryReference],
    max_references: u64,
    max_declared_bytes: u64,
) -> Result<()> {
    validate_budget(
        authenticated_index.len().try_into()?,
        blocks,
        max_references,
        max_declared_bytes,
    )?;
    let recovery = recovery_directory(share_root)?;
    require_current(&recovery, Some(id))?;
    let selected = directory(&recovery, &hex::encode(id))?;
    let index_digest = Sha256::digest(authenticated_index).into();
    verify_stream(
        &mut regular_file(&selected, "index")?,
        authenticated_index.len().try_into()?,
        &index_digest,
    )?;
    if !blocks.is_empty() {
        let block_dir = directory(&recovery, "blocks")?;
        for block in blocks {
            verify_stream(
                &mut regular_file(&block_dir, &hex::encode(block.digest))?,
                block.length,
                &block.digest,
            )?;
        }
    }
    require_current(&recovery, Some(id))
}

/// Authenticate the bounded bytes actually consumed, without reopening a block.
/// The caller has authenticated and authorized the selected inventory and
/// verified completeness. No output is installed. Keep the replica stopped;
/// stage eventual installation until every piece and path has been validated.
#[allow(dead_code)]
pub(crate) fn open_selected_piece(
    share_root: &Path,
    id: &[u8; 32],
    read_secret: &[u8; 32],
    share_id: &[u8; 32],
    kind: ObjectKind,
    version: &[u8; 32],
    reference: &PieceRef<'_>,
) -> Result<Vec<u8>> {
    ensure!(reference.length <= MAX_PIECE, "invalid object piece length");
    let recovery = recovery_directory(share_root)?;
    require_current(&recovery, Some(id))?;
    let blocks = directory(&recovery, "blocks")?;
    let ciphertext = file(
        &blocks,
        &hex::encode(reference.digest),
        (reference.length + TAG_SIZE) as u64,
    )?;
    let plaintext = open_piece(read_secret, share_id, kind, version, reference, &ciphertext)?;
    require_current(&recovery, Some(id))?;
    Ok(plaintext)
}

/// Preflight authenticated, decrypted live paths before staging any files.
///
/// Each entry is a byte-component path and whether it denotes a directory.
/// The caller authenticates and decodes the complete inventory first.
/// The budgets are caller-selected component limits, not wire-format limits.
/// This is lexical validation only; filesystem aliases, symlink targets,
/// existing destinations and races still need checks at installation.
#[allow(dead_code)]
pub(crate) fn validate_recovery_paths(
    entries: &[(Vec<Vec<u8>>, bool)],
    max_entries: u64,
    max_path_bytes: u64,
) -> Result<()> {
    ensure!(
        max_entries < 1 << 63 && max_path_bytes < 1 << 63,
        "Invalid recovery path budget"
    );
    ensure!(
        entries.len() as u64 <= max_entries,
        "Recovery path entry budget exhausted"
    );
    let mut remaining = max_path_bytes;
    for (path, _) in entries {
        ensure!(
            (1..=32).contains(&path.len()),
            "Invalid recovery path entry"
        );
        for name in path {
            ensure!(
                name.len() as u64 <= remaining,
                "Recovery path byte budget exhausted"
            );
            remaining -= name.len() as u64;
            ensure!(
                crate::folder::visible_name(name) && !name.eq_ignore_ascii_case(b".sync"),
                "Unsafe recovery path component"
            );
        }
    }
    // A lexical ancestor precedes its first descendant immediately.
    let mut ordered: Vec<_> = entries.iter().collect();
    ordered.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    for adjacent in ordered.windows(2) {
        let (parent, directory) = adjacent[0];
        let (path, _) = adjacent[1];
        ensure!(
            path != parent && (*directory || !path.starts_with(parent)),
            "Conflicting recovery paths"
        );
    }
    Ok(())
}

/// Reconstruct an authenticated content object into anonymous trusted staging.
/// The caller has authenticated the descriptor, exact selected inventory and
/// complete ordered piece list, authorized reading, and supplied a trusted
/// staging directory outside the stopped replica. No paths are parsed and
/// no files are installed. An empty object still needs an authenticated piece.
#[allow(dead_code)]
pub(crate) fn stage_selected_content(
    share_root: &Path,
    staging_directory: &Path,
    id: &[u8; 32],
    authenticated_index: &[u8],
    read_secret: &[u8; 32],
    share_id: &[u8; 32],
    version: &[u8; 32],
    pieces: &[PieceRef<'_>],
    expected_length: u64,
    max_plaintext_bytes: u64,
) -> Result<File> {
    ensure!(
        expected_length <= max_plaintext_bytes
            && max_plaintext_bytes <= i64::MAX as u64
            && !pieces.is_empty(),
        "Invalid recovery content size or piece list"
    );
    let mut remaining = expected_length;
    for (index, piece) in pieces.iter().enumerate() {
        ensure!(
            piece.index == u64::try_from(index)?
                && piece.length <= MAX_PIECE
                && piece.length as u64 <= remaining
                && (piece.length != 0 || (expected_length == 0 && pieces.len() == 1)),
            "Invalid recovery content piece"
        );
        remaining -= piece.length as u64;
    }
    ensure!(remaining == 0, "Recovery content length mismatch");

    let staging_directory = staging_directory.canonicalize()?;
    ensure!(
        !staging_directory.starts_with(share_root.canonicalize()?),
        "Plaintext staging must be outside the replica"
    );
    let recovery = recovery_directory(share_root)?;
    require_current(&recovery, Some(id))?;
    let index_digest = Sha256::digest(authenticated_index).into();
    let verify_index = || -> Result<()> {
        let selected = directory(&recovery, &hex::encode(id))?;
        verify_stream(
            &mut regular_file(&selected, "index")?,
            authenticated_index.len().try_into()?,
            &index_digest,
        )
    };
    verify_index()?;
    let block_dir = directory(&recovery, "blocks")?;
    let read_piece = |piece: &PieceRef<'_>| -> Result<Vec<u8>> {
        require_current(&recovery, Some(id))?;
        let ciphertext = file(
            &block_dir,
            &hex::encode(piece.digest),
            (piece.length + TAG_SIZE) as u64,
        )?;
        let plaintext = open_piece(
            read_secret,
            share_id,
            ObjectKind::Content,
            version,
            piece,
            &ciphertext,
        )?;
        require_current(&recovery, Some(id))?;
        Ok(plaintext)
    };

    // Authenticate before opening any plaintext output, even for an empty file.
    let first = read_piece(&pieces[0])?;
    let mut staged = tempfile::tempfile_in(staging_directory)?;
    staged.write_all(&first)?;
    drop(first);
    for piece in &pieces[1..] {
        staged.write_all(&read_piece(piece)?)?;
    }
    staged.flush()?;
    ensure!(
        staged.stream_position()? == expected_length,
        "Recovery content length mismatch"
    );
    verify_index()?;
    require_current(&recovery, Some(id))?;
    staged.seek(SeekFrom::Start(0))?;
    Ok(staged)
}

fn replace_selector(
    recovery: &OwnedFd,
    temporary: &str,
    expected_current: Option<&[u8; 32]>,
) -> Result<()> {
    // Retain the exclusive lock; detect drift during verification.
    require_current(recovery, expected_current)?;
    renameat(recovery, temporary, recovery, "CURRENT")?;
    Ok(())
}

/// Select a staged generation after verifying and syncing its files.
///
/// The caller holds the exclusive share lock, checked freshness, and
/// authenticated the index and its complete reference list. Validate the same
/// caller-selected count and declared byte budgets as selected verification
/// before opening any path. This
/// function does not authorize a snapshot or modify or prune its objects.
/// If the final sync fails, the rename may already be visible; re-read CURRENT.
pub fn publish_recovery_generation(
    share_root: &Path,
    id: &[u8; 32],
    expected_current: Option<&[u8; 32]>,
    index: &RecoveryReference,
    blocks: &[RecoveryReference],
    max_references: u64,
    max_declared_bytes: u64,
) -> Result<()> {
    validate_budget(index.length, blocks, max_references, max_declared_bytes)?;
    let root = open(share_root, directory_flags(), Mode::empty())?;
    let metadata = directory(&root, ".sync")?;
    let recovery = directory(&metadata, "Recovery")?;
    require_current(&recovery, expected_current)?;

    let id = hex::encode(id);
    let staged = directory(&recovery, &id)?;
    let mut stream = regular_file(&staged, "index")?;
    verify_stream(&mut stream, index.length, &index.digest)?;
    stream.sync_all()?;
    if !blocks.is_empty() {
        let block_dir = directory(&recovery, "blocks")?;
        for block in blocks {
            let mut stream = regular_file(&block_dir, &hex::encode(block.digest))?;
            verify_stream(&mut stream, block.length, &block.digest)?;
            stream.sync_all()?;
        }
        fsync(&block_dir)?;
    }
    fsync(&staged)?;
    fsync(&recovery)?;
    fsync(&metadata)?;
    fsync(&root)?;

    let mut nonce = [0u8; 16];
    openssl::rand::rand_bytes(&mut nonce)?;
    let temporary = format!(".CURRENT-{}", hex::encode(nonce));
    let fd = openat(
        &recovery,
        temporary.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?;
    let result = (|| -> Result<()> {
        let mut pointer = File::from(fd);
        writeln!(pointer, "{id}")?;
        pointer.sync_all()?;
        replace_selector(&recovery, temporary.as_str(), expected_current)?;
        fsync(&recovery)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = unlinkat(&recovery, temporary.as_str(), AtFlags::empty());
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn prepare_empty_layout_preserves_existing_selection_and_refuses_links() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("share");
        fs::create_dir(&root)?;
        prepare_recovery_layout(&root)?;
        let recovery = root.join(".sync/Recovery");
        let blocks = recovery.join("blocks");
        ensure!(blocks.is_dir());
        ensure!(!recovery.join("CURRENT").exists());
        let selector = format!("{}\n", "0".repeat(64));
        fs::write(recovery.join("CURRENT"), &selector)?;
        fs::write(blocks.join("sentinel"), b"x")?;
        prepare_recovery_layout(&root)?;
        assert_eq!(fs::read(recovery.join("CURRENT"))?, selector.as_bytes());
        assert_eq!(fs::read(blocks.join("sentinel"))?, b"x");
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside)?;
        for path in [blocks, recovery, root.join(".sync"), root.clone()] {
            let saved = path.with_extension("saved");
            fs::rename(&path, &saved)?;
            symlink(&outside, &path)?;
            assert!(prepare_recovery_layout(&root).is_err());
            assert_eq!(fs::read_dir(&outside)?.count(), 0);
            fs::remove_file(&path)?;
            fs::rename(saved, path)?;
        }
        Ok(())
    }

    #[test]
    fn selected_piece_authenticates_actual_bytes() -> Result<()> {
        use crate::encrypted_objects::{replica_membership, ObjectSealer};
        let root = tempfile::tempdir()?;
        let recovery = root.path().join(".sync/Recovery");
        let blocks = recovery.join("blocks");
        fs::create_dir_all(&blocks)?;
        let id = [b'g'; 32];
        let current = recovery.join("CURRENT");
        let selector = format!("{}\n", hex::encode(id));
        fs::write(&current, &selector)?;
        let key = [b'k'; 32];
        let share = [b's'; 32];
        let mut sealer = ObjectSealer::new(&key, share, ObjectKind::Content)?;
        let ciphertext = sealer.seal_next(b"fixture")?;
        let digest = Sha256::digest(&ciphertext).into();
        let block = blocks.join(hex::encode(digest));
        fs::write(&block, &ciphertext)?;
        let read = |secret: &[u8; 32], index, length, digest: &[u8; 32]| {
            open_selected_piece(
                root.path(),
                &id,
                secret,
                &share,
                ObjectKind::Content,
                sealer.version(),
                &PieceRef {
                    index,
                    length,
                    digest,
                },
            )
        };
        assert_eq!(read(&key, 0, 7, &digest)?, b"fixture");
        assert!(read(&replica_membership(&key, &share)?, 0, 7, &digest).is_err());
        assert!(read(&key, 1, 7, &digest).is_err());
        assert!(read(&key, 0, 6, &digest).is_err());
        assert!(read(&key, 0, MAX_PIECE + 1, &digest).is_err());
        let mut tamper = ciphertext.clone();
        tamper[0] ^= 1;
        fs::write(&block, &tamper)?;
        assert!(read(&key, 0, 7, &digest).is_err());
        let bad_digest = Sha256::digest(&tamper).into();
        let bad_path = blocks.join(hex::encode(bad_digest));
        fs::write(&bad_path, &tamper)?;
        assert!(read(&key, 0, 7, &bad_digest).is_err());
        fs::write(&block, [&ciphertext[..], b"x"].concat())?;
        assert!(read(&key, 0, 7, &digest).is_err());
        fs::remove_file(&block)?;
        assert!(read(&key, 0, 7, &digest).is_err());
        symlink(&bad_path, &block)?;
        assert!(read(&key, 0, 7, &digest).is_err());
        fs::remove_file(&block)?;
        fs::write(&block, &ciphertext)?;
        fs::write(&current, format!("{}\n", "0".repeat(64)))?;
        assert!(read(&key, 0, 7, &digest).is_err());
        assert_eq!(fs::read(&block)?, ciphertext);
        Ok(())
    }

    #[test]
    fn decrypted_path_preflight_matches_shared_vectors() -> Result<()> {
        #[derive(serde::Deserialize)]
        struct Vector {
            name: String,
            entries: Vec<(Vec<String>, bool)>,
            max_entries: u64,
            max_path_bytes: u64,
            valid: bool,
        }
        let vectors: Vec<Vector> =
            serde_json::from_str(include_str!("recovery_path_vectors.json"))?;
        for vector in vectors {
            let entries: Vec<_> = vector
                .entries
                .into_iter()
                .map(|(path, directory)| {
                    let path = path
                        .iter()
                        .map(hex::decode)
                        .collect::<std::result::Result<Vec<_>, _>>()?;
                    Ok((path, directory))
                })
                .collect::<Result<_>>()?;
            assert_eq!(
                validate_recovery_paths(&entries, vector.max_entries, vector.max_path_bytes)
                    .is_ok(),
                vector.valid,
                "{}",
                vector.name
            );
        }
        Ok(())
    }

    #[test]
    fn stage_selected_content_requires_all_authenticated_pieces() -> Result<()> {
        use crate::encrypted_objects::{replica_membership, ObjectSealer};
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("replica");
        let staging = tmp.path().join("staging");
        let recovery = root.join(".sync/Recovery");
        let blocks = recovery.join("blocks");
        fs::create_dir_all(&blocks)?;
        fs::create_dir(&staging)?;
        let sentinel = staging.join("existing.txt");
        fs::write(&sentinel, b"keep")?;
        let id = [b'g'; 32];
        let current = recovery.join("CURRENT");
        let selector = format!("{}\n", hex::encode(id));
        fs::write(&current, &selector)?;
        let index_path = recovery.join(hex::encode(id)).join("index");
        fs::create_dir_all(index_path.parent().unwrap())?;
        let index_bytes = b"authenticated inventory fixture";
        fs::write(&index_path, index_bytes)?;
        let secret = [b'k'; 32];
        let share = [b's'; 32];
        let mut sealer = ObjectSealer::new(&secret, share, ObjectKind::Content)?;
        let first = vec![b'a'; MAX_PIECE];
        let last = b"last";
        let c1 = sealer.seal_next(&first)?;
        let c2 = sealer.seal_next(last)?;
        let d1: [u8; 32] = Sha256::digest(&c1).into();
        let d2: [u8; 32] = Sha256::digest(&c2).into();
        fs::write(blocks.join(hex::encode(d1)), &c1)?;
        let late = blocks.join(hex::encode(d2));
        fs::write(&late, &c2)?;
        let refs = [
            PieceRef {
                index: 0,
                length: first.len(),
                digest: &d1,
            },
            PieceRef {
                index: 1,
                length: last.len(),
                digest: &d2,
            },
        ];
        let total = (first.len() + last.len()) as u64;
        let stage = |pieces: &[PieceRef<'_>], length, maximum, key: &[u8; 32], out: &Path| {
            stage_selected_content(
                &root,
                out,
                &id,
                index_bytes,
                key,
                &share,
                sealer.version(),
                pieces,
                length,
                maximum,
            )
        };
        let mut restored = stage(&refs, total, total, &secret, &staging)?;
        let mut result = Vec::new();
        restored.read_to_end(&mut result)?;
        assert_eq!(result, [&first[..], last].concat());
        assert_eq!(fs::read_dir(&staging)?.count(), 1);
        assert!(stage(
            &refs,
            total,
            total,
            &replica_membership(&secret, &share)?,
            &staging
        )
        .is_err());
        let reversed = [
            PieceRef {
                index: 1,
                length: last.len(),
                digest: &d2,
            },
            PieceRef {
                index: 0,
                length: first.len(),
                digest: &d1,
            },
        ];
        assert!(stage(&reversed, total, total, &secret, &staging).is_err());
        let reindexed = [
            PieceRef {
                index: 0,
                length: last.len(),
                digest: &d2,
            },
            PieceRef {
                index: 1,
                length: first.len(),
                digest: &d1,
            },
        ];
        assert!(stage(&reindexed, total, total, &secret, &staging).is_err());
        assert!(stage(&refs[..1], total, total, &secret, &staging).is_err());
        assert!(stage(&[], total, total, &secret, &staging).is_err());
        assert!(stage(&refs, total, total - 1, &secret, &staging).is_err());
        assert!(stage(&refs, total + 1, total + 1, &secret, &staging).is_err());
        assert!(stage(&refs, total, total, &secret, &root).is_err());
        fs::remove_file(&late)?;
        assert!(stage(&refs, total, total, &secret, &staging).is_err());
        let mut tampered = c2.clone();
        tampered[0] ^= 1;
        fs::write(&late, tampered)?;
        assert!(stage(&refs, total, total, &secret, &staging).is_err());
        fs::write(&late, &c2)?;
        fs::remove_file(&index_path)?;
        assert!(stage(&refs, total, total, &secret, &staging).is_err());
        fs::write(&index_path, b"changed index")?;
        assert!(stage(&refs, total, total, &secret, &staging).is_err());
        fs::write(&index_path, index_bytes)?;
        fs::write(&current, format!("{}\n", "0".repeat(64)))?;
        assert!(stage(&refs, total, total, &secret, &staging).is_err());
        fs::write(&current, &selector)?;
        let mut empty = ObjectSealer::new(&secret, share, ObjectKind::Content)?;
        let encrypted_empty = empty.seal_next(b"")?;
        let digest: [u8; 32] = Sha256::digest(&encrypted_empty).into();
        fs::write(blocks.join(hex::encode(digest)), encrypted_empty)?;
        let empty_ref = [PieceRef {
            index: 0,
            length: 0,
            digest: &digest,
        }];
        let mut recovered = stage_selected_content(
            &root,
            &staging,
            &id,
            index_bytes,
            &secret,
            &share,
            empty.version(),
            &empty_ref,
            0,
            0,
        )?;
        let mut bytes = Vec::new();
        recovered.read_to_end(&mut bytes)?;
        assert!(bytes.is_empty());
        assert!(stage_selected_content(
            &root,
            &staging,
            &id,
            index_bytes,
            &replica_membership(&secret, &share)?,
            &share,
            empty.version(),
            &empty_ref,
            0,
            0
        )
        .is_err());
        assert_eq!(fs::read_dir(&staging)?.count(), 1);
        assert_eq!(fs::read(&sentinel)?, b"keep");
        assert_eq!(fs::read(&current)?, selector.as_bytes());
        Ok(())
    }

    #[test]
    fn stage_index_keeps_current_and_refuses_replacement() -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let root = tempfile::tempdir()?;
        let recovery = root.path().join(".sync/Recovery");
        let old = [0; 32];
        let new = [1; 32];
        let old_path = recovery.join(hex::encode(old)).join("index");
        fs::create_dir_all(old_path.parent().unwrap())?;
        fs::write(&old_path, b"old")?;
        fs::write(recovery.join("CURRENT"), format!("{}\n", hex::encode(old)))?;
        let target = recovery.join(hex::encode(new)).join("index");
        let payload = b"synthetic authenticated index";
        let reference = RecoveryReference {
            length: payload.len() as u64,
            digest: Sha256::digest(payload).into(),
        };
        let stage = |mut raw: &[u8], expected, generation| {
            stage_recovery_index(root.path(), generation, expected, &mut raw, &reference)
        };
        assert!(stage(payload, None, &new).is_err());
        assert!(!target.parent().unwrap().exists());
        let long = [&payload[..], b"x"].concat();
        let corrupt = [b"x", &payload[1..]].concat();
        for raw in [&payload[..payload.len() - 1], &long, &corrupt] {
            assert!(stage(raw, Some(&old), &new).is_err());
            assert_eq!(fs::read_dir(target.parent().unwrap())?.count(), 0);
        }
        stage(payload, Some(&old), &new)?;
        let inode = fs::metadata(&target)?.ino();
        stage(payload, Some(&old), &new)?;
        assert_eq!(fs::metadata(&target)?.ino(), inode);
        assert_eq!(fs::read(&target)?, payload);
        assert_eq!(
            selected_index(root.path(), 3)?,
            (hex::encode(old), b"old".to_vec())
        );
        fs::write(&target, b"corrupt")?;
        assert!(stage(payload, Some(&old), &new).is_err());
        assert_eq!(fs::read(&target)?, b"corrupt");
        assert!(stage(payload, Some(&old), &old).is_err());
        assert_eq!(fs::read(&old_path)?, b"old");
        fs::remove_file(&target)?;
        symlink(&old_path, &target)?;
        assert!(stage(payload, Some(&old), &new).is_err());
        assert_eq!(fs::read(&old_path)?, b"old");
        assert_eq!(fs::read_dir(target.parent().unwrap())?.count(), 1);
        Ok(())
    }

    #[test]
    fn stage_index_rechecks_selector_after_streaming() -> Result<()> {
        struct ChangedSelector<'a> {
            bytes: &'a [u8],
            selector: std::path::PathBuf,
            competing: String,
        }
        impl Read for ChangedSelector<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                fs::write(&self.selector, &self.competing)?;
                self.bytes.read(buffer)
            }
        }
        let root = tempfile::tempdir()?;
        let recovery = root.path().join(".sync/Recovery");
        let old = [0; 32];
        let new = [1; 32];
        let old_path = recovery.join(hex::encode(old)).join("index");
        fs::create_dir_all(old_path.parent().unwrap())?;
        fs::write(&old_path, b"old")?;
        let current = recovery.join("CURRENT");
        fs::write(&current, format!("{}\n", hex::encode(old)))?;
        let payload = b"synthetic authenticated index";
        let competing = format!("{}\n", hex::encode(new));
        let mut source = ChangedSelector {
            bytes: payload,
            selector: current.clone(),
            competing: competing.clone(),
        };
        let reference = RecoveryReference {
            length: payload.len() as u64,
            digest: Sha256::digest(payload).into(),
        };
        let error = stage_recovery_index(root.path(), &new, Some(&old), &mut source, &reference)
            .unwrap_err();
        assert!(error.to_string().contains("selector changed"));
        assert_eq!(fs::read(&current)?, competing.as_bytes());
        assert_eq!(fs::read_dir(recovery.join(hex::encode(new)))?.count(), 0);
        assert_eq!(fs::read(&old_path)?, b"old");
        Ok(())
    }

    #[test]
    fn stage_ciphertext_without_overwriting_existing_block() -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let root = tempfile::tempdir()?;
        let recovery = root.path().join(".sync/Recovery");
        let blocks = recovery.join("blocks");
        fs::create_dir_all(&blocks)?;
        let selector = format!("{}\n", "a".repeat(64));
        fs::write(recovery.join("CURRENT"), &selector)?;
        let payload = vec![b'x'; 2 * 65_536 + 3];
        let block = RecoveryReference {
            length: payload.len() as u64,
            digest: Sha256::digest(&payload).into(),
        };
        let target = blocks.join(hex::encode(block.digest));
        let stage = |mut data: &[u8]| stage_ciphertext_block(root.path(), &mut data, &block);
        let long = [&payload[..], b"x"].concat();
        let corrupt = [b"y", &payload[1..]].concat();
        for bad in [&payload[..payload.len() - 1], &long, &corrupt] {
            assert!(stage(bad).is_err());
            assert_eq!(fs::read_dir(&blocks)?.count(), 0);
        }
        stage(&payload)?;
        let inode = fs::metadata(&target)?.ino();
        verify_ciphertext_block(root.path(), block.length, &block.digest)?;
        stage(&payload)?;
        assert_eq!(fs::metadata(&target)?.ino(), inode);
        fs::write(&target, b"corrupt")?;
        assert!(stage(&payload).is_err());
        assert_eq!(fs::read(&target)?, b"corrupt");
        assert_eq!(fs::read_dir(&blocks)?.count(), 1);
        assert_eq!(fs::read(recovery.join("CURRENT"))?, selector.as_bytes());
        Ok(())
    }

    #[test]
    fn read_only_selected_generation_no_fallback() -> Result<()> {
        let root = tempfile::tempdir()?;
        let recovery = root.path().join(".sync/Recovery");
        let old = "a".repeat(64);
        let new = "b".repeat(64);
        fs::create_dir_all(recovery.join(&old))?;
        fs::create_dir_all(recovery.join(&new))?;
        fs::write(recovery.join(&old).join("index"), b"old")?;
        fs::write(recovery.join(&new).join("index"), b"new")?;
        let current = recovery.join("CURRENT");
        fs::write(&current, format!("{old}\n"))?;
        assert_eq!(
            selected_index(root.path(), 3)?,
            (old.clone(), b"old".to_vec())
        );
        assert!(selected_index(root.path(), 2).is_err());
        fs::write(&current, format!("{new}\n"))?;
        assert_eq!(
            selected_index(root.path(), 3)?,
            (new.clone(), b"new".to_vec())
        );
        fs::remove_file(recovery.join(&new).join("index"))?;
        assert!(selected_index(root.path(), 3).is_err());
        symlink(
            recovery.join(&old).join("index"),
            recovery.join(&new).join("index"),
        )?;
        assert!(selected_index(root.path(), 3).is_err());
        for bad in [
            new.clone(),
            format!("{}\n", new.to_uppercase()),
            format!("{new}\n\n"),
        ] {
            fs::write(&current, bad)?;
            assert!(selected_index(root.path(), 3).is_err());
        }
        assert_eq!(fs::read(recovery.join(&old).join("index"))?, b"old");
        Ok(())
    }

    #[test]
    fn immutable_block_must_match_authenticated_reference() -> Result<()> {
        let root = tempfile::tempdir()?;
        let blocks = root.path().join(".sync/Recovery/blocks");
        fs::create_dir_all(&blocks)?;
        let payload = vec![b'x'; 2 * 65_536 + 3];
        let length = payload.len() as u64;
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        let target = blocks.join(hex::encode(digest));
        assert!(verify_ciphertext_block(root.path(), length, &digest).is_err());

        fs::write(&target, &payload)?;
        verify_ciphertext_block(root.path(), length, &digest)?;
        assert!(verify_ciphertext_block(root.path(), length + 1, &digest).is_err());
        assert!(verify_ciphertext_block(root.path(), length - 1, &digest).is_err());

        fs::write(&target, vec![b'y'; payload.len()])?;
        assert!(verify_ciphertext_block(root.path(), length, &digest)
            .unwrap_err()
            .to_string()
            .contains("digest mismatch"));
        fs::remove_file(&target)?;
        let unrelated = root.path().join("other");
        fs::write(&unrelated, &payload)?;
        symlink(&unrelated, &target)?;
        assert!(verify_ciphertext_block(root.path(), length, &digest).is_err());
        assert_eq!(fs::read(&unrelated)?, payload);
        Ok(())
    }

    #[test]
    fn final_publication_check_preserves_changed_selector() -> Result<()> {
        let root = tempfile::tempdir()?;
        let recovery = root.path().join(".sync/Recovery");
        fs::create_dir_all(&recovery)?;
        let fd = recovery_directory(root.path())?;
        let old = [0xaa; 32];
        let third = format!("{}\n", "c".repeat(64));
        fs::write(recovery.join("CURRENT"), format!("{}\n", hex::encode(old)))?;
        require_current(&fd, Some(&old))?;
        let staged = ".CURRENT-test";
        fs::write(recovery.join(staged), format!("{}\n", "b".repeat(64)))?;
        fs::write(recovery.join(".competing"), &third)?;
        fs::rename(recovery.join(".competing"), recovery.join("CURRENT"))?;
        assert!(replace_selector(&fd, staged, Some(&old)).is_err());
        assert_eq!(fs::read(recovery.join("CURRENT"))?, third.as_bytes());
        assert!(recovery.join(staged).is_file());
        Ok(())
    }

    #[test]
    fn selected_recovery_generation_matches_shared_disk_contract() -> Result<()> {
        #[derive(serde::Deserialize)]
        struct Generation {
            id: String,
            index: String,
            block: String,
            digest: String,
        }
        let cases: [Generation; 2] =
            serde_json::from_str(include_str!("recovery_generation_vectors.json"))?;
        let [old, new] = &cases;
        let root = tempfile::tempdir()?;
        let recovery = root.path().join(".sync/Recovery");
        let blocks = recovery.join("blocks");
        fs::create_dir_all(&blocks)?;
        for item in &cases {
            let id = hex::decode(&item.id)?.try_into().unwrap();
            let raw = item.index.as_bytes();
            let index = RecoveryReference {
                length: raw.len() as u64,
                digest: Sha256::digest(raw).into(),
            };
            stage_recovery_index(root.path(), &id, None, &mut &raw[..], &index)?;
        }
        let current = recovery.join("CURRENT");
        let publish = |item: &Generation, expected: Option<&Generation>, known_index: &[u8]| {
            let id = hex::decode(&item.id).unwrap().try_into().unwrap();
            let expected_id =
                expected.map(|item| hex::decode(&item.id).unwrap().try_into().unwrap());
            let index = RecoveryReference {
                length: known_index.len() as u64,
                digest: Sha256::digest(known_index).into(),
            };
            let block = RecoveryReference {
                length: item.block.len() as u64,
                digest: hex::decode(&item.digest).unwrap().try_into().unwrap(),
            };
            publish_recovery_generation(
                root.path(),
                &id,
                expected_id.as_ref(),
                &index,
                &[block],
                1,
                64,
            )
        };
        fs::write(blocks.join(&old.digest), &old.block)?;
        publish(old, None, old.index.as_bytes())?;
        let check_selected = |item: &Generation, known_index: &[u8]| {
            let id = hex::decode(&item.id).unwrap().try_into().unwrap();
            let block = RecoveryReference {
                length: item.block.len() as u64,
                digest: hex::decode(&item.digest).unwrap().try_into().unwrap(),
            };
            verify_selected_generation(root.path(), &id, known_index, &[block], 1, 64)
        };
        check_selected(old, old.index.as_bytes())?;
        #[derive(serde::Deserialize)]
        struct Budget {
            count: usize,
            references: u64,
            bytes: u64,
            length: Option<u64>,
            valid: bool,
        }
        let budgets: Vec<Budget> =
            serde_json::from_str(include_str!("recovery_budget_vectors.json"))?;
        for budget in budgets {
            let refs: Vec<_> = (0..budget.count)
                .map(|_| RecoveryReference {
                    length: budget.length.unwrap_or(old.block.len() as u64),
                    digest: hex::decode(&old.digest).unwrap().try_into().unwrap(),
                })
                .collect();
            let id = hex::decode(&old.id)?.try_into().unwrap();
            let missing = root.path().join("missing");
            let path = if budget.valid {
                root.path()
            } else {
                missing.as_path()
            };
            let result = verify_selected_generation(
                path,
                &id,
                old.index.as_bytes(),
                &refs,
                budget.references,
                budget.bytes,
            );
            let reference = RecoveryReference {
                length: old.index.len() as u64,
                digest: Sha256::digest(old.index.as_bytes()).into(),
            };
            let publication = publish_recovery_generation(
                path,
                &id,
                Some(&id),
                &reference,
                &refs,
                budget.references,
                budget.bytes,
            );
            if budget.valid {
                result?;
                publication?;
            } else {
                let error = result.unwrap_err().to_string();
                let publish_error = publication.unwrap_err().to_string();
                assert!(
                    publish_error.contains("budget")
                        || publish_error.contains("excessive")
                        || publish_error.contains("length"),
                    "{publish_error}"
                );
                let candidate = hex::decode(&new.id)?.try_into().unwrap();
                let error = publish_recovery_generation(
                    root.path(),
                    &candidate,
                    Some(&id),
                    &reference,
                    &refs,
                    budget.references,
                    budget.bytes,
                )
                .unwrap_err()
                .to_string();
                assert!(
                    error.contains("budget")
                        || error.contains("excessive")
                        || error.contains("length"),
                    "{error}"
                );
                assert_eq!(fs::read(&current)?, format!("{}\n", old.id).as_bytes());
                assert!(
                    error.contains("budget")
                        || error.contains("excessive")
                        || error.contains("length"),
                    "{error}"
                );
            }
        }
        assert!(check_selected(new, new.index.as_bytes())
            .unwrap_err()
            .to_string()
            .contains("selector changed"));
        assert!(check_selected(old, &vec![b'x'; old.index.len()])
            .unwrap_err()
            .to_string()
            .contains("digest mismatch"));
        assert!(check_selected(old, b"x")
            .unwrap_err()
            .to_string()
            .contains("length mismatch"));
        let old_index = recovery.join(&old.id).join("index");
        let old_path = blocks.join(&old.digest);
        fs::write(&old_index, vec![b'x'; old.index.len()])?;
        assert!(check_selected(old, old.index.as_bytes())
            .unwrap_err()
            .to_string()
            .contains("digest mismatch"));
        fs::write(&old_index, &old.index)?;
        fs::remove_file(&old_path)?;
        assert!(check_selected(old, old.index.as_bytes()).is_err());
        symlink(&old_index, &old_path)?;
        assert!(check_selected(old, old.index.as_bytes()).is_err());
        fs::remove_file(&old_path)?;
        fs::write(&old_path, &old.block)?;
        let verify_selected = || -> Result<String> {
            // Trusted synthetic metadata, not a signed index or a v5 restore.
            let (generation, index) = selected_index(root.path(), 64)?;
            let item = cases.iter().find(|item| item.id == generation).unwrap();
            assert_eq!(index, item.index.as_bytes());
            let digest: [u8; 32] = hex::decode(&item.digest)?.try_into().unwrap();
            verify_ciphertext_block(root.path(), item.block.len() as u64, &digest)?;
            Ok(generation)
        };
        assert!(publish(new, Some(old), new.index.as_bytes()).is_err());
        assert_eq!(verify_selected()?, old.id);
        // A full-length but corrupted staged block must also leave CURRENT alone.
        fs::write(blocks.join(&new.digest), vec![b'X'; new.block.len()])?;
        assert!(publish(new, Some(old), new.index.as_bytes())
            .unwrap_err()
            .to_string()
            .contains("digest mismatch"));
        assert_eq!(verify_selected()?, old.id);
        fs::write(blocks.join(&new.digest), &new.block)?;
        assert!(publish(new, None, new.index.as_bytes())
            .unwrap_err()
            .to_string()
            .contains("selector changed"));
        assert!(publish(new, Some(old), &vec![b'x'; new.index.len()])
            .unwrap_err()
            .to_string()
            .contains("digest mismatch"));
        assert_eq!(verify_selected()?, old.id);
        publish(new, Some(old), new.index.as_bytes())?;
        assert_eq!(verify_selected()?, new.id);
        check_selected(new, new.index.as_bytes())?;
        assert!(check_selected(old, old.index.as_bytes())
            .unwrap_err()
            .to_string()
            .contains("selector changed"));
        assert!(fs::read_dir(&recovery)?.all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".CURRENT-")));
        fs::write(blocks.join(&new.digest), b"HELLO")?;
        assert!(verify_selected()
            .unwrap_err()
            .to_string()
            .contains("digest mismatch"));
        assert!(check_selected(new, new.index.as_bytes())
            .unwrap_err()
            .to_string()
            .contains("digest mismatch"));
        assert_eq!(fs::read(&current)?, format!("{}\n", new.id).into_bytes());
        assert_eq!(fs::read(blocks.join(&old.digest))?, old.block.as_bytes());
        Ok(())
    }
}
