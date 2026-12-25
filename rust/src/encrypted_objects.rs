// SPDX-License-Identifier: MPL-2.0

//! Internal v5 object primitives: encryption never assigns publication authority.
#![allow(dead_code)] // Not reachable through a public entry point until snapshot verification lands.

use anyhow::{bail, ensure, Result};
use openssl::{
    md::Md,
    pkey::Id,
    pkey_ctx::PkeyCtx,
    rand::rand_bytes,
    symm::{decrypt_aead, encrypt_aead, Cipher},
};
use sha2::{Digest, Sha256};

pub(crate) const MAX_PIECE: usize = 1 << 20;
pub(crate) const TAG_SIZE: usize = 16;
type Bytes32 = [u8; 32];

#[derive(Copy, Clone)]
pub(crate) enum ObjectKind {
    Metadata,
    Content,
}

impl ObjectKind {
    fn label(self) -> &'static [u8] {
        match self {
            Self::Metadata => b"metadata",
            Self::Content => b"content",
        }
    }
}

fn derive(secret: &Bytes32, share: &Bytes32, label: &[u8]) -> Result<Bytes32> {
    let mut ctx = PkeyCtx::new_id(Id::HKDF)?;
    ctx.derive_init()?;
    ctx.set_hkdf_md(Md::sha384())?;
    ctx.set_hkdf_key(secret)?;
    ctx.set_hkdf_salt(share)?;
    ctx.add_hkdf_info(label)?;
    let mut key = [0; 32];
    ensure!(
        ctx.derive(Some(&mut key))? == key.len(),
        "wrong HKDF output length"
    );
    Ok(key)
}

pub(crate) fn replica_membership(read_secret: &Bytes32, share: &Bytes32) -> Result<Bytes32> {
    derive(read_secret, share, b"rustle-sync/v5/replica")
}

fn object_key(
    secret: &Bytes32,
    share: &Bytes32,
    kind: ObjectKind,
    version: &Bytes32,
) -> Result<Bytes32> {
    let label = [
        b"rustle-sync/v5/object/".as_slice(),
        kind.label(),
        b"\0",
        version,
    ]
    .concat();
    derive(secret, share, &label)
}

fn parameters(
    share: &Bytes32,
    kind: ObjectKind,
    version: &Bytes32,
    index: u64,
    length: usize,
) -> Result<([u8; 12], Vec<u8>)> {
    ensure!(index != u64::MAX, "invalid object piece position");
    ensure!(length <= MAX_PIECE, "invalid object piece length");
    let offset = index.to_be_bytes();
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&offset);
    let aad = [
        b"rustle-sync/v5/piece\0".as_slice(),
        share,
        kind.label(),
        b"\0",
        version,
        &offset,
        &(length as u32).to_be_bytes(),
    ]
    .concat();
    Ok((nonce, aad))
}

/// A fresh immutable version's sequential sealer, deliberately not Clone.
pub(crate) struct ObjectSealer {
    share: Bytes32,
    version: Bytes32,
    kind: ObjectKind,
    key: Bytes32,
    next: u64,
    owner_pid: u32,
}

impl ObjectSealer {
    pub(crate) fn new(read_secret: &Bytes32, share: Bytes32, kind: ObjectKind) -> Result<Self> {
        let mut version = [0; 32];
        rand_bytes(&mut version)?;
        Ok(Self {
            key: object_key(read_secret, &share, kind, &version)?,
            share,
            version,
            kind,
            next: 0,
            owner_pid: std::process::id(),
        })
    }

    pub(crate) fn version(&self) -> &Bytes32 {
        &self.version
    }

    pub(crate) fn seal_next(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            std::process::id() == self.owner_pid,
            "encrypted object sealer belongs to another process"
        );
        let (nonce, aad) = parameters(
            &self.share,
            self.kind,
            &self.version,
            self.next,
            plaintext.len(),
        )?;
        self.next += 1;
        let mut tag = [0; TAG_SIZE];
        let mut out = match encrypt_aead(
            Cipher::aes_256_gcm(),
            &self.key,
            Some(&nonce),
            &aad,
            plaintext,
            &mut tag,
        ) {
            Ok(ciphertext) => ciphertext,
            Err(error) => {
                self.next = u64::MAX;
                return Err(error.into());
            }
        };
        out.extend_from_slice(&tag);
        Ok(out)
    }
}

pub(crate) struct PieceRef<'a> {
    pub(crate) index: u64,
    pub(crate) length: usize,
    pub(crate) digest: &'a Bytes32,
}

/// Check a ciphertext reference obtained from an independently verified inventory.
pub(crate) fn verify_ciphertext(ciphertext: &[u8], reference: &PieceRef<'_>) -> Result<()> {
    ensure!(reference.length <= MAX_PIECE, "invalid object piece length");
    ensure!(
        ciphertext.len() == reference.length + TAG_SIZE,
        "wrong encrypted object length"
    );
    let digest: Bytes32 = Sha256::digest(ciphertext).into();
    ensure!(&digest == reference.digest, "wrong encrypted object digest");
    Ok(())
}

pub(crate) fn open_piece(
    read_secret: &Bytes32,
    share: &Bytes32,
    kind: ObjectKind,
    version: &Bytes32,
    reference: &PieceRef<'_>,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    verify_ciphertext(ciphertext, reference)?;
    let (nonce, aad) = parameters(share, kind, version, reference.index, reference.length)?;
    let key = object_key(read_secret, share, kind, version)?;
    let (data, tag) = ciphertext.split_at(reference.length);
    match decrypt_aead(Cipher::aes_256_gcm(), &key, Some(&nonce), &aad, data, tag) {
        Ok(out) => Ok(out),
        Err(_) => bail!("encrypted object authentication failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Vectors {
        share_id: String,
        read_secret: String,
        replica_membership: String,
        version: String,
        pieces: Vec<Vector>,
    }

    #[derive(Deserialize)]
    struct Vector {
        kind: String,
        index: u64,
        plaintext: String,
        ciphertext: String,
        digest: String,
    }

    fn decode32(s: &str) -> Bytes32 {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    #[test]
    fn shared_piece_vectors() {
        let vectors: Vectors =
            serde_json::from_str(include_str!("encrypted_objects_vectors.json")).unwrap();
        let share = decode32(&vectors.share_id);
        let secret = decode32(&vectors.read_secret);
        let version = decode32(&vectors.version);
        let membership = replica_membership(&secret, &share).unwrap();
        assert_eq!(membership, decode32(&vectors.replica_membership));
        for item in vectors.pieces {
            let (kind, other_kind) = match item.kind.as_str() {
                "metadata" => (ObjectKind::Metadata, ObjectKind::Content),
                "content" => (ObjectKind::Content, ObjectKind::Metadata),
                _ => unreachable!(),
            };
            let plaintext = hex::decode(item.plaintext).unwrap();
            let expected = hex::decode(item.ciphertext).unwrap();
            let digest = decode32(&item.digest);
            let reference = PieceRef {
                length: plaintext.len(),
                index: item.index,
                digest: &digest,
            };
            let mut sealer = ObjectSealer {
                share,
                version,
                kind,
                next: item.index,
                owner_pid: std::process::id(),
                key: object_key(&secret, &share, kind, &version).unwrap(),
            };
            assert_eq!(sealer.seal_next(&plaintext).unwrap(), expected);
            verify_ciphertext(&expected, &reference).unwrap();
            assert_eq!(
                open_piece(&secret, &share, kind, &version, &reference, &expected).unwrap(),
                plaintext
            );
            assert!(
                open_piece(&membership, &share, kind, &version, &reference, &expected).is_err()
            );
            assert!(open_piece(&secret, &[99; 32], kind, &version, &reference, &expected).is_err());
            assert!(
                open_piece(&secret, &share, other_kind, &version, &reference, &expected).is_err()
            );
            assert!(open_piece(&secret, &share, kind, &[99; 32], &reference, &expected).is_err());
            let changed_index = PieceRef {
                index: item.index + 1,
                ..reference
            };
            assert!(
                open_piece(&secret, &share, kind, &version, &changed_index, &expected).is_err()
            );
            let mut tampered = expected.clone();
            *tampered.last_mut().unwrap() ^= 1;
            assert!(verify_ciphertext(&tampered, &reference).is_err());
            assert!(verify_ciphertext(&expected[..expected.len() - 1], &reference).is_err());
            let changed_digest = Sha256::digest(&tampered).into();
            let changed_reference = PieceRef {
                digest: &changed_digest,
                ..reference
            };
            assert!(open_piece(
                &secret,
                &share,
                kind,
                &version,
                &changed_reference,
                &tampered
            )
            .is_err());
        }
    }

    #[test]
    fn sealer_gives_new_versions_and_enforces_piece_bound() {
        let secret = [3; 32];
        let share = [4; 32];
        let mut sealer = ObjectSealer::new(&secret, share, ObjectKind::Content).unwrap();
        let second = ObjectSealer::new(&secret, share, ObjectKind::Content).unwrap();
        assert_ne!(sealer.version(), second.version());
        assert!(sealer.seal_next(&vec![0; MAX_PIECE + 1]).is_err());
        let ciphertext = sealer.seal_next(b"one").unwrap();
        let digest = Sha256::digest(&ciphertext).into();
        let reference = PieceRef {
            index: 0,
            length: 3,
            digest: &digest,
        };
        assert_eq!(
            open_piece(
                &secret,
                &share,
                ObjectKind::Content,
                sealer.version(),
                &reference,
                &ciphertext
            )
            .unwrap(),
            b"one"
        );
        sealer.next = u64::MAX;
        assert!(sealer.seal_next(b"never").is_err());
    }
}
