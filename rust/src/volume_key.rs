// SPDX-License-Identifier: MPL-2.0

//! Experimental ADR 0001 volume-key envelope; not a database encryption backend.

use anyhow::{ensure, Context, Result};
use openssl::md::Md;
use openssl::pkey::Id;
use openssl::pkey_ctx::PkeyCtx;
use openssl::rand::rand_bytes;
use openssl::symm::{decrypt_aead, encrypt_aead, Cipher};
use subtle::ConstantTimeEq;

const MAGIC: &[u8; 8] = b"RSLSVK\x00\x01";
const SUITE: u8 = 1;
const PREFIX_SIZE: usize = 26;
const SLOT_SIZE: usize = 61;
const LABEL: &[u8] = b"rustle-sync/storage-v1/";

pub struct VolumeKey {
    pub volume_id: [u8; 16],
    secret: [u8; 32],
}

pub(crate) fn derive(key: &[u8; 32], volume_id: &[u8; 16], label: &[u8]) -> Result<[u8; 32]> {
    let mut ctx = PkeyCtx::new_id(Id::HKDF)?;
    ctx.derive_init()?;
    ctx.set_hkdf_md(Md::sha384())?;
    ctx.set_hkdf_salt(volume_id)?;
    ctx.set_hkdf_key(key)?;
    // Older OpenSSL releases can replace info instead of appending it.
    let info = [LABEL, label].concat();
    ctx.add_hkdf_info(&info)?;
    let mut out = [0; 32];
    ensure!(
        ctx.derive(Some(&mut out))? == out.len(),
        "invalid HKDF length"
    );
    Ok(out)
}

fn wrap_label(slot: u8) -> [u8; 6] {
    [b'w', b'r', b'a', b'p', b'/', slot]
}

impl VolumeKey {
    pub fn generate() -> Result<Self> {
        let mut volume_id = [0; 16];
        let mut secret = [0; 32];
        rand_bytes(&mut volume_id)?;
        rand_bytes(&mut secret)?;
        Ok(Self { volume_id, secret })
    }

    pub fn database_key(&self) -> Result<[u8; 32]> {
        derive(&self.secret, &self.volume_id, b"database")
    }

    pub fn files_key(&self) -> Result<[u8; 32]> {
        derive(&self.secret, &self.volume_id, b"files")
    }

    /// Produce a new envelope with fresh nonces; never writes it to disk.
    pub fn wrap(&self, primary: &[u8; 32], recovery: Option<&[u8; 32]>) -> Result<Vec<u8>> {
        if let Some(recovery) = recovery {
            ensure!(
                !bool::from(primary.ct_eq(recovery)),
                "Recovery and primary keys must be distinct"
            );
        }
        let count = 1 + u8::from(recovery.is_some());
        let mut encoded = Vec::with_capacity(PREFIX_SIZE + usize::from(count) * SLOT_SIZE);
        encoded.extend_from_slice(MAGIC);
        encoded.extend_from_slice(&[SUITE, count]);
        encoded.extend_from_slice(&self.volume_id);
        for (index, credential) in std::iter::once(primary).chain(recovery).enumerate() {
            let slot = u8::try_from(index + 1)?;
            let mut nonce = [0; 12];
            rand_bytes(&mut nonce)?;
            let mut tag = [0; 16];
            let mut aad = encoded[..PREFIX_SIZE].to_vec();
            aad.push(slot);
            let ciphertext = encrypt_aead(
                Cipher::aes_256_gcm(),
                &derive(credential, &self.volume_id, &wrap_label(slot))?,
                Some(&nonce),
                &aad,
                &self.secret,
                &mut tag,
            )?;
            encoded.push(slot);
            encoded.extend_from_slice(&nonce);
            encoded.extend_from_slice(&ciphertext);
            encoded.extend_from_slice(&tag);
        }
        Ok(encoded)
    }

    pub fn unlock(encoded: &[u8], credential: &[u8; 32], recovery: bool) -> Result<Self> {
        ensure!(
            encoded.len() >= PREFIX_SIZE && &encoded[..8] == MAGIC && encoded[8] == SUITE,
            "Unsupported volume key header"
        );
        let count = usize::from(encoded[9]);
        ensure!(
            matches!(count, 1 | 2) && encoded.len() == PREFIX_SIZE + count * SLOT_SIZE,
            "Invalid volume key header length"
        );
        for index in 0..count {
            ensure!(
                usize::from(encoded[PREFIX_SIZE + index * SLOT_SIZE]) == index + 1,
                "Invalid volume key slot"
            );
        }
        ensure!(
            !recovery || count == 2,
            "Volume key recovery slot is absent"
        );
        let volume_id = encoded[10..PREFIX_SIZE].try_into()?;
        let offset = PREFIX_SIZE + usize::from(recovery) * SLOT_SIZE;
        let slot = encoded[offset];
        let mut aad = encoded[..PREFIX_SIZE].to_vec();
        aad.push(slot);
        let secret = decrypt_aead(
            Cipher::aes_256_gcm(),
            &derive(credential, &volume_id, &wrap_label(slot))?,
            Some(&encoded[offset + 1..offset + 13]),
            &aad,
            &encoded[offset + 13..offset + 45],
            &encoded[offset + 45..offset + SLOT_SIZE],
        )
        .context("Could not authenticate volume key")?
        .as_slice()
        .try_into()?;
        Ok(Self { volume_id, secret })
    }
}
