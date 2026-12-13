// SPDX-License-Identifier: MPL-2.0

//! ADR 0002 transcript binding. No network call uses it until a verified
//! TLS provider can enforce external PSK, group, suite and downgrade rules.

use anyhow::{ensure, Result};
use openssl::md::Md;
use openssl::pkey::Id;
use openssl::pkey_ctx::PkeyCtx;
use sha2::{Digest, Sha384};

use super::{GREETING, SRP_DICTIONARY_LIMIT};

const OUTPUT_LEN: usize = 48;
const LABEL: &[u8] = b"rustle-sync/pq1/tls13/";

#[allow(dead_code)]
#[derive(Clone, Copy)]
pub(super) enum Purpose {
    Share,
    Invite,
}

impl Purpose {
    fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Share => b"share",
            Self::Invite => b"invite",
        }
    }
}

/// Hash the originally transmitted bytes in protocol order. Do not decode
/// and re-encode a dictionary or synthesize its header from parsed values.
/// Framing checks here do not replace SRP proof or offer verification.
#[allow(dead_code)]
pub(super) fn digest(frames: [&[u8]; 4]) -> Result<[u8; OUTPUT_LEN]> {
    let mut hash = Sha384::new();
    hash.update(GREETING);
    for frame in frames {
        ensure!(frame.len() >= 4, "truncated SRP frame header");
        let length = u32::from_be_bytes(frame[..4].try_into()?) as usize;
        ensure!(
            (1..=SRP_DICTIONARY_LIMIT).contains(&length) && frame.len() - 4 == length,
            "invalid SRP frame length"
        );
        hash.update(frame);
    }
    Ok(hash.finalize().into())
}

/// Caller must have verified both SRP proofs and selected the purpose from
/// the local credential, not a peer-supplied claim.
#[allow(dead_code)]
pub(super) fn derive_psk(
    session: &[u8; 40],
    transcript_digest: &[u8; OUTPUT_LEN],
    purpose: Purpose,
) -> Result<[u8; OUTPUT_LEN]> {
    let mut ctx = PkeyCtx::new_id(Id::HKDF)?;
    ctx.derive_init()?;
    ctx.set_hkdf_md(Md::sha384())?;
    ctx.set_hkdf_salt(&[0; OUTPUT_LEN])?;
    ctx.set_hkdf_key(session)?;
    // Pass the full transcript label at once for older OpenSSL providers.
    let info = [LABEL, purpose.as_bytes(), transcript_digest.as_slice()].concat();
    ctx.add_hkdf_info(&info)?;
    let mut output = [0; OUTPUT_LEN];
    ensure!(
        ctx.derive(Some(&mut output))? == OUTPUT_LEN,
        "unexpected HKDF output length"
    );
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("adr0002-vectors.json")).unwrap()
    }

    fn bytes(value: &Value) -> Vec<u8> {
        hex::decode(value.as_str().unwrap()).unwrap()
    }

    #[test]
    fn shared_derivation_and_exact_transcript_vectors() {
        let vectors = vectors();
        let session = bytes(&vectors["session"]).try_into().unwrap();
        let frames: [Vec<u8>; 4] =
            std::array::from_fn(|i| bytes(&vectors["transcript"]["frames"][i]));
        let refs = std::array::from_fn(|i| frames[i].as_slice());
        let exact = digest(refs).unwrap();
        assert_eq!(exact.as_slice(), bytes(&vectors["transcript"]["digest"]));
        let normalized_offer =
            crate::bencode::frame(&crate::bencode::decode(&frames[1][4..]).unwrap()).unwrap();
        assert_ne!(
            digest([refs[0], &normalized_offer, refs[2], refs[3]]).unwrap(),
            exact
        );
        assert_ne!(digest([refs[0], refs[1], refs[3], refs[2]]).unwrap(), exact);

        for name in ["derivation", "transcript"] {
            let vector = &vectors[name];
            let expected_digest = bytes(&vector["digest"]).try_into().unwrap();
            for (purpose, label) in [(Purpose::Share, "share"), (Purpose::Invite, "invite")] {
                assert_eq!(
                    derive_psk(&session, &expected_digest, purpose)
                        .unwrap()
                        .as_slice(),
                    bytes(&vector[label])
                );
            }
        }
    }

    #[test]
    fn rejects_missing_trailing_and_oversized_frame_bytes() {
        let vectors = vectors();
        let good = bytes(&vectors["transcript"]["frames"][0]);
        let mut trailing = good.clone();
        trailing.push(0);
        let mut oversized = vec![0; SRP_DICTIONARY_LIMIT + 5];
        oversized[..4].copy_from_slice(&((SRP_DICTIONARY_LIMIT + 1) as u32).to_be_bytes());
        for malformed in [
            &good[..3],
            &good[..good.len() - 1],
            &[0, 0, 0, 0][..],
            &trailing,
            &oversized,
        ] {
            assert!(digest([&good, malformed, &good, &good]).is_err());
        }
    }

    #[test]
    fn receive_rejects_oversized_handshake_before_body_read() {
        let mut reads = 0;
        let result = super::super::read_message(|bytes| {
            reads += 1;
            assert_eq!(bytes.len(), 4);
            bytes.copy_from_slice(&((SRP_DICTIONARY_LIMIT + 1) as u32).to_be_bytes());
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(reads, 1);
    }
}
