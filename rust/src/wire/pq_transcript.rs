// SPDX-License-Identifier: MPL-2.0

//! ADR 0002 transcript binding. No network call uses it until a verified
//! TLS provider can enforce external PSK, group, suite and downgrade rules.

use anyhow::{ensure, Result};
use openssl::md::Md;
use openssl::pkey::Id;
use openssl::pkey_ctx::PkeyCtx;
use sha2::{Digest, Sha384};

use super::{GREETING, SRP_DICTIONARY_LIMIT};
use crate::bencode;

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

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EnabledMode {
    Prefer,
    Required,
}

/// Locally verified capabilities, never peer claims. Each flag covers both
/// roles and every route where the startup policy applies.
#[allow(dead_code)]
#[derive(Default)]
pub(super) struct ProviderCapabilities {
    pub(super) configure_hybrid_group: bool,
    pub(super) inspect_negotiated_group: bool,
    pub(super) external_tls13_psk: bool,
    pub(super) enforce_psk_dhe_and_suite: bool,
    pub(super) inspect_external_psk_selection: bool,
    pub(super) enforce_fresh_handshake: bool,
    pub(super) mutual_tls: bool,
    pub(super) fragmented_byte_streams: bool,
}

/// Preflight either enabled mode before opening connections. Prefer can
/// continue legacy before mutual selection, not after provider failure.
/// Only an adapter can establish these capabilities; preflight says nothing
/// about an individual connection's security.
#[allow(dead_code)]
pub(super) fn supports_enabled_mode(
    _mode: EnabledMode,
    provider: Option<&ProviderCapabilities>,
) -> bool {
    provider.is_some_and(|provider| {
        provider.configure_hybrid_group
            && provider.inspect_negotiated_group
            && provider.external_tls13_psk
            && provider.enforce_psk_dhe_and_suite
            && provider.inspect_external_psk_selection
            && provider.enforce_fresh_handshake
            && provider.mutual_tls
            && provider.fragmented_byte_streams
    })
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SrpSelection {
    Legacy,
    Hybrid,
}

fn frame_body(frame: &[u8]) -> Result<&[u8]> {
    ensure!(frame.len() >= 4, "truncated SRP frame header");
    let length = u32::from_be_bytes(frame[..4].try_into()?) as usize;
    ensure!(
        (1..=SRP_DICTIONARY_LIMIT).contains(&length) && frame.len() - 4 == length,
        "invalid SRP frame length"
    );
    Ok(&frame[4..])
}

/// Validate extension placement and mutual opt-in before tunnel admission.
/// Applies only to enabled SRP paths; callers still verify all SRP fields
/// and proofs and close on any error after selection. This does not establish
/// provider capability or apply to new share protocols.
#[allow(dead_code)]
pub(super) fn classify_srp_selection(
    mode: EnabledMode,
    frames: [&[u8]; 4],
) -> Result<SrpSelection> {
    let mut selected = [false; 4];
    for (index, frame) in frames.into_iter().enumerate() {
        let value = bencode::decode_strict_numbers(frame_body(frame)?)?;
        if let Some(value) = value.map()?.get(b"rs_pq".as_slice()) {
            ensure!(index <= 1 && value.int()? == 1, "invalid SRP upgrade field");
            selected[index] = true;
        }
    }
    let [offered, echoed, _, _] = selected;
    ensure!(!echoed || offered, "unsolicited SRP upgrade selection");
    ensure!(
        echoed || mode != EnabledMode::Required,
        "required SRP upgrade not selected"
    );
    Ok(if echoed {
        SrpSelection::Hybrid
    } else {
        SrpSelection::Legacy
    })
}

/// Hash the originally transmitted bytes in protocol order. Do not decode
/// and re-encode a dictionary or synthesize its header from parsed values.
/// Framing checks here do not replace SRP proof or offer verification.
#[allow(dead_code)]
pub(super) fn digest(frames: [&[u8]; 4]) -> Result<[u8; OUTPUT_LEN]> {
    let mut hash = Sha384::new();
    hash.update(GREETING);
    for frame in frames {
        frame_body(frame)?;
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

/// Derive a TLS PSK only for an already authenticated, selected exchange.
/// The caller must verify both SRP proofs and use the local credential purpose.
/// Missing selection or any error is not a legacy retry authorization.
#[allow(dead_code)]
pub(super) fn derive_selected_psk(
    mode: EnabledMode,
    session: &[u8; 40],
    purpose: Purpose,
    frames: [&[u8]; 4],
) -> Result<[u8; OUTPUT_LEN]> {
    ensure!(
        classify_srp_selection(mode, frames)? == SrpSelection::Hybrid,
        "SRP upgrade was not selected"
    );
    derive_psk(session, &digest(frames)?, purpose)
}

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PskSelection {
    External,
    Ticket,
    Certificate,
}

/// Check verified provider evidence before admitting the tunnel. A generic
/// session-reused bit is not proof of the connection's SRP-derived external
/// PSK, since a provider can also set it for a resumed ticket.
#[allow(dead_code)]
pub(super) fn verifies_srp_upgrade(
    version: u16,
    group: u16,
    suite: u16,
    selected: Option<PskSelection>,
    early_data: bool,
) -> bool {
    version == 0x0304
        && group == 0x11ec
        && suite == 0x1302
        && selected == Some(PskSelection::External)
        && !early_data
}

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum NewShareProtocol {
    V5,
    AdvancedPq,
}

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum VerifiedRoute {
    DirectTcp,
    Other,
}

#[allow(dead_code)]
pub(super) struct NegotiatedTransport {
    pub(super) version: u16,
    pub(super) group: u16,
    pub(super) early_data: bool,
    pub(super) resumed: bool,
    pub(super) exporter: bool,
}

/// Check transport prerequisites only, not peer membership or authorization.
///
/// The caller must parse one bounded dedicated opening, verify the route for
/// the registration, disable early data and resumption before negotiation,
/// and obtain evidence from the provider, not from the peer. Reapply on every
/// connection. Process defaults and legacy fallback do not apply.
#[allow(dead_code)]
pub(super) fn meets_new_share_transport_floor(
    pinned: NewShareProtocol,
    opening: Option<NewShareProtocol>,
    route: Option<VerifiedRoute>,
    tls: Option<NegotiatedTransport>,
) -> bool {
    let (Some(route), Some(tls)) = (route, tls) else {
        return false;
    };
    opening == Some(pinned)
        && tls.version == 0x0304 // TLS 1.3
        && tls.group == 0x11ec // X25519MLKEM768
        && !tls.early_data
        && !tls.resumed
        && (pinned != NewShareProtocol::AdvancedPq
            || route == VerifiedRoute::DirectTcp && tls.exporter)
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
    fn classifies_mutual_opt_in_and_rejects_invalid_extension_fields() {
        let vectors = vectors();
        for case in vectors["srp_selection"].as_array().unwrap() {
            let mut frames: [Vec<u8>; 4] =
                std::array::from_fn(|i| bytes(&vectors["transcript"]["frames"][i]));
            for (index, replacement) in case["replacements"].as_object().unwrap() {
                frames[index.parse::<usize>().unwrap()] = bytes(replacement);
            }
            let mode = match case["mode"].as_str().unwrap() {
                "prefer" => EnabledMode::Prefer,
                "required" => EnabledMode::Required,
                _ => panic!("unknown mode"),
            };
            let result =
                classify_srp_selection(mode, std::array::from_fn(|i| frames[i].as_slice()));
            match case["expect"].as_str().unwrap() {
                "reject" => assert!(result.is_err(), "{case}"),
                "legacy" => assert_eq!(result.unwrap(), SrpSelection::Legacy, "{case}"),
                "hybrid" => assert_eq!(result.unwrap(), SrpSelection::Hybrid, "{case}"),
                _ => panic!("unknown expectation"),
            }
        }
    }

    #[test]
    fn selected_psk_binds_exact_valid_exchange() {
        let vectors = vectors();
        let session = bytes(&vectors["session"]).try_into().unwrap();
        let transcript = &vectors["transcript"];
        for case in vectors["srp_selection"].as_array().unwrap() {
            let mut frames: [Vec<u8>; 4] = std::array::from_fn(|i| bytes(&transcript["frames"][i]));
            for (index, replacement) in case["replacements"].as_object().unwrap() {
                frames[index.parse::<usize>().unwrap()] = bytes(replacement);
            }
            let mode = match case["mode"].as_str().unwrap() {
                "prefer" => EnabledMode::Prefer,
                "required" => EnabledMode::Required,
                _ => panic!("unknown mode"),
            };
            for (purpose, label) in [(Purpose::Share, "share"), (Purpose::Invite, "invite")] {
                let result = derive_selected_psk(
                    mode,
                    &session,
                    purpose,
                    std::array::from_fn(|i| frames[i].as_slice()),
                );
                if case["expect"] == "hybrid" {
                    assert_eq!(
                        result.unwrap().as_slice(),
                        bytes(&transcript[label]),
                        "{case}"
                    );
                } else {
                    assert!(result.is_err(), "{case}");
                }
            }
        }
        let frames: [Vec<u8>; 4] = std::array::from_fn(|i| bytes(&transcript["frames"][i]));
        let refs = std::array::from_fn(|i| frames[i].as_slice());
        let original =
            derive_selected_psk(EnabledMode::Required, &session, Purpose::Share, refs).unwrap();
        let normalized =
            crate::bencode::frame(&crate::bencode::decode(&frames[1][4..]).unwrap()).unwrap();
        assert_ne!(
            derive_selected_psk(
                EnabledMode::Required,
                &session,
                Purpose::Share,
                [refs[0], &normalized, refs[2], refs[3]]
            )
            .unwrap(),
            original
        );
        assert_ne!(
            derive_selected_psk(EnabledMode::Required, &session, Purpose::Invite, refs).unwrap(),
            original
        );
    }

    #[test]
    fn requires_the_actual_srp_external_psk_and_negotiated_parameters() {
        type Case = (String, u16, u16, u16, Option<String>, bool, bool);
        let cases: Vec<Case> = serde_json::from_value(vectors()["srp_upgrade"].clone()).unwrap();
        for (name, version, group, suite, selected, early_data, accept) in cases {
            let selected = match selected.as_deref() {
                Some("external") => Some(PskSelection::External),
                Some("ticket") => Some(PskSelection::Ticket),
                Some("certificate") => Some(PskSelection::Certificate),
                None => None,
                _ => panic!("invalid PSK selection"),
            };
            assert_eq!(
                verifies_srp_upgrade(version, group, suite, selected, early_data),
                accept,
                "{name}"
            );
        }
    }

    #[test]
    fn enabled_startup_requires_complete_provider_capabilities() {
        for case in vectors()["provider_preflight"].as_array().unwrap() {
            let value = &case["provider"];
            let provider = (!value.is_null()).then(|| ProviderCapabilities {
                configure_hybrid_group: value["configure_hybrid_group"].as_bool().unwrap_or(false),
                inspect_negotiated_group: value["inspect_negotiated_group"]
                    .as_bool()
                    .unwrap_or(false),
                external_tls13_psk: value["external_tls13_psk"].as_bool().unwrap_or(false),
                enforce_psk_dhe_and_suite: value["enforce_psk_dhe_and_suite"]
                    .as_bool()
                    .unwrap_or(false),
                inspect_external_psk_selection: value["inspect_external_psk_selection"]
                    .as_bool()
                    .unwrap_or(false),
                enforce_fresh_handshake: value["enforce_fresh_handshake"]
                    .as_bool()
                    .unwrap_or(false),
                mutual_tls: value["mutual_tls"].as_bool().unwrap_or(false),
                fragmented_byte_streams: value["fragmented_byte_streams"]
                    .as_bool()
                    .unwrap_or(false),
            });
            for mode in [EnabledMode::Prefer, EnabledMode::Required] {
                assert_eq!(
                    supports_enabled_mode(mode, provider.as_ref()),
                    case["accept"].as_bool().unwrap(),
                    "{}",
                    case["name"]
                );
            }
        }
        assert!(!supports_enabled_mode(
            EnabledMode::Required,
            Some(&ProviderCapabilities::default())
        ));
    }

    #[test]
    fn mandatory_per_share_transport_floor() {
        let vectors = vectors();
        let protocol = |value: &Value| match value.as_str() {
            Some("v5") => Some(NewShareProtocol::V5),
            Some("advanced-pq") => Some(NewShareProtocol::AdvancedPq),
            None if value.is_null() => None,
            _ => panic!("invalid protocol in vector"),
        };
        for case in vectors["new_share_floor"].as_array().unwrap() {
            let route = match case["route"].as_str() {
                Some("direct-tcp") => Some(VerifiedRoute::DirectTcp),
                Some("other-verified") => Some(VerifiedRoute::Other),
                None if case["route"].is_null() => None,
                _ => panic!("invalid route in vector"),
            };
            let tls = &case["tls"];
            let tls = (!tls.is_null()).then(|| NegotiatedTransport {
                version: tls["version"].as_u64().unwrap().try_into().unwrap(),
                group: tls["group"].as_u64().unwrap().try_into().unwrap(),
                early_data: tls["early_data"].as_bool().unwrap(),
                resumed: tls["resumed"].as_bool().unwrap(),
                exporter: tls["exporter"].as_bool().unwrap(),
            });
            assert_eq!(
                meets_new_share_transport_floor(
                    protocol(&case["pinned"]).unwrap(),
                    protocol(&case["opening"]),
                    route,
                    tls,
                ),
                case["accept"].as_bool().unwrap(),
                "{}",
                case["name"],
            );
        }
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
