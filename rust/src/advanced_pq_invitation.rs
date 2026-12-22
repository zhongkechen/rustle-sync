// SPDX-License-Identifier: MPL-2.0

//! Decisions for already authenticated ADR 0005 invitation exchanges.

type Applicant = [u8; 32];

pub enum Invitation {
    Unused,
    Pending(Applicant),
    Approved(Applicant),
    Denied(Applicant),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Reserve,
    Pending,
    Approved,
    Denied,
    Approve,
    Deny,
    Reject,
}

/// Decide a fresh authenticated exchange, not a raw request or replay.
///
/// Only the transaction that reserves an unused invitation may return a
/// pending result. Re-read and reclassify if another transaction wins.
/// An authenticated, bound retry may read the decision without consuming
/// another use or disclosing the decision to any other applicant.
pub fn request(
    state: &Invitation,
    verified_applicant: Option<&Applicant>,
    proves_secret: bool,
    expired: bool,
) -> Decision {
    let Some(applicant) = verified_applicant else {
        return Decision::Reject;
    };
    match state {
        Invitation::Unused if proves_secret && !expired => Decision::Reserve,
        Invitation::Pending(bound) if bound == applicant => Decision::Pending,
        Invitation::Approved(bound) if bound == applicant => Decision::Approved,
        Invitation::Denied(bound) if bound == applicant => Decision::Denied,
        _ => Decision::Reject,
    }
}

/// Classify a verified owner decision under the same invitation lock.
///
/// A successful result still requires atomic persistence and consumption.
/// Approve is not authorization to serve files.
pub fn owner_decision(
    state: &Invitation,
    bound_applicant: Option<&Applicant>,
    approve: bool,
    expired: bool,
) -> Decision {
    match state {
        Invitation::Pending(applicant) if bound_applicant == Some(applicant) => {
            match (approve, expired) {
                (true, false) => Decision::Approve,
                (false, _) => Decision::Deny,
                _ => Decision::Reject,
            }
        }
        _ => Decision::Reject,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ApplicantDecision {
    NoDecision,
    Reject,
    CheckApproval,
    StageDenial,
}

/// Classify downstream work, not verify signatures or update state.
/// The caller must match every bound field and verify both signatures on
/// the same canonical statement under the pinned authority keys. This policy
/// is not wired to a daemon and never grants access or consumes a secret.
/// An approval still needs credential, ACL and checkpoint checks.
pub fn classify_applicant_decision(
    state: &Invitation,
    approve: Option<bool>,
    live_request: bool,
    statement_matches: bool,
    ed25519_verified: bool,
    ml_dsa_65_verified: bool,
) -> ApplicantDecision {
    let Some(approve) = approve else {
        return ApplicantDecision::NoDecision;
    };
    if !(matches!(state, Invitation::Pending(_))
        && live_request
        && statement_matches
        && ed25519_verified
        && ml_dsa_65_verified)
    {
        return ApplicantDecision::Reject;
    }
    if approve {
        ApplicantDecision::CheckApproval
    } else {
        ApplicantDecision::StageDenial
    }
}

/// Stage a conditional update; false means re-read and reclassify.
/// The caller verifies both records, the transition, and the immutable
/// share identity under the share lock. The caller also owns the transaction
/// and commit. This is not, by itself, evidence of enrollment.
pub fn stage_verified_record(
    tx: &rusqlite::Transaction<'_>,
    folder: &str,
    expected: &[u8],
    replacement: &[u8],
) -> anyhow::Result<bool> {
    use crate::bencode::{decode, encode, Value, MAX_RECORD};
    use anyhow::ensure;

    fn bounded_depth(value: &Value, depth: usize) -> bool {
        depth <= 32
            && match value {
                Value::Dict(fields) => fields.values().all(|v| bounded_depth(v, depth + 1)),
                Value::List(items) => items.iter().all(|v| bounded_depth(v, depth + 1)),
                _ => true,
            }
    }

    for raw in [expected, replacement] {
        ensure!(raw.len() <= MAX_RECORD, "invalid advanced-pq record");
        let record = decode(raw)?;
        ensure!(
            record.data("protocol")? == b"advanced-pq"
                && record.num("version")? == 1
                && bounded_depth(&record, 0)
                && encode(&record) == raw,
            "invalid advanced-pq record"
        );
    }
    ensure!(
        expected != replacement,
        "invitation update must change the record"
    );
    Ok(tx.execute(
        "UPDATE advanced_shares SET data=? WHERE folder=? AND data=?",
        rusqlite::params![replacement, folder, expected],
    )? == 1)
}

/// Binding fields taken from the locally pinned request, never from an
/// untrusted decision. This draft encoding is not a wire contract.
pub struct EnrollmentBinding<'a> {
    pub suite: &'a [u8],
    pub share_id: &'a [u8],
    pub invitation_id: &'a [u8],
    pub access_ed25519: &'a [u8],
    pub access_ml_dsa_65: &'a [u8],
    pub file_keys: Option<(&'a [u8], &'a [u8])>,
}

/// The caller must validate the suite, invitation, public keys and pending
/// request, then require exact statement equality and both signatures.
/// Matching bytes alone does not authenticate or grant access.
pub fn enrollment_decision_statement(
    binding: &EnrollmentBinding<'_>,
    approve: bool,
) -> anyhow::Result<Vec<u8>> {
    use crate::bencode::{bytes, dict, encode, int};
    anyhow::ensure!(
        (1..=64).contains(&binding.suite.len())
            && binding.share_id.len() == 32
            && (1..=64).contains(&binding.invitation_id.len())
            && binding.access_ed25519.len() == 32
            && binding.access_ml_dsa_65.len() == 1952
            && binding
                .file_keys
                .is_none_or(|(ed, pq)| ed.len() == 32 && pq.len() == 1952),
        "invalid enrollment decision binding"
    );
    let (file_ed, file_pq) = binding.file_keys.unwrap_or((&[], &[]));
    Ok(encode(&dict([
        (
            "domain",
            bytes(b"rustle-sync/advanced-pq/draft/enrollment-decision"),
        ),
        ("protocol", bytes(b"advanced-pq")),
        ("version", int(1)),
        ("suite", bytes(binding.suite)),
        ("share", bytes(binding.share_id)),
        ("invitation", bytes(binding.invitation_id)),
        (
            "decision",
            bytes(if approve {
                &b"approve"[..]
            } else {
                &b"deny"[..]
            }),
        ),
        ("access-ed25519", bytes(binding.access_ed25519)),
        ("access-ml-dsa-65", bytes(binding.access_ml_dsa_65)),
        ("file-ed25519", bytes(file_ed)),
        ("file-ml-dsa-65", bytes(file_pq)),
    ])))
}
