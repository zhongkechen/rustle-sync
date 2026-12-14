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
