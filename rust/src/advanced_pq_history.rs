// SPDX-License-Identifier: MPL-2.0

//! Closed write-grant ancestry for authenticated advanced-pq snapshots.

use std::collections::{HashMap, HashSet};

type SnapshotId = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cutoff {
    HistoricalOnly,
    Outside,
    Incomplete,
}

/// Search verified parents of the closing revision's accepted heads.
///
/// The caller must authenticate the closing ACL revision, validate the
/// candidate's original write grant and supply only verified same-share,
/// same-protocol headers. Missing headers must be absent, not empty parents.
/// Even a match supplies historical evidence only, not live write permission.
pub fn closed_grant_cutoff(
    candidate: &SnapshotId,
    signed_heads: &[SnapshotId],
    verified_parents: &HashMap<SnapshotId, Vec<SnapshotId>>,
    max_nodes: usize,
    mut max_edges: usize,
) -> Cutoff {
    if signed_heads.len() > max_nodes {
        return Cutoff::Incomplete;
    }

    let mut pending = Vec::new();
    let mut seen = HashSet::new();
    for &head in signed_heads {
        if seen.insert(head) {
            pending.push(head);
        }
    }
    let mut incomplete = false;
    while let Some(node) = pending.pop() {
        let Some(parents) = verified_parents.get(&node) else {
            incomplete = true;
            continue;
        };
        if &node == candidate {
            return Cutoff::HistoricalOnly;
        }
        let Some(remaining) = max_edges.checked_sub(parents.len()) else {
            return Cutoff::Incomplete;
        };
        max_edges = remaining;
        for &parent in parents {
            if !seen.contains(&parent) {
                if seen.len() == max_nodes {
                    return Cutoff::Incomplete;
                }
                seen.insert(parent);
                pending.push(parent);
            }
        }
    }
    if incomplete {
        Cutoff::Incomplete
    } else {
        Cutoff::Outside
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClosedHeadReview {
    NoConflict,
    PreserveConflict,
    Defer,
}

/// Check every retained local head for the exact newly closed grant.
///
/// Revocation must already be enforced; this never authorizes a write,
/// installation or file serving. Supply authenticated same-share summaries
/// under the share lock, including every retained local head for this grant.
/// Preserve all local edits/checkpoints and pause automatic publication and
/// disputed installation on either conflict or defer. Missing headers do
/// not prove a branch is excluded.
pub fn review_closed_grant_heads(
    local_heads: &[SnapshotId],
    signed_heads: &[SnapshotId],
    verified_parents: &HashMap<SnapshotId, Vec<SnapshotId>>,
    max_nodes: usize,
    mut max_edges: usize,
) -> ClosedHeadReview {
    if local_heads.len() > max_nodes || signed_heads.len() > max_nodes {
        return ClosedHeadReview::Defer;
    }
    let mut remaining: HashSet<_> = local_heads.iter().copied().collect();
    if remaining.is_empty() {
        return ClosedHeadReview::NoConflict;
    }
    let mut pending = Vec::new();
    let mut seen = HashSet::new();
    for &head in signed_heads {
        if seen.insert(head) {
            pending.push(head);
        }
    }
    let mut incomplete = false;
    while let Some(node) = pending.pop() {
        let Some(parents) = verified_parents.get(&node) else {
            incomplete = true;
            continue;
        };
        remaining.remove(&node);
        if remaining.is_empty() {
            return ClosedHeadReview::NoConflict;
        }
        let Some(budget) = max_edges.checked_sub(parents.len()) else {
            return ClosedHeadReview::Defer;
        };
        max_edges = budget;
        for &parent in parents {
            if !seen.contains(&parent) {
                if seen.len() == max_nodes {
                    return ClosedHeadReview::Defer;
                }
                seen.insert(parent);
                pending.push(parent);
            }
        }
    }
    if incomplete {
        ClosedHeadReview::Defer
    } else {
        ClosedHeadReview::PreserveConflict
    }
}

type AclDigest = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclResult {
    Advance,
    Replay,
    NeedHistory,
    Fork,
    Paused,
    Invalid,
}

/// Classify one already authenticated owner revision for this share.
///
/// The tip and retained prefix come from the accepted checkpoint. The caller
/// verifies signatures and membership semantics separately. Advance permits
/// only the next verification/commit step, never effective file access.
pub fn classify_acl_revision(
    epoch: i64,
    digest: &AclDigest,
    previous: Option<&AclDigest>,
    tip: Option<(i64, &AclDigest)>,
    verified_prefix: &HashMap<i64, AclDigest>,
    fork_pending: bool,
) -> AclResult {
    if epoch <= 0 || (epoch == 1) != previous.is_none() || previous == Some(digest) {
        return AclResult::Invalid;
    }
    if fork_pending {
        return AclResult::Paused;
    }
    let Some((tip_epoch, tip_digest)) = tip else {
        return if epoch == 1 {
            AclResult::Advance
        } else {
            AclResult::NeedHistory
        };
    };
    if epoch <= tip_epoch {
        let known = if epoch == tip_epoch {
            Some(tip_digest)
        } else {
            verified_prefix.get(&epoch)
        };
        return match known {
            None => AclResult::NeedHistory,
            Some(known) if known == digest => AclResult::Replay,
            Some(_) => AclResult::Fork,
        };
    }
    if tip_epoch.checked_add(1) == Some(epoch) && previous == Some(tip_digest) {
        AclResult::Advance
    } else {
        AclResult::NeedHistory
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantResult {
    Continuing,
    HistoricalOnly,
    Reject,
    NeedHistory,
}

/// An authenticated revision's authorization summary for one exact grant.
pub struct GrantRevision {
    pub epoch: i64,
    pub digest: AclDigest,
    pub previous: Option<AclDigest>,
    pub active: bool,
    pub new_cutoff: Option<Vec<SnapshotId>>,
}

/// Check continuity of one already authenticated snapshot's exact grant.
///
/// The caller verifies signatures, extracts the exact member/device/file-key/grant
/// binding, and validates grant ID freshness before this check. Supply only the
/// contiguous authenticated range from the cited ACL revision to the accepted tip.
/// Continuing isn't authorization to install or serve a snapshot: ancestry,
/// contents and checkpoint still require verification. This classification
/// neither resolves an ACL fork nor delays revocation.
pub fn classify_write_grant(
    candidate: &SnapshotId,
    cited_revision: (i64, &AclDigest),
    accepted_tip: (i64, &AclDigest),
    revisions: &[GrantRevision],
    verified_parents: &HashMap<SnapshotId, Vec<SnapshotId>>,
    max_revisions: usize,
    max_nodes: usize,
    max_edges: usize,
) -> GrantResult {
    if cited_revision.0 <= 0 || cited_revision.0 > accepted_tip.0 {
        return GrantResult::Reject;
    }
    let count = accepted_tip.0 - cited_revision.0 + 1;
    if usize::try_from(count).ok() != Some(revisions.len()) || revisions.len() > max_revisions {
        return GrantResult::NeedHistory;
    }
    let mut previous_digest = None;
    let mut seen_digests = HashSet::new();
    let mut closing_heads = None;
    for (index, revision) in revisions.iter().enumerate() {
        if revision.epoch != cited_revision.0 + index as i64 {
            return GrantResult::NeedHistory;
        }
        if (revision.epoch == 1) != revision.previous.is_none()
            || revision.previous == Some(revision.digest)
            || !seen_digests.insert(revision.digest)
        {
            return GrantResult::Reject;
        }
        if index == 0 {
            if let Some(previous) = revision.previous {
                seen_digests.insert(previous);
            }
        } else if revision.previous.as_ref() != previous_digest {
            return GrantResult::NeedHistory;
        }
        if index == 0 && (&revision.digest != cited_revision.1 || !revision.active) {
            return GrantResult::Reject;
        }
        if revision.active {
            if closing_heads.is_some() || revision.new_cutoff.is_some() {
                return GrantResult::Reject;
            }
        } else if closing_heads.is_none() {
            let Some(heads) = revision.new_cutoff.as_deref() else {
                return GrantResult::Reject;
            };
            closing_heads = Some(heads);
        } else if revision.new_cutoff.is_some() {
            return GrantResult::Reject;
        }
        previous_digest = Some(&revision.digest);
    }
    if previous_digest != Some(accepted_tip.1) {
        return GrantResult::NeedHistory;
    }
    let Some(heads) = closing_heads else {
        return GrantResult::Continuing;
    };
    match closed_grant_cutoff(candidate, heads, verified_parents, max_nodes, max_edges) {
        Cutoff::HistoricalOnly => GrantResult::HistoricalOnly,
        Cutoff::Outside => GrantResult::Reject,
        Cutoff::Incomplete => GrantResult::NeedHistory,
    }
}
