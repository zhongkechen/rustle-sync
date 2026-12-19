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
