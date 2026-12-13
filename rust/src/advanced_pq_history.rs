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
