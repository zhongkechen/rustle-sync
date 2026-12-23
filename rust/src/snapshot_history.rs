// SPDX-License-Identifier: MPL-2.0
//! Experimental ADR 0004 ancestry logic, not wired into live sync.
//!
//! Callers must verify the pinned descriptor, both signatures and the
//! inventory before admitting a candidate. Parsing a header is not authentication.

use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

pub type Id = [u8; 32];
const ORIGIN: &[u8] = b"rustle-sync/v5/origin\0";
const SNAPSHOT: &[u8] = b"rustle-sync/v5/snapshot\0";
const MAX_PARENTS: usize = 64;
const MAX_HEADS: usize = 1024;
const PREFIX_LEN: usize = SNAPSHOT.len() + 66;

pub fn origin(share_id: &Id) -> Id {
    let mut hash = Sha256::new();
    hash.update(ORIGIN);
    hash.update(share_id);
    hash.finalize().into()
}

#[derive(Debug, PartialEq, Eq)]
pub struct Header {
    share: Id,
    root: Id,
    parents: Vec<Id>,
}

impl Header {
    pub fn new(share: Id, root: Id, parents: Vec<Id>) -> Result<Self, &'static str> {
        if !(1..=MAX_PARENTS).contains(&parents.len()) {
            return Err("invalid parent count");
        }
        if !parents.windows(2).all(|w| w[0] < w[1]) {
            return Err("parents not strictly increasing");
        }
        if parents.len() > 1 && parents.contains(&origin(&share)) {
            return Err("origin cannot be mixed with snapshot parents");
        }
        Ok(Self {
            share,
            root,
            parents,
        })
    }

    pub fn parse(message: &[u8]) -> Result<Self, &'static str> {
        if !(PREFIX_LEN..=PREFIX_LEN + MAX_PARENTS * 32).contains(&message.len())
            || !message.starts_with(SNAPSHOT)
        {
            return Err("invalid snapshot header");
        }
        let offset = SNAPSHOT.len();
        let count = u16::from_be_bytes(message[offset + 64..PREFIX_LEN].try_into().unwrap());
        if message.len() != PREFIX_LEN + usize::from(count) * 32 {
            return Err("invalid snapshot header length");
        }
        Self::new(
            message[offset..offset + 32].try_into().unwrap(),
            message[offset + 32..offset + 64].try_into().unwrap(),
            message[PREFIX_LEN..]
                .chunks_exact(32)
                .map(|p| p.try_into().unwrap())
                .collect(),
        )
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(PREFIX_LEN + self.parents.len() * 32);
        bytes.extend_from_slice(SNAPSHOT);
        bytes.extend_from_slice(&self.share);
        bytes.extend_from_slice(&self.root);
        bytes.extend_from_slice(&(self.parents.len() as u16).to_be_bytes());
        for parent in &self.parents {
            bytes.extend_from_slice(parent);
        }
        bytes
    }

    pub fn id(&self) -> Id {
        Sha256::digest(self.encode()).into()
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Outcome {
    Resume,
    Replay,
    Advance,
    Conflict,
    Defer,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Decision {
    pub outcome: Outcome,
    pub heads: Vec<Id>,
    pub installable: Option<Id>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanAction {
    Resume,
    Suspend,
    Replace,
    Defer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalCheckpointAction {
    CompareAndSwap,
    RecordConfirmed,
    Reconcile,
    Defer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallPhase {
    Planned,
    Complete,
    Blocked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathAction {
    Unfinished,
    Complete,
    Block,
}

/// Use verified path evidence under the share lock, not timestamps.
///
/// False is not proof of absence. A recorded completed deletion is never
/// retried, including when a local file has since reappeared.
pub fn reconcile_install_path(
    phase: InstallPhase,
    proves_before: bool,
    proves_after: bool,
) -> PathAction {
    match phase {
        InstallPhase::Blocked => PathAction::Block,
        InstallPhase::Complete if proves_after => PathAction::Complete,
        InstallPhase::Complete => PathAction::Block,
        InstallPhase::Planned if proves_after => PathAction::Complete,
        InstallPhase::Planned if proves_before => PathAction::Unfinished,
        InstallPhase::Planned => PathAction::Block,
    }
}

/// Ancestry index for caller-verified ADR 0003 v5 snapshots only.
pub struct History {
    share: Id,
    graph: ParentGraph,
}

impl History {
    pub fn new(share: Id, max_headers: usize) -> Self {
        Self {
            share,
            graph: ParentGraph::new(origin(&share), max_headers),
        }
    }

    pub fn add_verified_header(&mut self, header: Header) -> Result<Option<Id>, &'static str> {
        if header.share != self.share {
            return Err("foreign share");
        }
        self.graph.add_verified(header.id(), header.parents)
    }

    /// Join already authenticated v5 checkpoints, without install authority.
    pub fn reconcile_trusted_heads(
        &self,
        local: &[Id],
        external: &[Id],
        budget: usize,
    ) -> Result<Option<Vec<Id>>, &'static str> {
        self.graph.reconcile_trusted_heads(local, external, budget)
    }

    /// Classify recovery of a durable, not-yet-visible checkpoint intent.
    ///
    /// The caller holds the share lock, validates the persisted intent bound
    /// to this share and its previous heads, and supplies the latest local
    /// heads and a freshly authenticated independent record for this share.
    /// None represents unavailable or unverified external evidence. A result
    /// is only the next step. Complete the conditional external update or
    /// verify the record already has the proposed value, then durably record
    /// confirmation locally before any live changes.
    pub fn plan_external_checkpoint_update(
        &self,
        previous: &[Id],
        proposed: &[Id],
        local: &[Id],
        external: Option<&[Id]>,
        budget: usize,
    ) -> Result<ExternalCheckpointAction, &'static str> {
        self.graph
            .plan_external_checkpoint_update(previous, proposed, local, external, budget)
    }

    pub fn decide(
        &self,
        heads: &[Id],
        candidate: Id,
        budget: usize,
    ) -> Result<Decision, &'static str> {
        self.graph.decide(heads, candidate, budget)
    }
    /// Classify a pending plan using already verified checkpoints. This does
    /// not authorize writes, change a plan on disk, or advance the applied ID.
    pub fn plan_interrupted_install(
        &self,
        pending: Id,
        previous_heads: &[Id],
        current_heads: &[Id],
        budget: usize,
    ) -> Result<PlanAction, &'static str> {
        self.graph
            .plan_interrupted_install(pending, previous_heads, current_heads, budget)
    }
}

/// Format-neutral graph of already verified edges; not an acceptance gate.
/// A format supplies its own verified IDs and origin. An advanced-pq caller
/// additionally needs a signed ACL verifier before using these rules.
struct ParentGraph {
    start: Id,
    parents: HashMap<Id, Vec<Id>>,
    max_headers: usize,
}

impl ParentGraph {
    fn new(start: Id, max_headers: usize) -> Self {
        Self {
            start,
            parents: HashMap::new(),
            max_headers,
        }
    }

    fn add_verified(&mut self, id: Id, parents: Vec<Id>) -> Result<Option<Id>, &'static str> {
        if id == self.start || parents.contains(&id) {
            return Err("cyclic snapshot ancestry");
        }
        if self.parents.contains_key(&id) {
            return Ok(Some(id));
        }
        if self.parents.len() >= self.max_headers
            || parents
                .iter()
                .any(|p| *p != self.start && !self.parents.contains_key(p))
        {
            return Ok(None);
        }
        self.parents.insert(id, parents);
        Ok(Some(id))
    }

    fn plan_interrupted_install(
        &self,
        pending: Id,
        previous_heads: &[Id],
        current_heads: &[Id],
        mut budget: usize,
    ) -> Result<PlanAction, &'static str> {
        self.validate_heads(previous_heads)?;
        self.validate_heads(current_heads)?;
        if !self.parents.contains_key(&pending)
            || previous_heads
                .iter()
                .chain(current_heads)
                .any(|h| *h != self.start && !self.parents.contains_key(h))
        {
            return Ok(PlanAction::Defer);
        }
        if !self.maximal_heads(previous_heads, &mut budget)
            || !self.maximal_heads(current_heads, &mut budget)
        {
            return Ok(PlanAction::Defer);
        }
        if current_heads.len() > 1 {
            return Ok(PlanAction::Suspend);
        }
        let target = current_heads[0];
        if target == self.start {
            return Ok(PlanAction::Defer);
        }
        let mut required: HashSet<Id> = previous_heads.iter().copied().collect();
        required.insert(pending);
        required.remove(&target);
        if !required.is_empty() {
            let Some(ancestors) = self.ancestors(target, &mut budget) else {
                return Ok(PlanAction::Defer);
            };
            if !required.is_subset(&ancestors) {
                return Ok(PlanAction::Defer);
            }
        }
        Ok(if target == pending {
            PlanAction::Resume
        } else {
            PlanAction::Replace
        })
    }

    fn validate_heads(&self, heads: &[Id]) -> Result<(), &'static str> {
        if !(1..=MAX_HEADS).contains(&heads.len())
            || !heads.windows(2).all(|w| w[0] < w[1])
            || (heads.len() > 1 && heads.contains(&self.start))
        {
            return Err("invalid current heads");
        }
        Ok(())
    }

    // A durable checkpoint must be an antichain. Do not normalize corrupt
    // input into a checkpoint that could authorize changes.
    fn maximal_heads(&self, heads: &[Id], budget: &mut usize) -> bool {
        if heads.len() == 1 {
            return true;
        }
        let members: HashSet<Id> = heads.iter().copied().collect();
        for head in heads {
            let Some(older) = self.ancestors(*head, budget) else {
                return false;
            };
            if !members.is_disjoint(&older) {
                return false;
            }
        }
        true
    }

    /// Calculate the maximal union of local heads and an external checkpoint.
    /// The caller must authenticate the external checkpoint and its freshness.
    /// A successful join alone confers no installation authority.
    fn reconcile_trusted_heads(
        &self,
        local: &[Id],
        external: &[Id],
        mut budget: usize,
    ) -> Result<Option<Vec<Id>>, &'static str> {
        self.validate_heads(local)?;
        self.validate_heads(external)?;
        let mut combined: Vec<Id> = local.iter().chain(external).copied().collect();
        combined.sort_unstable();
        combined.dedup();
        if combined
            .iter()
            .any(|id| *id != self.start && !self.parents.contains_key(id))
        {
            return Ok(None);
        }
        if !self.maximal_heads(local, &mut budget) || !self.maximal_heads(external, &mut budget) {
            return Ok(None);
        }
        let mut maximal: HashSet<Id> = combined.iter().copied().collect();
        for id in combined {
            let Some(older) = self.ancestors(id, &mut budget) else {
                return Ok(None);
            };
            for ancestor in older {
                maximal.remove(&ancestor);
            }
        }
        if maximal.len() > MAX_HEADS {
            return Ok(None);
        }
        let mut maximal: Vec<Id> = maximal.into_iter().collect();
        maximal.sort_unstable();
        Ok(Some(maximal))
    }

    fn plan_external_checkpoint_update(
        &self,
        previous: &[Id],
        proposed: &[Id],
        local: &[Id],
        external: Option<&[Id]>,
        budget: usize,
    ) -> Result<ExternalCheckpointAction, &'static str> {
        self.validate_heads(previous)?;
        self.validate_heads(proposed)?;
        self.validate_heads(local)?;
        let Some(external) = external else {
            return Ok(ExternalCheckpointAction::Defer);
        };
        self.validate_heads(external)?;
        if local != proposed || proposed == previous {
            return Ok(ExternalCheckpointAction::Defer);
        }
        // The pending value must preserve every branch in the old checkpoint.
        if self
            .reconcile_trusted_heads(previous, proposed, budget)?
            .as_deref()
            != Some(proposed)
        {
            return Ok(ExternalCheckpointAction::Defer);
        }
        Ok(if external == previous {
            ExternalCheckpointAction::CompareAndSwap
        } else if external == proposed {
            ExternalCheckpointAction::RecordConfirmed
        } else {
            // Reconcile authenticated history rather than blindly retry CAS.
            ExternalCheckpointAction::Reconcile
        })
    }

    fn decide(
        &self,
        heads: &[Id],
        candidate: Id,
        mut budget: usize,
    ) -> Result<Decision, &'static str> {
        self.validate_heads(heads)?;
        let unchanged = |outcome, installable| Decision {
            outcome,
            heads: heads.to_vec(),
            installable,
        };
        if !self.parents.contains_key(&candidate)
            || heads
                .iter()
                .any(|h| *h != self.start && !self.parents.contains_key(h))
        {
            return Ok(unchanged(Outcome::Defer, None));
        }
        if !self.maximal_heads(heads, &mut budget) {
            return Ok(unchanged(Outcome::Defer, None));
        }
        if heads.contains(&candidate) {
            return Ok(unchanged(
                Outcome::Resume,
                (heads.len() == 1).then_some(candidate),
            ));
        }
        let Some(older) = self.ancestors(candidate, &mut budget) else {
            return Ok(unchanged(Outcome::Defer, None));
        };
        let mut concurrent = Vec::new();
        for head in heads {
            if older.contains(head) {
                continue;
            }
            let Some(head_ancestors) = self.ancestors(*head, &mut budget) else {
                return Ok(unchanged(Outcome::Defer, None));
            };
            if head_ancestors.contains(&candidate) {
                return Ok(unchanged(Outcome::Replay, None));
            }
            concurrent.push(*head);
        }
        if concurrent.is_empty() {
            return Ok(Decision {
                outcome: Outcome::Advance,
                heads: vec![candidate],
                installable: Some(candidate),
            });
        }
        if concurrent.len() == MAX_HEADS {
            return Ok(unchanged(Outcome::Defer, None));
        }
        concurrent.push(candidate);
        concurrent.sort_unstable();
        Ok(Decision {
            outcome: Outcome::Conflict,
            heads: concurrent,
            installable: None,
        })
    }

    fn ancestors(&self, start: Id, budget: &mut usize) -> Option<HashSet<Id>> {
        let mut visited = HashSet::new();
        let mut stack = vec![start];
        while let Some(id) = stack.pop() {
            if let Some(parents) = self.parents.get(&id) {
                for parent in parents {
                    *budget = budget.checked_sub(1)?;
                    if visited.insert(*parent) {
                        stack.push(*parent);
                    }
                }
            }
        }
        Some(visited)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn share() -> Id {
        std::array::from_fn(|i| i as u8)
    }

    #[test]
    fn shared_vectors() {
        let vectors: Value =
            serde_json::from_str(include_str!("snapshot_history_vectors.json")).unwrap();
        let start = origin(&share());
        assert_eq!(hex::encode(start), vectors["origin"].as_str().unwrap());
        let mut history = History::new(share(), 10);
        let mut ids = HashMap::from([("G", start)]);
        for row in vectors["headers"].as_array().unwrap() {
            let header = Header::new(
                share(),
                [row[1].as_u64().unwrap() as u8; 32],
                row[2]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|name| ids[name.as_str().unwrap()])
                    .collect(),
            )
            .unwrap();
            assert_eq!(Header::parse(&header.encode()).unwrap(), header);
            let id = history.add_verified_header(header).unwrap().unwrap();
            assert_eq!(hex::encode(id), row[3].as_str().unwrap());
            ids.insert(row[0].as_str().unwrap(), id);
        }
        ids.insert("?", [b'?'; 32]);
        let lookup = |names: &Value| {
            names
                .as_array()
                .unwrap()
                .iter()
                .map(|n| ids[n.as_str().unwrap()])
                .collect::<Vec<_>>()
        };
        for row in vectors["decisions"].as_array().unwrap() {
            let actual = history
                .decide(&lookup(&row[0]), ids[row[1].as_str().unwrap()], 200)
                .unwrap();
            assert_eq!(actual.heads, lookup(&row[2]));
            let name = match actual.outcome {
                Outcome::Resume => "resume",
                Outcome::Replay => "replay",
                Outcome::Advance => "advance",
                Outcome::Conflict => "conflict",
                Outcome::Defer => "defer",
            };
            assert_eq!(name, row[3].as_str().unwrap());
            assert_eq!(actual.installable, row[4].as_str().map(|n| ids[n]));
        }

        assert_eq!(
            history
                .reconcile_trusted_heads(&[ids["B"], ids["C"]], &[ids["M"]], 200)
                .unwrap(),
            None
        );
        assert_eq!(
            history
                .reconcile_trusted_heads(&[ids["M"]], &[ids["B"], ids["C"]], 200)
                .unwrap(),
            None
        );
        let exhausted = history.decide(&[ids["D"], ids["C"]], ids["C"], 0).unwrap();
        assert_eq!(exhausted.outcome, Outcome::Defer);
        assert_eq!(exhausted.installable, None);
        for row in vectors["install_plans"].as_array().unwrap() {
            let result = history
                .plan_interrupted_install(
                    ids[row[0].as_str().unwrap()],
                    &lookup(&row[1]),
                    &lookup(&row[2]),
                    row[3].as_u64().unwrap() as usize,
                )
                .unwrap();
            let name = match result {
                PlanAction::Resume => "resume",
                PlanAction::Suspend => "suspend",
                PlanAction::Replace => "replace",
                PlanAction::Defer => "defer",
            };
            assert_eq!(name, row[4].as_str().unwrap(), "{row}");
        }

        for row in vectors["external_checkpoint_updates"].as_array().unwrap() {
            let external = (!row[4].is_null()).then(|| lookup(&row[4]));
            let action = history
                .plan_external_checkpoint_update(
                    &lookup(&row[1]),
                    &lookup(&row[2]),
                    &lookup(&row[3]),
                    external.as_deref(),
                    row[5].as_u64().unwrap() as usize,
                )
                .unwrap();
            let name = match action {
                ExternalCheckpointAction::CompareAndSwap => "compare-and-swap",
                ExternalCheckpointAction::RecordConfirmed => "record-confirmed",
                ExternalCheckpointAction::Reconcile => "reconcile",
                ExternalCheckpointAction::Defer => "defer",
            };
            assert_eq!(name, row[6].as_str().unwrap(), "{}", row[0]);
        }

        for row in vectors["install_paths"].as_array().unwrap() {
            let phase = match row[1].as_str().unwrap() {
                "planned" => InstallPhase::Planned,
                "complete" => InstallPhase::Complete,
                "blocked" => InstallPhase::Blocked,
                mode => panic!("invalid phase: {mode}"),
            };
            let actual =
                reconcile_install_path(phase, row[2].as_bool().unwrap(), row[3].as_bool().unwrap());
            let name = match actual {
                PathAction::Unfinished => "unfinished",
                PathAction::Complete => "complete",
                PathAction::Block => "block",
            };
            assert_eq!(name, row[4].as_str().unwrap(), "{row}");
        }

        assert_eq!(
            history
                .reconcile_trusted_heads(&[ids["C"]], &[ids["D"]], 100)
                .unwrap(),
            Some(vec![ids["D"], ids["C"]])
        );
        assert_eq!(
            history
                .reconcile_trusted_heads(&[ids["M"]], &[ids["D"]], 100)
                .unwrap(),
            Some(vec![ids["M"]])
        );
        assert_eq!(
            history
                .reconcile_trusted_heads(&[ids["M"]], &[[b'?'; 32]], 100)
                .unwrap(),
            None
        );
        assert_eq!(
            history
                .reconcile_trusted_heads(&[ids["M"]], &[ids["D"]], 1)
                .unwrap(),
            None
        );
    }

    #[test]
    fn v5_header_rejects_other_domains() {
        let mut encoded = Header::new(share(), [1; 32], vec![origin(&share())])
            .unwrap()
            .encode();
        // Mutate only the domain, leaving the otherwise valid v5 shape unchanged.
        encoded[12..14].copy_from_slice(b"pq");
        assert!(Header::parse(&encoded).is_err());
    }

    #[test]
    fn reject_malformed_and_defer_missing_evidence() {
        let mut history = History::new(share(), 1);
        let start = origin(&share());
        let first = Header::new(share(), [1; 32], vec![start]).unwrap();
        let id = first.id();
        let next = || Header::new(share(), [2; 32], vec![id]).unwrap();
        assert_eq!(history.add_verified_header(next()).unwrap(), None);
        assert_eq!(history.add_verified_header(first).unwrap(), Some(id));
        assert_eq!(history.add_verified_header(next()).unwrap(), None);
        assert_eq!(
            history.decide(&[start], id, 0).unwrap().outcome,
            Outcome::Defer
        );
        assert_eq!(
            history.decide(&[start], next().id(), 0).unwrap().outcome,
            Outcome::Defer
        );
        let foreign = [99; 32];
        assert!(
            history
                .add_verified_header(Header::new(foreign, [1; 32], vec![origin(&foreign)]).unwrap())
                .is_err()
        );

        let mut bytes = next().encode();
        bytes.push(0);
        assert!(Header::parse(&bytes).is_err());
        assert!(Header::parse(&bytes[..bytes.len() - 2]).is_err());
        assert!(Header::new(share(), [3; 32], vec![[2; 32], [1; 32]]).is_err());
        assert!(Header::new(share(), [3; 32], vec![[1; 32], [1; 32]]).is_err());
        let mut parents = vec![start, [255; 32]];
        parents.sort_unstable();
        assert!(Header::new(share(), [3; 32], parents).is_err());
    }
}
