// SPDX-License-Identifier: MPL-2.0

use rustle_sync::advanced_pq_history::{
    classify_acl_revision, closed_grant_cutoff, AclResult, Cutoff,
};
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Deserialize)]
struct Case {
    name: String,
    candidate: u8,
    heads: Vec<u8>,
    parents: HashMap<u8, Vec<u8>>,
    max_nodes: usize,
    max_edges: usize,
    expected: String,
}

fn snapshot(number: u8) -> [u8; 32] {
    let mut id = [0; 32];
    id[31] = number;
    id
}

#[test]
fn shared_decision_vectors() {
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../resources/vectors/adr0005-cutoff.json")).unwrap();
    for case in cases {
        let parents = case
            .parents
            .into_iter()
            .map(|(node, parents)| (snapshot(node), parents.into_iter().map(snapshot).collect()))
            .collect();
        let heads: Vec<_> = case.heads.into_iter().map(snapshot).collect();
        let outcome = closed_grant_cutoff(
            &snapshot(case.candidate),
            &heads,
            &parents,
            case.max_nodes,
            case.max_edges,
        );
        let verdict = match outcome {
            Cutoff::HistoricalOnly => "historical-only",
            Cutoff::Outside => "outside",
            Cutoff::Incomplete => "incomplete",
        };
        assert_eq!(verdict, case.expected, "{}", case.name);
    }
}

#[derive(Deserialize)]
struct AclCase(
    String,
    i64,
    u8,
    Option<u8>,
    Option<(i64, u8)>,
    HashMap<i64, u8>,
    bool,
    String,
);

#[test]
fn shared_acl_revision_vectors() {
    let cases: Vec<AclCase> =
        serde_json::from_str(include_str!("../../resources/vectors/adr0005-acl.json")).unwrap();
    for AclCase(name, epoch, digest, previous, tip, prefix, fork_pending, expected) in cases {
        let previous = previous.map(snapshot);
        let tip = tip.map(|(epoch, digest)| (epoch, snapshot(digest)));
        let prefix = prefix
            .into_iter()
            .map(|(epoch, digest)| (epoch, snapshot(digest)))
            .collect();
        let outcome = classify_acl_revision(
            epoch,
            &snapshot(digest),
            previous.as_ref(),
            tip.as_ref().map(|(epoch, digest)| (*epoch, digest)),
            &prefix,
            fork_pending,
        );
        let verdict = match outcome {
            AclResult::Advance => "advance",
            AclResult::Replay => "replay",
            AclResult::NeedHistory => "need-history",
            AclResult::Fork => "fork",
            AclResult::Paused => "paused",
            AclResult::Invalid => "invalid",
        };
        assert_eq!(verdict, expected, "{name}");
    }
}

#[derive(Deserialize)]
struct InviteCase(
    String,
    String,
    String,
    Option<u8>,
    Option<u8>,
    bool,
    bool,
    String,
);

#[test]
fn shared_invitation_vectors() {
    use rustle_sync::advanced_pq_invitation::{owner_decision, request, Decision, Invitation};
    let cases: Vec<InviteCase> = serde_json::from_str(include_str!(
        "../../resources/vectors/adr0005-invitation.json"
    ))
    .unwrap();
    for InviteCase(name, action, phase, saved, actor, flag, expired, expected) in cases {
        let state = match (phase.as_str(), saved.map(snapshot)) {
            ("unused", None) => Invitation::Unused,
            ("pending", Some(applicant)) => Invitation::Pending(applicant),
            ("approved", Some(applicant)) => Invitation::Approved(applicant),
            ("denied", Some(applicant)) => Invitation::Denied(applicant),
            _ => panic!("invalid invitation fixture"),
        };
        let actor = actor.map(snapshot);
        let outcome = match action.as_str() {
            "request" => request(&state, actor.as_ref(), flag, expired),
            "owner" => owner_decision(&state, actor.as_ref(), flag, expired),
            _ => panic!("invalid action"),
        };
        let verdict = match outcome {
            Decision::Reserve => "reserve",
            Decision::Pending => "pending",
            Decision::Approved => "approved",
            Decision::Denied => "denied",
            Decision::Approve => "approve",
            Decision::Deny => "deny",
            Decision::Reject => "reject",
        };
        assert_eq!(verdict, expected, "{name}");
    }
}
