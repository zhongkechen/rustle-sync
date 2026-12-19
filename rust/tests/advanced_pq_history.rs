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

#[test]
fn shared_applicant_decision_policy_vectors() {
    use rustle_sync::advanced_pq_invitation::{
        classify_applicant_decision, ApplicantDecision, Invitation,
    };
    type Case = (String, String, Option<bool>, bool, bool, bool, bool, String);
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../resources/vectors/adr0005-enrollment-decisions.json"
    ))
    .unwrap();
    for (name, phase, approve, live, matches, ed, pq, expected) in cases {
        let invitation = match phase.as_str() {
            "unused" => Invitation::Unused,
            "pending" => Invitation::Pending(snapshot(1)),
            "approved" => Invitation::Approved(snapshot(1)),
            "denied" => Invitation::Denied(snapshot(1)),
            _ => panic!("invalid invitation phase fixture"),
        };
        let result = classify_applicant_decision(&invitation, approve, live, matches, ed, pq);
        let result = match result {
            ApplicantDecision::NoDecision => "no-decision",
            ApplicantDecision::Reject => "reject",
            ApplicantDecision::CheckApproval => "check-approval",
            ApplicantDecision::StageDenial => "stage-denial",
        };
        assert_eq!(result, expected, "{name}");
    }
}

#[test]
fn guarded_reservation_survives_contention_rollback_and_reopen() {
    use rusqlite::{params, Connection, TransactionBehavior};
    use rustle_sync::advanced_pq_invitation::stage_verified_record;
    use std::{sync::Barrier, thread, time::Duration};

    fn record(state: &str) -> Vec<u8> {
        format!(
            "d7:fixture{}:{state}8:protocol11:advanced-pq7:versioni1ee",
            state.len()
        )
        .into_bytes()
    }

    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("state.db");
    let connect = || {
        let c = Connection::open(&path).unwrap();
        c.busy_timeout(Duration::from_secs(5)).unwrap();
        c
    };
    let unused = record("unused");
    let pending_a = record("a");
    let pending_b = record("b");
    let denied = record("denied");
    let legacy = b"d7:fixture8:ordinary8:protocol8:advanced7:versioni1ee".to_vec();
    {
        let c = connect();
        c.execute_batch(include_str!("../../resources/sql/storage-v1.sql"))
            .unwrap();
        c.execute(
            "INSERT INTO folders VALUES ('one', '{}'), ('two', '{}')",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO advanced_shares VALUES ('one', ?1), ('two', ?2)",
            params![unused, legacy],
        )
        .unwrap();
    }
    let start = Barrier::new(2);
    let claim = |next: &[u8]| {
        let mut c = connect();
        start.wait();
        let tx = c
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let won = stage_verified_record(&tx, "one", &unused, next).unwrap();
        tx.commit().unwrap();
        won
    };
    let (a, b) = thread::scope(|s| {
        let a = s.spawn(|| claim(&pending_a));
        let b = s.spawn(|| claim(&pending_b));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert_ne!(a, b);
    let winner = if a { &pending_a } else { &pending_b };
    let read = |c: &Connection, folder: &str| -> Vec<u8> {
        c.query_row(
            "SELECT data FROM advanced_shares WHERE folder=?",
            params![folder],
            |row| row.get(0),
        )
        .unwrap()
    };
    {
        let mut c = connect();
        assert_eq!(read(&c, "one"), *winner);
        assert_eq!(read(&c, "two"), legacy);
        let tx = c.transaction().unwrap();
        let trailing = [denied.as_slice(), b"e"].concat();
        let overflow =
            b"d7:fixturei9223372036854775808e8:protocol11:advanced-pq7:versioni1ee".to_vec();
        let deep = format!(
            "d7:fixture{}{}8:protocol11:advanced-pq7:versioni1ee",
            "l".repeat(33),
            "e".repeat(33)
        )
        .into_bytes();
        for rejected in [legacy.clone(), trailing, winner.clone(), overflow, deep] {
            assert!(stage_verified_record(&tx, "one", winner, &rejected).is_err());
        }
        assert!(!stage_verified_record(&tx, "two", &unused, &denied).unwrap());
        assert!(stage_verified_record(&tx, "two", &legacy, &denied).is_err());
        assert!(stage_verified_record(&tx, "one", winner, &denied).unwrap());
        tx.rollback().unwrap();
    }
    {
        let mut c = connect();
        assert_eq!(read(&c, "one"), *winner);
        let tx = c.transaction().unwrap();
        assert!(stage_verified_record(&tx, "one", winner, &denied).unwrap());
        tx.commit().unwrap();
    }
    let mut c = connect();
    assert_eq!(read(&c, "one"), denied);
    assert_eq!(read(&c, "two"), legacy);
    let tx = c.transaction().unwrap();
    assert!(!stage_verified_record(&tx, "one", winner, &unused).unwrap());
}
