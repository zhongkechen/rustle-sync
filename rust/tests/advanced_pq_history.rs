// SPDX-License-Identifier: MPL-2.0

// The draft protocol fixtures are part of the Unix-only backend; the
// Windows inspection bootstrap intentionally has no synchronization runtime.
#![cfg(unix)]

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

#[test]
fn shared_signature_primitive_vectors() {
    // Provider capability only, not application-message verification.
    use openssl::pkey::{Id, PKey, Public};
    use openssl::sign::Verifier;

    type Case = (String, String, String, String, String, String, bool, bool);
    #[derive(Deserialize)]
    struct Fixture {
        statements: HashMap<String, String>,
        ed25519_keys: HashMap<String, String>,
        ml_dsa_65_keys: HashMap<String, String>,
        ed25519_signatures: HashMap<String, String>,
        ml_dsa_65_signatures: HashMap<String, String>,
        cases: Vec<Case>,
    }
    let fixture: Fixture = serde_json::from_str(include_str!(
        "../../resources/vectors/adr0005-signature-primitives.json"
    ))
    .unwrap();
    let bytes = |map: &HashMap<String, String>, name: &str| hex::decode(&map[name]).unwrap();

    // RFC 9881 SubjectPublicKeyInfo with parameterless ML-DSA-65 OID
    // and a 1952-byte raw public key as the BIT STRING. This is only a
    // provider key-import wrapper, not a proposed application encoding.
    fn pq_key(raw: &[u8]) -> Result<PKey<Public>, openssl::error::ErrorStack> {
        let prefix = hex::decode("308207b2300b0609608648016503040312038207a100").unwrap();
        PKey::public_key_from_der(&[prefix.as_slice(), raw].concat())
    }
    fn verify(key: &PKey<Public>, signature: &[u8], message: &[u8]) -> bool {
        Verifier::new_without_digest(key)
            .unwrap()
            .verify_oneshot(signature, message)
            .unwrap_or(false)
    }

    let available = match pq_key(&bytes(&fixture.ml_dsa_65_keys, "pinned")) {
        Ok(key) => {
            assert!(
                verify(
                    &key,
                    &bytes(&fixture.ml_dsa_65_signatures, "original"),
                    &bytes(&fixture.statements, "original"),
                ),
                "provider rejected known-valid ML-DSA-65 signature"
            );
            true
        }
        Err(err) => {
            // Stock OpenSSL before 3.5 has no ML-DSA provider. Explicitly
            // verify the unavailable case rather than pretending it passed.
            assert!(
                openssl::version::number() < 0x3050_0000,
                "ML-DSA-65 key import failed: {err}"
            );
            false
        }
    };
    eprintln!(
        "ML-DSA-65 primitive: {}",
        if available {
            "available"
        } else {
            "unavailable"
        }
    );
    for (name, statement, ed_key, ed_sig, ml_key, ml_sig, expected_ed, expected_pq) in
        &fixture.cases
    {
        let message = bytes(&fixture.statements, statement);
        let ed_pub = bytes(&fixture.ed25519_keys, ed_key);
        let ed_signature = bytes(&fixture.ed25519_signatures, ed_sig);
        let ed = ed_pub.len() == 32
            && ed_signature.len() == 64
            && verify(
                &PKey::public_key_from_raw_bytes(&ed_pub, Id::ED25519).unwrap(),
                &ed_signature,
                &message,
            );
        let pq_pub = bytes(&fixture.ml_dsa_65_keys, ml_key);
        let pq_signature = bytes(&fixture.ml_dsa_65_signatures, ml_sig);
        let pq = if pq_pub.len() != 1952 || pq_signature.len() != 3309 {
            Some(false)
        } else if available {
            Some(verify(&pq_key(&pq_pub).unwrap(), &pq_signature, &message))
        } else {
            assert!(
                pq_key(&pq_pub).is_err(),
                "{name}: unexpectedly imported ML-DSA key"
            );
            None
        };
        assert_eq!(ed, *expected_ed, "{name}: Ed25519");
        if available || pq_pub.len() != 1952 || pq_signature.len() != 3309 {
            assert_eq!(pq, Some(*expected_pq), "{name}: ML-DSA-65");
        } else {
            assert_eq!(pq, None, "{name}: ML-DSA-65 unavailable");
        }
        assert_eq!(
            ed && pq == Some(true),
            available && *expected_ed && *expected_pq,
            "{name}: dual outcome"
        );
    }
}

#[test]
fn shared_write_grant_continuity_vectors() {
    use rustle_sync::advanced_pq_history::{classify_write_grant, GrantResult, GrantRevision};
    type Revision = (i64, u8, Option<u8>, bool, Option<Vec<u8>>);
    type Case = (
        String,
        u8,
        (i64, u8),
        (i64, u8),
        Vec<Revision>,
        usize,
        String,
    );
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../resources/vectors/adr0005-grant-continuity.json"
    ))
    .unwrap();
    let parents = HashMap::from([
        (snapshot(1), vec![]),
        (snapshot(2), vec![snapshot(1)]),
        (snapshot(3), vec![snapshot(1)]),
        (snapshot(4), vec![snapshot(2)]),
    ]);
    for (name, candidate, cited, tip, revisions, limit, expected) in cases {
        let revisions: Vec<_> = revisions
            .into_iter()
            .map(|(epoch, digest, previous, active, cutoff)| GrantRevision {
                epoch,
                digest: snapshot(digest),
                previous: previous.map(snapshot),
                active,
                new_cutoff: cutoff.map(|heads| heads.into_iter().map(snapshot).collect()),
            })
            .collect();
        let result = classify_write_grant(
            &snapshot(candidate),
            (cited.0, &snapshot(cited.1)),
            (tip.0, &snapshot(tip.1)),
            &revisions,
            &parents,
            limit,
            8,
            16,
        );
        let result = match result {
            GrantResult::Continuing => "continuing",
            GrantResult::HistoricalOnly => "historical-only",
            GrantResult::Reject => "reject",
            GrantResult::NeedHistory => "need-history",
        };
        assert_eq!(result, expected, "{name}");
    }
}

#[test]
fn shared_closed_head_review_vectors() {
    use rustle_sync::advanced_pq_history::{review_closed_grant_heads, ClosedHeadReview};
    type Case = (
        String,
        Vec<u8>,
        Vec<u8>,
        HashMap<u8, Vec<u8>>,
        usize,
        usize,
        String,
    );
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../resources/vectors/adr0005-closed-heads.json"
    ))
    .unwrap();
    for (name, local, heads, parents, max_nodes, max_edges, expected) in cases {
        let graph = parents
            .into_iter()
            .map(|(node, links)| (snapshot(node), links.into_iter().map(snapshot).collect()))
            .collect();
        let local: Vec<_> = local.into_iter().map(snapshot).collect();
        let heads: Vec<_> = heads.into_iter().map(snapshot).collect();
        let result = review_closed_grant_heads(&local, &heads, &graph, max_nodes, max_edges);
        let actual = match result {
            ClosedHeadReview::NoConflict => "no-conflict",
            ClosedHeadReview::PreserveConflict => "preserve-conflict",
            ClosedHeadReview::Defer => "defer",
        };
        assert_eq!(actual, expected, "{name}");
    }
}

#[test]
fn shared_draft_enrollment_binding_vectors() {
    use rustle_sync::advanced_pq_invitation::{enrollment_decision_statement, EnrollmentBinding};
    use std::collections::HashSet;
    type Case = (
        String,
        bool,
        String,
        u8,
        u8,
        u8,
        u8,
        Option<u8>,
        Option<u8>,
        usize,
        String,
    );
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../resources/vectors/adr0005-enrollment-binding-draft.json"
    ))
    .unwrap();
    let mut statements = HashSet::new();
    for (name, approve, suite, share, invite, ed, pq, file_ed, file_pq, length, digest) in cases {
        let file_ed = file_ed.map(|n| [n; 32]);
        let file_pq = file_pq.map(|n| [n; 1952]);
        let mut binding = EnrollmentBinding {
            suite: suite.as_bytes(),
            share_id: &[share; 32],
            invitation_id: &[invite; 32],
            access_ed25519: &[ed; 32],
            access_ml_dsa_65: &[pq; 1952],
            file_keys: file_ed
                .as_ref()
                .zip(file_pq.as_ref())
                .map(|(ed, pq)| (&ed[..], &pq[..])),
        };
        let statement = enrollment_decision_statement(&binding, approve).unwrap();
        assert_eq!(statement.len(), length, "{name}");
        assert_eq!(
            hex::encode(openssl::sha::sha256(&statement)),
            digest,
            "{name}"
        );
        assert!(statements.insert(statement), "{name}");
        binding.file_keys = Some((&[0; 32], &[0; 1951]));
        assert!(enrollment_decision_statement(&binding, approve).is_err());
        binding.file_keys = None;
        binding.access_ml_dsa_65 = &[0; 1951];
        assert!(enrollment_decision_statement(&binding, approve).is_err());
        binding.access_ml_dsa_65 = &[0; 1952];
        binding.access_ed25519 = &[0; 33];
        assert!(enrollment_decision_statement(&binding, approve).is_err());
        binding.access_ed25519 = &[0; 32];
        binding.invitation_id = &[0; 65];
        assert!(enrollment_decision_statement(&binding, approve).is_err());
        binding.invitation_id = &[0; 32];
        binding.share_id = &[0; 31];
        assert!(enrollment_decision_statement(&binding, approve).is_err());
        binding.share_id = &[0; 32];
        binding.suite = b"";
        assert!(enrollment_decision_statement(&binding, approve).is_err());
    }
}
