// SPDX-License-Identifier: MPL-2.0

use rustle_sync::advanced_pq_history::{closed_grant_cutoff, Cutoff};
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
