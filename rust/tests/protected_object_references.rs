// SPDX-License-Identifier: MPL-2.0
#![cfg(unix)]

use rustle_sync::protected_object::{decode_parts, encode_parts};

#[test]
fn shared_parts_bytes() {
    type Case = (String, String, usize, Option<Vec<u64>>);
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../resources/vectors/protected-object-references.json"
    ))
    .unwrap();
    for (name, encoded, limit, lengths) in cases {
        let raw = hex::decode(encoded).unwrap();
        let decoded = decode_parts(&raw, limit);
        let Some(lengths) = lengths else {
            assert!(decoded.is_err(), "{name}");
            continue;
        };
        let parts = decoded.unwrap();
        assert_eq!(
            parts.iter().map(|p| p.length).collect::<Vec<_>>(),
            lengths,
            "{name}"
        );
        assert_eq!(encode_parts(&parts, limit).unwrap(), raw, "{name}");
        if name == "ordered-boundary" {
            assert_eq!(
                (parts[0].object_id, parts[0].generation),
                ([1; 32], [255; 32])
            );
            assert_eq!(
                (parts[1].object_id, parts[1].generation),
                ([3; 32], [4; 32])
            );
        }
    }
}

#[test]
fn shared_object_reference_records() {
    use rustle_sync::protected_object::{decode_reference_record, encode_reference_record};

    type Case = (String, String, usize, Option<Vec<u64>>);
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../resources/vectors/protected-object-reference-records.json"
    ))
    .unwrap();
    for (name, encoded, limit, lengths) in cases {
        let raw = hex::decode(encoded).unwrap();
        let result = decode_reference_record(&raw, limit);
        let Some(lengths) = lengths else {
            assert!(result.is_err(), "{name}");
            continue;
        };
        let parts = result.unwrap();
        assert_eq!(
            parts.iter().map(|p| p.length).collect::<Vec<_>>(),
            lengths,
            "{name}"
        );
        assert_eq!(
            encode_reference_record(&parts, limit).unwrap(),
            raw,
            "{name}"
        );
    }
}

#[test]
fn format_part_count_limit() {
    use rustle_sync::protected_object::ObjectPart;
    let mut parts = (0..65536)
        .map(|_| ObjectPart {
            object_id: [0; 32],
            generation: [0; 32],
            length: 1,
        })
        .collect::<Vec<_>>();
    assert!(encode_parts(&parts, 65536).is_err());
    parts.pop();
    let raw = encode_parts(&parts, 65536).unwrap();
    assert_eq!(decode_parts(&raw, 65536).unwrap().len(), 65535);
}
