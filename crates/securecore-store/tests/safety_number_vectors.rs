//! The core's safety number equals the shared cross-platform vectors
//! (`test-vectors/safety-number.json`), which the Android, iOS and
//! JS tests check against the same file.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use securecore_core::verify::safety_number;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn core_safety_number_matches_the_shared_vectors_in_both_orders() {
    let doc: serde_json::Value =
        serde_json::from_str(include_str!("../../../test-vectors/safety-number.json")).unwrap();
    let vectors = doc["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 4);
    for v in vectors {
        let a = hex(v["key_a_hex"].as_str().unwrap());
        let b = hex(v["key_b_hex"].as_str().unwrap());
        let want = v["safety_number"].as_str().unwrap();
        assert_eq!(safety_number(&a, &b), want, "{}", v["note"]);
        assert_eq!(safety_number(&b, &a), want, "{} (swapped)", v["note"]);
    }
}
