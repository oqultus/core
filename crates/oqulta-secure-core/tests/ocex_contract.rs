//! OCEX-1 structural vectors from the project's design records
//! (unpublished design-record `vectors/contract-v1.json`, copied verbatim to
//! `tests/fixtures/ocex_contract_v1.json`, MIT). Valid frames must decode and
//! re-encode byte-exactly; each mutation must fail with the mapped error
//! class. The mapping from the vectors' error names to this crate's stable
//! codes is the table below and was reviewed separately.

mod common;

use oqulta_secure_core::ocex::{Frame, Kind};
use oqulta_secure_core::Error;
use serde::Deserialize;

#[derive(Deserialize)]
struct Fixture {
    profile: String,
    provenance: String,
    valid: Vec<Valid>,
    mutations: Vec<Mutation>,
}

#[derive(Deserialize)]
struct Valid {
    id: String,
    hex: String,
    kind: u8,
    suite: u16,
    epoch: u64,
    conversation_hex: String,
    payload_hex: String,
}

#[derive(Deserialize)]
struct Mutation {
    id: String,
    offset: usize,
    hex: String,
    error: String,
}

/// Vector error name → acceptable crate error classes.
fn expected(name: &str, mutation: &str) -> Vec<Error> {
    match (name, mutation) {
        ("UnsupportedVersion", _) => vec![Error::UnsupportedProtocolVersion(2)],
        ("UnsupportedKind" | "UnsupportedSuite", _) => vec![Error::InvalidInput],
        ("InvalidLength", "length-overflow") => vec![Error::LimitExceeded],
        // bad magic, zero length, truncation
        ("InvalidMagic" | "InvalidLength", _) => vec![Error::Malformed],
        other => panic!("unmapped vector error {other:?}"),
    }
}

#[test]
fn ocex_valid_vectors_round_trip() {
    let fx: Fixture = common::load("ocex_contract_v1.json");
    assert_eq!(fx.profile, "OCEX-1-structural-only");
    assert!(fx.provenance.contains("NOT an MLS message"));
    assert!(!fx.valid.is_empty());
    for v in &fx.valid {
        let bytes = common::hex_bytes("hex", &v.hex);
        let f = Frame::decode(&bytes).unwrap_or_else(|e| panic!("{}: {e}", v.id));
        assert_eq!(f.kind, Kind::from_byte(v.kind).unwrap(), "{}", v.id);
        assert_eq!(f.suite, v.suite, "{}", v.id);
        assert_eq!(f.epoch, v.epoch, "{}", v.id);
        assert_eq!(
            f.conversation_id.to_vec(),
            common::hex_bytes("conversation_hex", &v.conversation_hex),
            "{}",
            v.id
        );
        assert_eq!(
            f.payload,
            &common::hex_bytes("payload_hex", &v.payload_hex)[..],
            "{}",
            v.id
        );
        assert_eq!(f.encode().unwrap(), bytes, "{}: re-encode", v.id);
        assert_eq!(&bytes[..32], &f.authenticated_prefix(), "{}: prefix", v.id);
    }
}

#[test]
fn ocex_mutation_vectors_fail_with_mapped_error() {
    let fx: Fixture = common::load("ocex_contract_v1.json");
    let base = common::hex_bytes("hex", &fx.valid[0].hex);
    assert_eq!(
        fx.mutations.len(),
        7,
        "fixture must carry all seven mutations"
    );
    for m in &fx.mutations {
        let mut bytes = base.clone();
        let patch = common::hex_bytes("hex", &m.hex);
        bytes[m.offset..m.offset + patch.len()].copy_from_slice(&patch);
        let err = Frame::decode(&bytes).expect_err(&m.id);
        let allowed = expected(&m.error, &m.id);
        assert!(
            allowed.contains(&err),
            "{}: got {err:?}, expected one of {allowed:?}",
            m.id
        );
    }
}
