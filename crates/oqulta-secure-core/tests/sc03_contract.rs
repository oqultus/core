//! SC-03 draft-1 structural vectors from the project's design records
//! (unpublished design-record `vectors/sc03-draft1.json`, copied verbatim to
//! `tests/fixtures/sc03_draft1.json`, MIT). Signatures in these fixtures are
//! zero placeholders and INVALID; this test proves structure, signing input
//! and commitment bytes only. It proves no identity.

mod common;

use oqulta_secure_core::credential::{UnverifiedCertificate, UnverifiedRoster};
use oqulta_secure_core::Error;
use serde::Deserialize;

#[derive(Deserialize)]
struct Fixture {
    profile: String,
    provenance: String,
    valid_structures: Vec<Valid>,
    mutations: Vec<Mutation>,
}

#[derive(Deserialize)]
struct Valid {
    id: String,
    kind: String,
    hex: String,
    signing_input_hex: String,
    commitment_hex: String,
}

#[derive(Deserialize)]
struct Mutation {
    id: String,
    base: String,
    offset: usize,
    hex: String,
    error: String,
}

fn parse_any(kind: &str, bytes: &[u8]) -> Result<(Vec<u8>, [u8; 32]), Error> {
    match kind {
        "certificate" => {
            let c = UnverifiedCertificate::parse(bytes)?;
            Ok((c.unverified_signing_input(), c.unverified_commitment()))
        }
        "roster" => {
            let r = UnverifiedRoster::parse(bytes)?;
            Ok((r.unverified_signing_input(), r.unverified_commitment()))
        }
        other => panic!("unknown fixture kind {other}"),
    }
}

fn error_matches(name: &str, err: &Error) -> bool {
    match name {
        "Malformed" => matches!(err, Error::Malformed),
        "UnsupportedProtocolVersion" => matches!(err, Error::UnsupportedProtocolVersion(_)),
        "InvalidInput" => matches!(err, Error::InvalidInput),
        "LimitExceeded" => matches!(err, Error::LimitExceeded),
        other => panic!("unmapped vector error {other}"),
    }
}

#[test]
fn sc03_valid_structures_parse_with_exact_signing_input_and_commitment() {
    let fx: Fixture = common::load("sc03_draft1.json");
    assert_eq!(fx.profile, "SC03-draft1-structural-only");
    assert!(
        fx.provenance.contains("INVALID"),
        "fixture must declare its signatures invalid"
    );
    assert_eq!(fx.valid_structures.len(), 4);
    for v in &fx.valid_structures {
        let bytes = common::hex_bytes("hex", &v.hex);
        let (si, cm) = parse_any(&v.kind, &bytes).unwrap_or_else(|e| panic!("{}: {e}", v.id));
        assert_eq!(
            si,
            common::hex_bytes("signing_input_hex", &v.signing_input_hex),
            "{}: signing input",
            v.id
        );
        assert_eq!(
            cm.to_vec(),
            common::hex_bytes("commitment_hex", &v.commitment_hex),
            "{}: commitment",
            v.id
        );
    }
}

#[test]
fn sc03_mutations_fail_with_mapped_error() {
    let fx: Fixture = common::load("sc03_draft1.json");
    assert_eq!(
        fx.mutations.len(),
        19,
        "fixture must carry all nineteen mutations"
    );
    for m in &fx.mutations {
        let base = fx
            .valid_structures
            .iter()
            .find(|v| v.id == m.base)
            .unwrap_or_else(|| panic!("{}: base {}", m.id, m.base));
        let mut bytes = common::hex_bytes("hex", &base.hex);
        let patch = common::hex_bytes("hex", &m.hex);
        bytes[m.offset..m.offset + patch.len()].copy_from_slice(&patch);
        let err = parse_any(&base.kind, &bytes).expect_err(&m.id);
        assert!(
            error_matches(&m.error, &err),
            "{}: got {err:?}, expected {}",
            m.id,
            m.error
        );
    }
}

#[test]
fn sc03_fixture_signatures_are_zero_and_nothing_here_verifies_them() {
    let fx: Fixture = common::load("sc03_draft1.json");
    for v in &fx.valid_structures {
        let bytes = common::hex_bytes("hex", &v.hex);
        let sig = match v.kind.as_str() {
            "certificate" => UnverifiedCertificate::parse(&bytes)
                .unwrap()
                .unverified_signature(),
            _ => UnverifiedRoster::parse(&bytes)
                .unwrap()
                .unverified_signature(),
        };
        assert_eq!(sig, [0u8; 64], "{}: placeholder signature", v.id);
    }
}
