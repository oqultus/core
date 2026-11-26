//! RFC 5869 known-answer tests for HKDF-SHA256.

mod common;

use oqulta_secure_core::primitives::kdf::{Hkdf, Prk};
use serde::Deserialize;

#[derive(Deserialize)]
struct Fixture {
    source: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    name: String,
    ikm: String,
    salt: String,
    info: String,
    length: usize,
    prk: String,
    okm: String,
}

#[test]
fn rfc5869_extract() {
    let fx: Fixture = common::load("rfc5869_hkdf_sha256.json");
    assert!(fx.source.contains("RFC 5869"));
    for v in &fx.vectors {
        let prk = Hkdf::extract(
            &common::hex_bytes("salt", &v.salt),
            &common::hex_bytes("ikm", &v.ikm),
        );
        assert_eq!(
            prk.expose(),
            &common::hex_array::<32>("prk", &v.prk),
            "{}",
            v.name
        );
    }
}

#[test]
fn rfc5869_expand() {
    let fx: Fixture = common::load("rfc5869_hkdf_sha256.json");
    for v in &fx.vectors {
        let prk = Prk::new(common::hex_array::<32>("prk", &v.prk));
        let mut okm = vec![0u8; v.length];
        Hkdf::expand(&prk, &common::hex_bytes("info", &v.info), &mut okm).unwrap();
        assert_eq!(okm, common::hex_bytes("okm", &v.okm), "{}", v.name);
    }
}

#[test]
fn rfc5869_extract_and_expand() {
    let fx: Fixture = common::load("rfc5869_hkdf_sha256.json");
    for v in &fx.vectors {
        let mut okm = vec![0u8; v.length];
        Hkdf::extract_and_expand(
            &common::hex_bytes("salt", &v.salt),
            &common::hex_bytes("ikm", &v.ikm),
            &common::hex_bytes("info", &v.info),
            &mut okm,
        )
        .unwrap();
        assert_eq!(okm, common::hex_bytes("okm", &v.okm), "{}", v.name);
    }
}
