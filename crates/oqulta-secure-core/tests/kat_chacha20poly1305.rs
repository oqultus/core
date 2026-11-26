//! RFC 8439 known-answer tests for ChaCha20-Poly1305 AEAD.

mod common;

use oqulta_secure_core::primitives::aead::{open, seal, AeadKey, Nonce, TAG_LEN};
use oqulta_secure_core::Error;
use serde::Deserialize;

#[derive(Deserialize)]
struct Fixture {
    source: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    name: String,
    key: String,
    nonce: String,
    aad: String,
    plaintext: String,
    ciphertext: String,
    tag: String,
}

fn parts(v: &Vector) -> (AeadKey, Nonce, Vec<u8>, Vec<u8>, Vec<u8>) {
    let key = AeadKey::new(common::hex_array::<32>("key", &v.key));
    let nonce = Nonce::new(common::hex_array::<12>("nonce", &v.nonce));
    let aad = common::hex_bytes("aad", &v.aad);
    let pt = common::hex_bytes("plaintext", &v.plaintext);
    let mut ct_tag = common::hex_bytes("ciphertext", &v.ciphertext);
    ct_tag.extend_from_slice(&common::hex_bytes("tag", &v.tag));
    (key, nonce, aad, pt, ct_tag)
}

#[test]
fn rfc8439_seal() {
    let fx: Fixture = common::load("rfc8439_chacha20poly1305.json");
    assert!(fx.source.contains("RFC 8439"));
    for v in &fx.vectors {
        let (key, nonce, aad, pt, ct_tag) = parts(v);
        let got = seal(&key, &nonce, &aad, &pt).unwrap();
        assert_eq!(got.len(), pt.len() + TAG_LEN, "{}: length", v.name);
        assert_eq!(got, ct_tag, "{}: ciphertext||tag", v.name);
    }
}

#[test]
fn rfc8439_open() {
    let fx: Fixture = common::load("rfc8439_chacha20poly1305.json");
    for v in &fx.vectors {
        let (key, nonce, aad, pt, ct_tag) = parts(v);
        assert_eq!(open(&key, &nonce, &aad, &ct_tag).unwrap(), pt, "{}", v.name);
    }
}

#[test]
fn rfc8439_open_rejects_modified_tag_and_aad() {
    let fx: Fixture = common::load("rfc8439_chacha20poly1305.json");
    for v in &fx.vectors {
        let (key, nonce, aad, _pt, mut ct_tag) = parts(v);
        let last = ct_tag.len() - 1;
        ct_tag[last] ^= 0x80;
        assert_eq!(
            open(&key, &nonce, &aad, &ct_tag),
            Err(Error::AuthenticationFailed),
            "{}: tag",
            v.name
        );
        ct_tag[last] ^= 0x80;
        let mut bad_aad = aad.clone();
        bad_aad.push(0);
        assert_eq!(
            open(&key, &nonce, &bad_aad, &ct_tag),
            Err(Error::AuthenticationFailed),
            "{}: aad",
            v.name
        );
    }
}
