//! RFC 8032 known-answer tests for Ed25519.

mod common;

use oqulta_secure_core::primitives::keys::{IdentityKeyPair, IdentityPublicKey, Signature};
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
    secret: String,
    public: String,
    message: String,
    signature: String,
}

#[test]
fn rfc8032_keygen_sign_verify() {
    let fx: Fixture = common::load("rfc8032_ed25519.json");
    assert!(fx.source.contains("RFC 8032"));
    assert_eq!(
        fx.vectors
            .iter()
            .map(|v| v.name.as_str())
            .collect::<Vec<_>>(),
        ["TEST 1", "TEST 2", "TEST 3", "TEST 1024", "TEST SHA(abc)"],
        "fixture must carry every section 7.1 Ed25519 vector, in RFC order"
    );
    // TEST 1024 is the long-message case and TEST SHA(abc) signs a SHA-512
    // digest: both exercise lengths the three short vectors never reach.
    let by_name = |n: &str| fx.vectors.iter().find(|v| v.name == n).expect(n);
    assert_eq!(by_name("TEST 1024").message.len(), 1023 * 2);
    assert_eq!(by_name("TEST SHA(abc)").message.len(), 64 * 2);

    for v in &fx.vectors {
        let kp = IdentityKeyPair::from_seed(&common::hex_bytes("secret", &v.secret)).unwrap();
        let expected_pk = common::hex_array::<32>("public", &v.public);
        assert_eq!(
            kp.public().to_bytes(),
            expected_pk,
            "{}: public key",
            v.name
        );

        let msg = common::hex_bytes("message", &v.message);
        let expected_sig = common::hex_array::<64>("signature", &v.signature);
        assert_eq!(
            kp.sign(&msg).to_bytes(),
            expected_sig,
            "{}: signature",
            v.name
        );

        let pk = IdentityPublicKey::from_bytes(&expected_pk).unwrap();
        let sig = Signature::from_bytes(&expected_sig).unwrap();
        assert_eq!(pk.verify(&msg, &sig), Ok(()), "{}: verify", v.name);
    }
}

#[test]
fn rfc8032_vectors_do_not_cross_verify() {
    let fx: Fixture = common::load("rfc8032_ed25519.json");
    let a = &fx.vectors[0];
    let b = &fx.vectors[1];
    let pk_a = IdentityPublicKey::from_bytes(&common::hex_bytes("public", &a.public)).unwrap();
    let sig_b = Signature::from_bytes(&common::hex_bytes("signature", &b.signature)).unwrap();
    let msg_b = common::hex_bytes("message", &b.message);
    assert_eq!(pk_a.verify(&msg_b, &sig_b), Err(Error::InvalidSignature));
}

#[test]
fn rfc8032_flipped_bit_fails() {
    let fx: Fixture = common::load("rfc8032_ed25519.json");
    let v = &fx.vectors[2];
    let pk = IdentityPublicKey::from_bytes(&common::hex_bytes("public", &v.public)).unwrap();
    let msg = common::hex_bytes("message", &v.message);
    let mut sig = common::hex_array::<64>("signature", &v.signature);
    for i in [0usize, 31, 32, 63] {
        sig[i] ^= 0x01;
        let s = Signature::from_bytes(&sig).unwrap();
        assert_eq!(
            pk.verify(&msg, &s),
            Err(Error::InvalidSignature),
            "bit flip at byte {i}"
        );
        sig[i] ^= 0x01;
    }
}
