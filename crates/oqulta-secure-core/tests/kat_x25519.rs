//! RFC 7748 known-answer tests for X25519.

mod common;

use oqulta_secure_core::primitives::keys::{DhKeyPair, DhPublicKey};
use serde::Deserialize;

#[derive(Deserialize)]
struct Fixture {
    source: String,
    scalar_mult: Vec<ScalarMult>,
    diffie_hellman: DiffieHellman,
    iterated: Iterated,
}

/// RFC 7748 section 5.2's second kind of vector: the result of calling the
/// function repeatedly, which catches errors a single call cannot.
#[derive(Deserialize)]
struct Iterated {
    name: String,
    initial_k_and_u: String,
    rule: String,
    after: std::collections::BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct ScalarMult {
    name: String,
    scalar: String,
    u_in: String,
    u_out: String,
}

#[derive(Deserialize)]
struct DiffieHellman {
    name: String,
    alice_private: String,
    alice_public: String,
    bob_private: String,
    bob_public: String,
    shared: String,
}

#[test]
fn rfc7748_scalar_multiplication() {
    let fx: Fixture = common::load("rfc7748_x25519.json");
    assert!(fx.source.contains("RFC 7748"));
    assert_eq!(
        fx.scalar_mult.len(),
        2,
        "fixture must carry both section 5.2 X25519 vectors"
    );
    for v in &fx.scalar_mult {
        let scalar = DhKeyPair::from_bytes(&common::hex_bytes("scalar", &v.scalar)).unwrap();
        let u_in = DhPublicKey::from_bytes(&common::hex_bytes("u_in", &v.u_in)).unwrap();
        let out = scalar
            .agree(&u_in)
            .unwrap_or_else(|e| panic!("{}: {e}", v.name));
        assert_eq!(
            out.expose(),
            &common::hex_array::<32>("u_out", &v.u_out),
            "{}",
            v.name
        );
    }
}

#[test]
fn rfc7748_diffie_hellman() {
    let fx: Fixture = common::load("rfc7748_x25519.json");
    let dh = &fx.diffie_hellman;

    let alice =
        DhKeyPair::from_bytes(&common::hex_bytes("alice_private", &dh.alice_private)).unwrap();
    let bob = DhKeyPair::from_bytes(&common::hex_bytes("bob_private", &dh.bob_private)).unwrap();

    assert_eq!(
        alice.public().to_bytes(),
        common::hex_array::<32>("alice_public", &dh.alice_public),
        "{}: Alice public",
        dh.name
    );
    assert_eq!(
        bob.public().to_bytes(),
        common::hex_array::<32>("bob_public", &dh.bob_public),
        "{}: Bob public",
        dh.name
    );

    let expected = common::hex_array::<32>("shared", &dh.shared);
    assert_eq!(
        alice.agree(&bob.public()).unwrap().expose(),
        &expected,
        "{}: Alice side",
        dh.name
    );
    assert_eq!(
        bob.agree(&alice.public()).unwrap().expose(),
        &expected,
        "{}: Bob side",
        dh.name
    );
}

/// One X25519 step of the iterated vector: `k_next = X25519(k, u)`.
fn step(k: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let scalar = DhKeyPair::from_bytes(k).expect("32-byte scalar");
    let point = DhPublicKey::from_bytes(u).expect("32-byte u-coordinate");
    *scalar
        .agree(&point)
        .expect("non-degenerate agreement")
        .expose()
}

/// Run the iterated construction `n` times and return the final `k`.
fn iterate(initial: [u8; 32], n: usize, checkpoints: &std::collections::BTreeMap<String, String>) {
    let (mut k, mut u) = (initial, initial);
    for i in 1..=n {
        let next = step(&k, &u);
        u = k;
        k = next;
        if let Some(expected) = checkpoints.get(&i.to_string()) {
            assert_eq!(
                k,
                common::hex_array::<32>("iterated", expected),
                "after {i} iterations"
            );
        }
    }
}

#[test]
fn rfc7748_iterated_x25519_to_one_thousand() {
    let fx: Fixture = common::load("rfc7748_x25519.json");
    let it = &fx.iterated;
    assert!(it.name.contains("iterated"), "{}", it.name);
    assert!(it.rule.contains("k_next = X25519(k, u)"), "{}", it.rule);
    assert_eq!(
        it.after.keys().collect::<Vec<_>>(),
        ["1", "1000", "1000000"],
        "the RFC publishes exactly these three checkpoints"
    );

    let initial = common::hex_array::<32>("initial_k_and_u", &it.initial_k_and_u);
    assert_eq!(initial[0], 0x09, "RFC 7748 starts X25519 iteration at 9");
    assert!(initial[1..].iter().all(|b| *b == 0));

    // Checkpoints at 1 and 1000 are asserted inside the loop, so a wrong
    // value at either stops the run rather than being masked by the other.
    iterate(initial, 1000, &it.after);
}

// The 1,000,000-iteration vector is the same construction run a thousand
// times longer: minutes in release, far longer unoptimised. It is pinned and
// runnable on demand rather than in every gate run:
//
//   cargo test --release --test kat_x25519 -- --ignored
#[test]
#[ignore = "1,000,000 X25519 operations; run deliberately, not in every gate"]
fn rfc7748_iterated_x25519_to_one_million() {
    let fx: Fixture = common::load("rfc7748_x25519.json");
    let it = &fx.iterated;
    let initial = common::hex_array::<32>("initial_k_and_u", &it.initial_k_and_u);
    iterate(initial, 1_000_000, &it.after);
}
