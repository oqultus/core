//! RFC 8439 Appendix A.1 / A.2 / A.4 vectors for the `ChaCha20` core, reached
//! through the only door this crate opens: the combined AEAD.
//!
//! The crate exposes `aead::seal`/`aead::open` and no raw `ChaCha20` block
//! function, no raw stream cipher and no raw Poly1305. That is deliberate,
//! and DSC-01 forbids adding a dependency or a primitive to change it. So a
//! vector is executable here only when its block counter is **1**, the
//! counter ChaCha20-Poly1305 spends on the first plaintext block (counter 0
//! goes to the Poly1305 one-time key). For those, sealing a plaintext of
//! zeros makes the keystream block directly observable as ciphertext, and
//! sealing A.2's plaintext makes its ciphertext directly comparable.
//!
//! Three of the eleven pinned vectors are reachable that way and are
//! verified against the RFC. The other eight describe the same primitive at
//! counters the AEAD never starts from (0, 2, 42); they are pinned as data,
//! are **not** verified here, and are protected from silent alteration by the
//! fixture digest below. Appendix A.3 (Poly1305 MAC) is pinned next door in
//! `kat_poly1305_mac.rs`, behind the same guard and equally unverified.

mod common;

use oqulta_secure_core::primitives::aead::{self, AeadKey, Nonce, TAG_LEN};
use serde::Deserialize;

/// Salt for the fixture digest. Changing it invalidates the pinned value.
const FIXTURE_SALT: &[u8] = b"oqulta-secure-core/rfc8439-blocks-fixture-v1";

/// `HKDF-Extract(FIXTURE_SALT, canonical_bytes)`, i.e. HMAC-SHA256 over the
/// canonical form built in [`canonical`]. Computed independently with
/// Python's `hmac`/`hashlib` from the same RFC-extracted data, so this
/// constant is not this crate's own output: the assertion also cross-checks
/// `Hkdf::extract` against another HMAC-SHA256 implementation.
const FIXTURE_DIGEST: &str = "d660af3e76bea4fe8947081617b1f215fd381ecd098fe81d6386b5f258e3925e";

/// The subset of `source_provenance` this KAT cross-checks. The full block
/// is validated in `vector_provenance.rs`.
#[derive(Deserialize)]
struct Provenance {
    document: String,
    txt_sha256: String,
}

#[derive(Deserialize)]
struct Fixture {
    source: String,
    source_provenance: Provenance,
    aead_block_counter: u32,
    reachability: String,
    poly1305_a3: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    name: String,
    kind: String,
    key: String,
    nonce: String,
    block_counter: u32,
    aead_reachable: bool,
    /// Present for `block_keystream` and `poly1305_key_generation`.
    keystream: Option<String>,
    /// Present for `stream_encryption`.
    plaintext: Option<String>,
    ciphertext: Option<String>,
}

fn fixture() -> Fixture {
    common::load("rfc8439_chacha20_blocks.json")
}

/// Exactly the bytes the Python side digests: every field of every vector, in
/// file order, one per line. A single altered hex digit changes it.
fn canonical(fx: &Fixture) -> Vec<u8> {
    let mut out = String::new();
    for v in &fx.vectors {
        for part in [
            v.name.as_str(),
            v.kind.as_str(),
            v.key.as_str(),
            v.nonce.as_str(),
            &v.block_counter.to_string(),
            if v.aead_reachable { "true" } else { "false" },
        ] {
            out.push_str(part);
            out.push('\n');
        }
        if v.kind == "stream_encryption" {
            for (label, value) in [
                ("plaintext", v.plaintext.as_deref()),
                ("ciphertext", v.ciphertext.as_deref()),
            ] {
                out.push_str(label);
                out.push('\n');
                out.push_str(value.unwrap_or_else(|| panic!("{}: missing {label}", v.name)));
                out.push('\n');
            }
        } else {
            out.push_str("keystream\n");
            out.push_str(
                v.keystream
                    .as_deref()
                    .unwrap_or_else(|| panic!("{}: missing keystream", v.name)),
            );
            out.push('\n');
        }
    }
    out.into_bytes()
}

#[test]
fn fixture_is_unaltered_and_describes_itself() {
    let fx = fixture();
    assert!(fx.source.contains("RFC 8439"), "source must name the RFC");
    // The source digest is enforced in `vector_provenance.rs`, against the
    // reviewed table and the README; here it is only cross-checked so this
    // fixture cannot carry a value its own KAT disagrees with (DSC-A2).
    assert_eq!(
        Some(fx.source_provenance.txt_sha256.as_str()),
        common::reviewed_source_digest(&fx.source_provenance.document),
        "this fixture's source digest disagrees with the reviewed table"
    );
    assert_eq!(
        fx.aead_block_counter, 1,
        "ChaCha20-Poly1305 encrypts the first plaintext block at counter 1"
    );
    assert!(fx.reachability.contains("aead_reachable"));
    assert!(
        fx.poly1305_a3.contains("rfc8439_poly1305_mac.json"),
        "the fixture must keep pointing at where A.3 is pinned"
    );
    assert_eq!(fx.vectors.len(), 11, "A.1 (5) + A.2 (3) + A.4 (3)");

    common::assert_fixture_digest(
        FIXTURE_SALT,
        &canonical(&fx),
        FIXTURE_DIGEST,
        "rfc8439_chacha20_blocks.json",
    );
}

#[test]
fn every_vector_has_rfc_shaped_fields() {
    let fx = fixture();
    for v in &fx.vectors {
        assert_eq!(v.key.len(), 64, "{}: key", v.name);
        assert_eq!(v.nonce.len(), 24, "{}: nonce", v.name);
        assert_eq!(
            v.aead_reachable,
            v.block_counter == fx.aead_block_counter,
            "{}: reachability disagrees with its block counter",
            v.name
        );
        match v.kind.as_str() {
            "block_keystream" => {
                assert_eq!(v.keystream.as_ref().unwrap().len(), 128, "{}", v.name);
            }
            "poly1305_key_generation" => {
                assert_eq!(v.keystream.as_ref().unwrap().len(), 64, "{}", v.name);
                assert_eq!(v.block_counter, 0, "{}: A.4 is the counter-0 block", v.name);
            }
            "stream_encryption" => {
                let (p, c) = (
                    v.plaintext.as_ref().unwrap(),
                    v.ciphertext.as_ref().unwrap(),
                );
                assert_eq!(p.len(), c.len(), "{}: length mismatch", v.name);
                assert!(!p.is_empty(), "{}", v.name);
            }
            other => panic!("{}: unknown kind {other}", v.name),
        }
    }
}

#[test]
fn reachable_vectors_match_the_rfc_through_the_aead() {
    let fx = fixture();
    let mut verified = Vec::new();

    for v in fx.vectors.iter().filter(|v| v.aead_reachable) {
        let key = AeadKey::new(common::hex_array::<32>("key", &v.key));
        let nonce = Nonce::from_slice(&common::hex_bytes("nonce", &v.nonce)).unwrap();

        let (plaintext, expected) = match v.kind.as_str() {
            // Keystream block: sealing zeros yields the keystream itself,
            // because ChaCha20 is additive over GF(2).
            "block_keystream" => (
                vec![0u8; 64],
                common::hex_bytes("keystream", v.keystream.as_ref().unwrap()),
            ),
            "stream_encryption" => (
                common::hex_bytes("plaintext", v.plaintext.as_ref().unwrap()),
                common::hex_bytes("ciphertext", v.ciphertext.as_ref().unwrap()),
            ),
            other => panic!(
                "{}: kind {other} cannot be reached through the AEAD",
                v.name
            ),
        };

        let sealed = aead::seal(&key, &nonce, b"", &plaintext).expect("seal");
        assert_eq!(
            sealed.len(),
            plaintext.len() + TAG_LEN,
            "{}: sealed length",
            v.name
        );
        assert_eq!(
            &sealed[..plaintext.len()],
            expected.as_slice(),
            "{}: ChaCha20 keystream disagrees with RFC 8439",
            v.name
        );
        // And the AEAD still round-trips, so the comparison above was made
        // against a real seal and not a degenerate one.
        assert_eq!(
            aead::open(&key, &nonce, b"", &sealed).expect("open"),
            plaintext,
            "{}: round trip",
            v.name
        );
        verified.push(v.name.clone());
    }

    assert_eq!(
        verified,
        vec![
            "A.1 test vector #2".to_string(),
            "A.1 test vector #3".to_string(),
            "A.2 test vector #2".to_string(),
        ],
        "the set of RFC vectors actually verified here changed"
    );
}

#[test]
fn unreachable_vectors_are_recorded_as_unverified_not_as_passing() {
    let fx = fixture();
    let unreachable: Vec<&str> = fx
        .vectors
        .iter()
        .filter(|v| !v.aead_reachable)
        .map(|v| v.name.as_str())
        .collect();
    assert_eq!(
        unreachable,
        [
            "A.1 test vector #1",
            "A.1 test vector #4",
            "A.1 test vector #5",
            "A.2 test vector #1",
            "A.2 test vector #3",
            "A.4 test vector #1",
            "A.4 test vector #2",
            "A.4 test vector #3",
        ],
        "the unverified set changed: eight vectors are pinned but not executed"
    );
    for v in fx.vectors.iter().filter(|v| !v.aead_reachable) {
        assert_ne!(
            v.block_counter, fx.aead_block_counter,
            "{}: marked unreachable but sits at the AEAD's counter",
            v.name
        );
    }
}
