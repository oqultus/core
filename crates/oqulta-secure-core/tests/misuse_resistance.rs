//! API misuse resistance: nonce discipline at the sealing call, and the
//! [`KeyWrap`] conformance contract driven against wrappers that are
//! deliberately wrong.
//!
//! Assigned as the next acceptance slice in the reviewer's review.
//! Two properties are under test:
//!
//! 1. **The secure nonce path is the easy one.** `aead::seal` accepts a
//!    caller-built [`Nonce`], and `Nonce::from_counter` can name a pair that
//!    has already been used. `aead::seal_counted` takes a `&mut MessageCounter`
//!    instead, so the nonce cannot be chosen at all.
//! 2. **The wrapping boundary is authenticated.** `primitives::wrap_conformance`
//!    encodes that requirement; here it is run against a conforming wrapper
//!    *and* against broken ones, because a contract suite that passes
//!    everything tests nothing.
//!
//! ## Deliberately not covered
//!
//! The reviewer's acceptance list for this slice also names candidate/session
//! identity binding on commit receipts, restart/rollback reuse, and refusal
//! of insecure fallback on corrupt state. Those live in the send/receive and
//! store layers and are the subject of open findings (SEND-A1/A2,
//! RECV-A1–A4, DR-A1–A4). Nothing here addresses or closes them, and the
//! primitive-level statement is narrow: a `MessageCounter` cannot be
//! positioned in a default build, so a restarted process cannot resume one —
//! reuse is prevented by the absence of a resumption API, not by any
//! durability property this crate provides.

// `wrap_conformance`, `MessageCounter::at` and the broken wrappers all need
// `test-support`, so those items are gated per-item, matching the convention
// in `nonce_discipline.rs` and `two_peer_harness.rs`. The counter properties
// that need no positioning stay ungated, so they also run in the default
// build -- and the lib's own `aead` unit tests cover exhaustion in every
// profile, which is where the debug/release fail-closed evidence comes from.
#[cfg(feature = "test-support")]
use std::panic::{catch_unwind, AssertUnwindSafe};

use oqulta_secure_core::primitives::aead::{self, AeadKey, MessageCounter};
// Only the gated cases name `Nonce` directly; the ungated ones receive it
// from `seal_counted`.
#[cfg(feature = "test-support")]
use oqulta_secure_core::primitives::aead::Nonce;
#[cfg(feature = "test-support")]
use oqulta_secure_core::primitives::keys::KeyWrap;
#[cfg(feature = "test-support")]
use oqulta_secure_core::primitives::wrap_conformance;
#[cfg(feature = "test-support")]
use oqulta_secure_core::Error;
#[cfg(feature = "test-support")]
use zeroize::Zeroizing;

// ------------------------------------------------------------ wrappers

/// Conforming: ChaCha20-Poly1305 under a per-instance key, with the instance
/// index mixed in so `make(0)` and `make(1)` really differ.
#[cfg(feature = "test-support")]
struct GoodWrap {
    key: AeadKey,
}

#[cfg(feature = "test-support")]
impl GoodWrap {
    fn new(index: u8) -> Self {
        let mut k = [0x77u8; 32];
        k[0] ^= index;
        Self {
            key: AeadKey::new(k),
        }
    }
    fn nonce() -> Nonce {
        // A fixed nonce is sound here only because each blob is wrapped under
        // a key that encrypts exactly one envelope per call in these cases.
        // A real provider must not do this; the suite does not check it,
        // which is one reason passing is not provider approval.
        Nonce::new([0x11u8; 12])
    }
}

#[cfg(feature = "test-support")]
impl KeyWrap for GoodWrap {
    fn wrap(&self, secret: &[u8]) -> Result<Vec<u8>, Error> {
        aead::seal(&self.key, &Self::nonce(), b"wrap", secret)
    }
    fn unwrap(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        Ok(Zeroizing::new(aead::open(
            &self.key,
            &Self::nonce(),
            b"wrap",
            blob,
        )?))
    }
}

/// Broken: encrypts but does not authenticate. Round-trips perfectly and
/// conceals the plaintext, so only a tamper check can catch it.
#[cfg(feature = "test-support")]
struct XorWrap {
    pad: u8,
}

#[cfg(feature = "test-support")]
impl KeyWrap for XorWrap {
    fn wrap(&self, secret: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(secret.iter().map(|b| b ^ self.pad).collect())
    }
    fn unwrap(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        Ok(Zeroizing::new(blob.iter().map(|b| b ^ self.pad).collect()))
    }
}

/// Broken: stores the plaintext.
#[cfg(feature = "test-support")]
struct EchoWrap;

#[cfg(feature = "test-support")]
impl KeyWrap for EchoWrap {
    fn wrap(&self, secret: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(secret.to_vec())
    }
    fn unwrap(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        Ok(Zeroizing::new(blob.to_vec()))
    }
}

/// Broken: authenticated, but every instance shares one key, so a blob from
/// another device's wrapper is accepted.
#[cfg(feature = "test-support")]
struct SharedKeyWrap;

#[cfg(feature = "test-support")]
impl KeyWrap for SharedKeyWrap {
    fn wrap(&self, secret: &[u8]) -> Result<Vec<u8>, Error> {
        aead::seal(
            &AeadKey::new([0x33u8; 32]),
            &Nonce::new([0x22u8; 12]),
            b"wrap",
            secret,
        )
    }
    fn unwrap(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        Ok(Zeroizing::new(aead::open(
            &AeadKey::new([0x33u8; 32]),
            &Nonce::new([0x22u8; 12]),
            b"wrap",
            blob,
        )?))
    }
}

// -------------------------------------------- the contract and its power

#[cfg(feature = "test-support")]
#[test]
fn a_conforming_wrapper_passes_every_case() {
    wrap_conformance::run_all(GoodWrap::new);
    assert_eq!(
        wrap_conformance::CASE_COUNT,
        9,
        "CASE_COUNT drifted from what run_all executes"
    );
}

#[cfg(feature = "test-support")]
#[test]
fn an_unauthenticated_wrapper_fails_the_contract() {
    // The failure mode the trait documentation calls unacceptable: "a wrapper
    // that only encrypts without authentication is not acceptable". It
    // round-trips and conceals, so nothing short of a tamper check finds it.
    let w = XorWrap { pad: 0x5A };
    wrap_conformance::round_trip_is_exact(&w);
    wrap_conformance::wrapping_conceals_the_plaintext(&w);

    let caught = catch_unwind(AssertUnwindSafe(|| {
        wrap_conformance::every_single_bit_flip_is_rejected(&w);
    }));
    assert!(
        caught.is_err(),
        "an unauthenticated wrapper passed the tamper case, so the contract \
         does not test authentication"
    );
}

#[cfg(feature = "test-support")]
#[test]
fn a_wrapper_that_stores_plaintext_fails_the_contract() {
    let caught = catch_unwind(AssertUnwindSafe(|| {
        wrap_conformance::wrapping_conceals_the_plaintext(&EchoWrap);
    }));
    assert!(
        caught.is_err(),
        "a wrapper that stores the plaintext passed the concealment case"
    );
}

#[cfg(feature = "test-support")]
#[test]
fn a_wrapper_not_bound_to_its_own_key_fails_the_contract() {
    let caught = catch_unwind(AssertUnwindSafe(|| {
        wrap_conformance::a_blob_from_another_wrapper_is_rejected(&SharedKeyWrap, &SharedKeyWrap);
    }));
    assert!(
        caught.is_err(),
        "two wrappers sharing a key passed the cross-wrapper case; its own \
         control is what must catch that"
    );
}

#[cfg(feature = "test-support")]
#[test]
fn the_core_envelope_grammar_is_enforced_through_a_real_wrapper() {
    wrap_conformance::the_core_rejects_every_envelope_mismatch(&GoodWrap::new(0));
}

// -------------------------------------------------- nonce misuse resistance

#[test]
fn the_counted_seal_never_issues_one_nonce_twice() {
    let key = AeadKey::new([0x42u8; 32]);
    let mut counter = MessageCounter::new(0xFEED);
    let mut seen = std::collections::BTreeSet::new();
    for i in 0..4096u32 {
        let (nonce, ct) = aead::seal_counted(&key, &mut counter, b"ad", &i.to_be_bytes())
            .expect("a fresh counter has values to issue");
        assert!(
            seen.insert(*nonce.as_bytes()),
            "nonce repeated at step {i}, which is the one catastrophic misuse"
        );
        assert_eq!(
            aead::open(&key, &nonce, b"ad", &ct).unwrap(),
            i.to_be_bytes()
        );
    }
    assert_eq!(counter.position(), 4096);
}

#[cfg(feature = "test-support")]
#[test]
fn an_exhausted_counter_fails_closed_in_this_build_profile() {
    // Run in both debug and release by the gate set: an overflow must be a
    // refusal in both, never a wrap to zero. `MessageCounter` uses a checked
    // comparison rather than arithmetic, so there is no debug-only panic and
    // no release-only wrap -- which is exactly what this asserts per profile.
    let key = AeadKey::new([1u8; 32]);
    let mut counter = MessageCounter::at(7, u64::MAX);
    assert!(counter.is_exhausted());
    for attempt in 0..3 {
        assert_eq!(
            aead::seal_counted(&key, &mut counter, b"", b"x"),
            Err(Error::Replay),
            "attempt {attempt} did not fail closed"
        );
        assert_eq!(
            counter.position(),
            u64::MAX,
            "a refusal moved the position, so a retry could wrap to zero"
        );
    }
}

#[cfg(feature = "test-support")]
#[test]
fn the_last_position_is_spent_then_the_counter_refuses_forever() {
    let key = AeadKey::new([2u8; 32]);
    let mut counter = MessageCounter::at(0, u64::MAX - 1);
    let (nonce, _) = aead::seal_counted(&key, &mut counter, b"", b"last").unwrap();
    assert_eq!(nonce, Nonce::from_counter(0, u64::MAX - 1));
    assert!(counter.is_exhausted());
    assert_eq!(
        aead::seal_counted(&key, &mut counter, b"", b"after"),
        Err(Error::Replay)
    );
}

#[test]
fn a_counter_cannot_be_positioned_in_a_default_build() {
    // The restart claim, narrowed to what is actually true: there is no
    // public way to construct a counter at a position unless `test-support`
    // is on, so a restarted process cannot resume one. That is a property of
    // the source, so it is checked against the source -- a feature gate that
    // silently disappeared would otherwise turn the whole restart argument
    // into a comment.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/primitives/aead.rs");
    let text = std::fs::read_to_string(path).expect("readable aead.rs");
    let at = text
        .find("pub const fn at(")
        .expect("`MessageCounter::at` still exists");
    let preceding = &text[..at];
    assert!(
        preceding.contains("#[cfg(any(test, feature = \"test-support\"))]"),
        "`MessageCounter::at` is no longer behind the `test-support` gate, so a \
         default build can position a counter at an arbitrary index and the \
         restart argument in `seal_counted`'s documentation is false"
    );
    // And the gate must be the nearest attribute, not one from far above.
    let gap = &preceding[preceding
        .rfind("#[cfg(any(test, feature = \"test-support\"))]")
        .expect("gate present")..];
    assert!(
        gap.len() < 400,
        "the nearest `test-support` gate is {} bytes above `at`, too far to be \
         the one gating it",
        gap.len()
    );
}
