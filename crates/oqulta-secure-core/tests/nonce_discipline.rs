//! Nonce-counter discipline (DSC-01 deliverable 2).
//!
//! Nonce reuse is the one misuse of ChaCha20-Poly1305 that is immediately
//! catastrophic: a repeated `(key, nonce)` pair leaks the XOR of the two
//! plaintexts and the Poly1305 one-time key, breaking confidentiality and
//! authentication at once. `Nonce::from_counter` can name any pair, so the
//! guard has to be a type the caller cannot misuse by accident.
//!
//! These are properties of [`MessageCounter`] only. Nothing here selects,
//! presumes or implements a pairwise protocol: SC-01 is undecided, and a
//! monotonic counter is a requirement of every candidate profile (Double
//! Ratchet section 3, PQXDH/Triple Ratchet, MLS pairwise) rather than a
//! choice between them.

use std::collections::HashSet;

use oqulta_secure_core::primitives::aead::{MessageCounter, Nonce, NONCE_LEN};
// Only the two exhaustion properties need `Error`, and they are gated below.
#[cfg(feature = "test-support")]
use oqulta_secure_core::Error;

/// Injective packing of a 12-byte nonce into one integer, so the collision
/// set is keyed on the issued bytes and not on anything this test assumes
/// about their layout.
fn pack(n: &Nonce) -> u128 {
    let mut wide = [0u8; 16];
    wide[16 - NONCE_LEN..].copy_from_slice(n.as_bytes());
    u128::from_be_bytes(wide)
}

const STEPS: usize = 1_000_000;

#[test]
fn no_nonce_collision_in_1e6_counter_steps() {
    let mut counter = MessageCounter::new(0x5EC0_0001);
    let mut seen: HashSet<u128> = HashSet::with_capacity(STEPS);
    let mut previous: Option<u128> = None;
    for step in 0..STEPS {
        let nonce = counter.checked_next().expect("counter exhausted early");
        let packed = pack(&nonce);
        assert!(seen.insert(packed), "nonce repeated at step {step}");
        if let Some(prev) = previous {
            assert!(packed > prev, "nonce went backwards at step {step}");
        }
        previous = Some(packed);
    }
    assert_eq!(seen.len(), STEPS);
    assert_eq!(counter.position(), STEPS as u64);
}

#[test]
fn two_counters_on_one_prefix_issue_the_same_nonces() {
    // The reason `MessageCounter` is not `Clone`: two counters over one
    // prefix are a nonce-reuse engine, and no runtime check inside a single
    // counter can see the other one. Separating prefixes is the caller's
    // obligation, and this test records that it is unenforced here.
    let (mut a, mut b) = (MessageCounter::new(9), MessageCounter::new(9));
    for _ in 0..64 {
        assert_eq!(
            a.checked_next().unwrap(),
            b.checked_next().unwrap(),
            "independent counters on one prefix collide, as documented"
        );
    }
}

#[test]
fn distinct_prefixes_never_collide_over_overlapping_counter_ranges() {
    let mut seen: HashSet<u128> = HashSet::new();
    for prefix in [0u32, 1, 0x0100_0000, 0xFFFF_FFFF] {
        let mut counter = MessageCounter::new(prefix);
        for _ in 0..4096 {
            let nonce = counter.checked_next().unwrap();
            assert!(
                seen.insert(pack(&nonce)),
                "prefix {prefix:#x} collided with another prefix"
            );
        }
    }
    assert_eq!(seen.len(), 4 * 4096);
}

#[test]
fn a_fresh_counter_starts_at_zero_and_reports_its_prefix() {
    let counter = MessageCounter::new(0xA1B2_C3D4);
    assert_eq!(counter.position(), 0);
    assert_eq!(counter.prefix(), 0xA1B2_C3D4);
    assert!(!counter.is_exhausted());
}

#[test]
fn issued_nonce_is_prefix_then_counter_big_endian() {
    let mut counter = MessageCounter::new(0x0102_0304);
    for expected in 0u64..4 {
        let nonce = counter.checked_next().unwrap();
        let (prefix_bytes, counter_bytes) = nonce.as_bytes().split_at(4);
        assert_eq!(prefix_bytes, &0x0102_0304u32.to_be_bytes());
        assert_eq!(counter_bytes, &expected.to_be_bytes());
    }
}

// `MessageCounter::at` positions a counter near exhaustion, which no safe
// general rule can do, so it exists only under `test-support`. The two
// exhaustion properties therefore compile only when that feature is on; the
// same assertions also run unconditionally in the crate's own unit tests.
#[cfg(feature = "test-support")]
#[test]
fn counter_wrap_is_replay_error() {
    let mut counter = MessageCounter::at(0x5EC0_0002, u64::MAX);
    assert!(counter.is_exhausted());
    assert_eq!(counter.checked_next(), Err(Error::Replay));
    for _ in 0..8 {
        assert_eq!(
            counter.checked_next(),
            Err(Error::Replay),
            "exhaustion must be permanent"
        );
        assert_eq!(counter.position(), u64::MAX, "position moved after refusal");
    }
}

#[cfg(feature = "test-support")]
#[test]
fn the_last_usable_counter_value_is_issued_and_u64_max_never_is() {
    let mut counter = MessageCounter::at(7, u64::MAX - 1);
    let last = counter.checked_next().unwrap();
    assert_eq!(last, Nonce::from_counter(7, u64::MAX - 1));
    assert!(counter.is_exhausted());
    assert_eq!(counter.checked_next(), Err(Error::Replay));
}

// ---------------------------------------------------------------- not Clone

// Negative trait bound, which Rust cannot state directly: the inherent
// associated constant applies only when `T: Clone`, otherwise the blanket
// trait constant is selected. Probing a type that *is* `Clone` in the same
// test keeps this honest — if the trick silently degraded to always-false,
// the `Nonce` assertion below would fail.
struct CloneProbe<T>(core::marker::PhantomData<T>);

trait MaybeClone {
    const IS_CLONE: bool;
}

impl<T> MaybeClone for CloneProbe<T> {
    const IS_CLONE: bool = false;
}

impl<T: Clone> CloneProbe<T> {
    const IS_CLONE: bool = true;
}

// Compile-time gates: adding `Clone` to `MessageCounter` fails the build,
// which is where that mistake should be caught rather than in a test run.
const _: () = assert!(
    CloneProbe::<Nonce>::IS_CLONE,
    "probe is broken: it cannot see a Clone impl"
);
const _: () = assert!(
    !CloneProbe::<MessageCounter>::IS_CLONE,
    "MessageCounter became Clone: a duplicated counter reissues every nonce"
);

#[test]
fn message_counter_is_not_clonable() {
    // Reported as data so the failure names which probe disagreed, and so
    // the expectation is visible in a test run and not only at compile time.
    let observed = [
        ("Nonce", CloneProbe::<Nonce>::IS_CLONE),
        ("MessageCounter", CloneProbe::<MessageCounter>::IS_CLONE),
    ];
    assert_eq!(
        observed,
        [("Nonce", true), ("MessageCounter", false)],
        "a duplicated counter reissues every nonce it has already issued"
    );
}
