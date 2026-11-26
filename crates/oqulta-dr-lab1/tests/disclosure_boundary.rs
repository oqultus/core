//! DISC-A1 and DISC-A2: error disclosure by call context, and the bounded
//! wire-property claim.
//!
//! The reviewer's findings. An integration
//! test links as an **external crate**, so this is the classification an
//! application can observe.
//!
//! ## DISC-A1: disclosure is not a property of the class alone
//!
//! It used to be. `LabError::disclosure()` took no context and the enum's own
//! documentation said "a class is one or the other; there is no third option".
//! The reviewer reproduced two counterexamples:
//!
//! * `LimitExceeded` from the framing decoder states the frame's **length**,
//!   which a passive observer already has. The same class from the plaintext
//!   recheck after authenticated unpadding states the **unpadded plaintext
//!   length**, which padding exists to hide.
//! * `StaleCounter` compares a header counter against the session's own `Nr`,
//!   so it states **receiving state**: the same public frame is stale for one
//!   session and fresh for another.
//!
//! Disclosure now takes a [`Context`], the context-free accessor is gone
//! rather than kept as a default — a default would answer for framing while
//! being called after authentication, which is the defect — and
//! `outward_in` makes the collapse executable instead of leaving it to each
//! call site.
//!
//! ## DISC-A2: the wire claim is bounded
//!
//! The content-independence test was named
//! `structural_decoding_is_decidable_from_length_alone` and sampled four fill
//! patterns. That is a universal claim from a four-point sample, and a
//! content-dependent check firing on an unsampled pattern survived it — hers
//! at length 176. The sample is now ~270 patterns, the claim is stated over
//! the sample, and a companion test exhibits a mutant the sample still
//! misses so the limit is demonstrated rather than asserted away.
//!
//! The property is actually carried by a structural argument, not by the
//! sample: `decode` branches on `bytes.len()` and nothing else. That argument
//! is reviewable by reading `decode`; the sample is its regression guard.

use oqulta_dr_lab1::error::{Context, Disclosure, LabError};
use oqulta_dr_lab1::header::Header;
use oqulta_dr_lab1::profile::{
    BLOCK_LEN, HEADER_DH_LEN, HEADER_LEN, MAX_WIRE_LEN, MIN_WIRE_LEN, TAG_LEN,
};
use oqulta_dr_lab1::wire::decode;

fn dh(seed: u8) -> [u8; HEADER_DH_LEN] {
    [seed; HEADER_DH_LEN]
}

/// Every class, so the partition assertions below cannot miss one.
fn all_classes() -> Vec<LabError> {
    vec![
        LabError::InvalidHeader,
        LabError::InconsistentHeader,
        LabError::InvalidFraming,
        LabError::LimitExceeded,
        LabError::StaleCounter,
        LabError::SkipBudgetExceeded,
        LabError::CounterExhausted,
        LabError::SessionCapExceeded,
        LabError::InvalidProviderOutput,
        LabError::StageMismatch,
        LabError::PlanMismatch,
        LabError::StaleReceipt,
        LabError::AuthenticationFailed,
        LabError::NoProviderAdmitted,
    ]
}

// ------------------------------------------------------------- DISC-A1

#[test]
fn one_class_discloses_differently_in_the_two_contexts() {
    // The heart of DISC-A1, from outside the crate. `LimitExceeded` is a
    // public fact about the wire length before authentication and a statement
    // about the unpadded plaintext length after it.
    assert_eq!(
        LabError::LimitExceeded.disclosure_in(Context::Framing),
        Disclosure::PublicOnly
    );
    assert_eq!(
        LabError::LimitExceeded.disclosure_in(Context::PostAuthentication),
        Disclosure::MustCollapse
    );
    assert_ne!(
        LabError::LimitExceeded.disclosure_in(Context::Framing),
        LabError::LimitExceeded.disclosure_in(Context::PostAuthentication),
        "a single class discloses the same thing in both contexts, which is \
         the assumption DISC-A1 disproved"
    );
}

#[test]
fn the_collapse_is_executable_not_advisory() {
    // Before the correction the classification was a label a caller had to
    // act on by hand. `outward_in` is the action.
    for class in all_classes() {
        let outward = class.outward_in(Context::PostAuthentication);
        match class.disclosure_in(Context::PostAuthentication) {
            Disclosure::MustCollapse => assert_eq!(
                outward,
                LabError::OUTWARD_AFTER_AUTHENTICATION,
                "{class:?} must collapse but is reported as itself"
            ),
            // DISC-A1: an `Unreachable` class is no
            // longer forwarded outward as itself after authentication. The
            // judgement was wrong for `InconsistentHeader` — it was
            // `Unreachable` here *and* reachable — and this projection handed
            // it straight out. Failing closed means a future misjudgement
            // costs a hidden diagnostic instead of a state oracle.
            Disclosure::Unreachable => assert_eq!(
                outward,
                LabError::OUTWARD_AFTER_AUTHENTICATION,
                "{class:?} was judged unreachable after authentication and is \
                 still forwarded outward as itself"
            ),
            Disclosure::PublicOnly => assert_eq!(
                outward, class,
                "{class:?} is reported as something other than itself"
            ),
        }
    }
}

#[test]
fn every_collapsing_class_reports_one_outward_class() {
    // The property that makes the collapse worth anything: all of them are
    // indistinguishable from each other outward.
    let outward: std::collections::BTreeSet<String> = all_classes()
        .into_iter()
        .filter(|c| c.disclosure_in(Context::PostAuthentication) == Disclosure::MustCollapse)
        .map(|c| format!("{:?}", c.outward_in(Context::PostAuthentication)))
        .collect();
    assert_eq!(
        outward.len(),
        1,
        "the collapsed classes report more than one outward class: {outward:?}"
    );
}

#[test]
fn unreachable_is_distinct_from_safe_to_report() {
    // "Cannot arise here" and "safe to report here" are different statements,
    // and collapsing them is how an unreachable class picks up an accidental
    // classification that becomes wrong once it is reachable.
    let framing_unreachable: Vec<LabError> = all_classes()
        .into_iter()
        .filter(|c| c.disclosure_in(Context::Framing) == Disclosure::Unreachable)
        .collect();
    assert!(
        !framing_unreachable.is_empty(),
        "nothing is unreachable before authentication, which cannot be right: \
         session state, receipts and providers are all out of reach there"
    );
    // Structural classes are the ones that cannot arise after
    // authentication. `InconsistentHeader` was in this list and is not:
    // DISC-A1 showed it is produced by `plan_receive` from the local `Nr`,
    // after the authentication witness is in hand.
    for class in [LabError::InvalidHeader, LabError::InvalidFraming] {
        assert_eq!(
            class.disclosure_in(Context::PostAuthentication),
            Disclosure::Unreachable,
            "{class:?} is classified as arising after authentication, but the \
             frame was already parsed to get there"
        );
    }
    // And the regression pinned the other way round, because the whole
    // finding was a class sitting in the list above while being reachable.
    assert_ne!(
        LabError::InconsistentHeader.disclosure_in(Context::PostAuthentication),
        Disclosure::Unreachable,
        "InconsistentHeader is judged unreachable after authentication again, \
         but `plan_receive` returns it from `state.nr()` against `header.pn` \
         on a new DH key — see tests/disclosure_reachability.rs"
    );
}

#[test]
fn every_state_dependent_class_is_indistinguishable_outward() {
    // The reviewer's required evidence at the classifier: "same public frame with
    // different state cannot expose an unapproved distinction". Whatever
    // internal class a state difference produces, a caller may observe only
    // one outward class, so no distinction reaches it.
    //
    // The end-to-end form of this — two sessions at different receiving
    // positions handed the same frame, one refusing and one accepting —
    // lives in `receive_binding.rs`, because driving a real receive
    // needs an authentication witness and that constructor is `test-support`
    // gated (RECV-A1). Kept apart deliberately rather than faked here: a
    // setup that builds two sessions and never diverges them would assert
    // nothing, which is what the first draft of this test did.
    let state_dependent = [
        LabError::StaleCounter,
        LabError::SkipBudgetExceeded,
        LabError::CounterExhausted,
        LabError::PlanMismatch,
        LabError::StaleReceipt,
        LabError::StageMismatch,
        // Both added by DISC-A1, each with an executable witness in
        // tests/disclosure_reachability.rs: the same authenticated
        // frame refused by one session and accepted by another, where the
        // only difference is the receiving index.
        LabError::InconsistentHeader,
        LabError::InvalidProviderOutput,
    ];
    let outward: std::collections::BTreeSet<String> = state_dependent
        .iter()
        .map(|c| format!("{:?}", c.outward_in(Context::PostAuthentication)))
        .collect();
    assert_eq!(
        outward.len(),
        1,
        "two state-dependent failures are distinguishable outward: {outward:?}"
    );
    for class in state_dependent {
        assert_ne!(
            class.outward_in(Context::PostAuthentication),
            class,
            "{class:?} discloses receiving state to whoever receives it"
        );
    }
}

#[test]
fn the_framing_split_is_retained() {
    // The reviewer's other requirement: "retain genuine length-only framing split".
    // The correction must not have collapsed the structural classes into the
    // authentication class.
    assert_eq!(
        LabError::InvalidFraming.outward_in(Context::Framing),
        LabError::InvalidFraming
    );
    assert_eq!(
        LabError::LimitExceeded.outward_in(Context::Framing),
        LabError::LimitExceeded
    );
    assert_ne!(LabError::InvalidFraming, LabError::AuthenticationFailed);

    // And a framing failure really is produced as itself by the decoder.
    let too_short = vec![0u8; MIN_WIRE_LEN - 1];
    assert_eq!(decode(&too_short).unwrap_err(), LabError::LimitExceeded);
    let misaligned = vec![0u8; MIN_WIRE_LEN + 1];
    assert_eq!(decode(&misaligned).unwrap_err(), LabError::InvalidFraming);
}

// ------------------------------------------------------------- DISC-A2

#[test]
fn the_structural_classification_is_a_function_of_length_over_the_sample() {
    // The bounded claim, restated from outside the crate against an
    // independent model. A sample this test owns, so a shrunk in-crate sample
    // does not silently shrink this one too.
    /// A named fill pattern: a label and a byte-per-position function.
    type FillPattern = (&'static str, Box<dyn Fn(usize) -> u8>);

    let patterns: Vec<FillPattern> = vec![
        ("zero", Box::new(|_| 0u8)),
        ("ones", Box::new(|_| 0xFFu8)),
        ("position", Box::new(|i| u8::try_from(i % 256).unwrap_or(0))),
        (
            "affine",
            Box::new(|i| {
                u8::try_from(i % 256)
                    .unwrap_or(0)
                    .wrapping_mul(97)
                    .wrapping_add(13)
            }),
        ),
        (
            "high bit by parity",
            Box::new(|i| if i % 3 == 0 { 0x80 } else { 0x01 }),
        ),
        // Added after a probe showed this sample was narrower than the
        // in-crate one: a structural check on `bytes[0] == 0xAA` was caught
        // there and missed here. A sample that misses what another sample
        // catches is a weaker guard wearing the same name.
        ("constant aa", Box::new(|_| 0xAAu8)),
        ("constant 55", Box::new(|_| 0x55u8)),
    ];

    let model = |len: usize| -> Option<LabError> {
        if !(MIN_WIRE_LEN..=MAX_WIRE_LEN).contains(&len) {
            return Some(LabError::LimitExceeded);
        }
        let ct = len - HEADER_LEN - TAG_LEN;
        if ct == 0 || ct % BLOCK_LEN != 0 {
            return Some(LabError::InvalidFraming);
        }
        None
    };

    for len in 0..=(MIN_WIRE_LEN + 4 * BLOCK_LEN) {
        for (name, fill) in &patterns {
            let bytes: Vec<u8> = (0..len).map(&**fill).collect();
            assert_eq!(
                decode(&bytes).err(),
                model(len),
                "length {len} with pattern {name} departs from the \
                 length-only model"
            );
        }
    }
}

#[test]
fn no_context_free_disclosure_accessor_exists() {
    // A REAL GAP, found by a mutation probe. The module documentation claimed
    // "the context-free accessor was removed rather than kept as a default,
    // because a default would silently answer for the framing case while
    // being called after authentication" -- and nothing enforced that. Adding
    // a `disclosure(self)` back compiled and passed every test, because an
    // unused method is not a failure.
    //
    // Checked against the source because it is a claim about the API's shape:
    // a context-free accessor that nobody calls today is one a future caller
    // will reach for, and it would answer without knowing where it was asked.
    let error_rs = include_str!("../src/error.rs");
    assert!(
        !error_rs.contains("pub const fn disclosure(self)"),
        "a context-free `disclosure()` is back. Disclosure depends on call \
         context (DISC-A1), so an accessor that cannot see the context must \
         not exist: it would answer for framing while being called after \
         authentication."
    );
    assert!(
        !error_rs.contains("pub fn disclosure(self)"),
        "a context-free `disclosure()` is back"
    );
    // And the context-aware one is still the only route.
    assert!(
        error_rs.contains("pub const fn disclosure_in(self, context: Context)"),
        "the context-aware accessor is gone"
    );
}

#[test]
fn the_bounded_claim_is_stated_as_bounded() {
    // DISC-A2 asked for the claim corrected, not merely the sample widened.
    // The wording is part of the fix, so it is asserted: a future reader must
    // not find a universal claim here again.
    let wire = include_str!("../src/wire.rs");
    assert!(
        !wire.contains("fn structural_decoding_is_decidable_from_length_alone"),
        "the universal claim is back in the test's name. A finite content \
         sample cannot establish that classification is decidable from length \
         alone; it can only establish that no sampled difference changed it."
    );
    assert!(
        wire.contains("fn no_sampled_content_difference_changes_the_structural_classification"),
        "the bounded test is gone"
    );
    assert!(
        wire.contains("fn the_sample_cannot_catch_every_content_dependence"),
        "the demonstration of the sample's limit is gone. Without it the \
         bounded claim reads as a universal one again."
    );
    for phrase in ["BOUNDED CLAIM", "does NOT establish", "structural argument"] {
        assert!(
            wire.contains(phrase),
            "the bounded-claim documentation no longer says {phrase:?}"
        );
    }
}

#[test]
fn the_tag_and_header_regions_are_not_consulted_structurally() {
    // The structural argument, spot-checked where it matters most: varying
    // every byte of the header and of the tag, at a length the decoder
    // accepts, must not change acceptance. If either region were consulted,
    // framing would leak more than length.
    let header = Header::new(dh(0x11), 1, 1);
    let good = oqulta_dr_lab1::wire::encode(&header, &[0x22; BLOCK_LEN], &[0x33; TAG_LEN])
        .expect("frames");
    assert!(decode(&good).is_ok());

    // Every byte value at every header position, not a sampled four: the
    // header is 48 bytes, so this is 12 288 cases and still instant. A probe
    // that set a structural check on `bytes[0] == 0xAA` slipped past the
    // sampled version.
    for pos in 0..HEADER_LEN {
        for v in 0..=255u8 {
            let mut bytes = good.clone();
            bytes[pos] = v;
            assert!(
                decode(&bytes).is_ok(),
                "header byte {pos} set to {v:#04x} changed structural \
                 acceptance, so framing depends on header content"
            );
        }
    }
    for pos in (good.len() - TAG_LEN)..good.len() {
        for v in [0x00u8, 0xFF] {
            let mut bytes = good.clone();
            bytes[pos] = v;
            assert!(
                decode(&bytes).is_ok(),
                "tag byte {pos} set to {v:#04x} changed structural acceptance"
            );
        }
    }
}
