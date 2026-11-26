//! DISC-A1: the two disclosure classifications the reviewer reproduced as wrong, and
//! the executable witnesses that decide them.
//!
//! The reviewer's finding. The previous correction
//! removed the context-free `disclosure()` accessor and fixed `PlanMismatch`,
//! and she verified both. Two classifications were still wrong, and each was
//! wrong in the same way: a class whose value depends on the *receiving
//! session's own index* was labelled as though it depended only on the frame.
//!
//! An integration test links as an **external crate**, so everything below is
//! the API an application sees. Nothing here authenticates anything — the only
//! `Authenticated` constructor is `test-support` gated (RECV-A1) — and no
//! provider is admitted. These are classification and reachability witnesses,
//! not readiness or cryptographic claims.
//!
//! ## Witness 1 — `InconsistentHeader` was `Unreachable` after authentication
//!
//! `plan_receive` decides a new-DH-key receive by comparing `header.pn`
//! against `state.nr()`, and `ReceiveSession::accept` calls it *after* taking
//! the `Authenticated` witness. So the class arises post-authentication, and
//! which way it goes is a fact about the local receiving index. The reviewer used
//! `Nr` 0 against `Nr` 42; one real receive is enough to show the same thing,
//! so this file advances a session by receiving a message rather than
//! reaching for a setter that does not exist.
//!
//! ## Witness 2 — `InvalidProviderOutput` was a `PublicOnly` "build fact"
//!
//! The name says provider. `TentativeReceive::freeze` returns it for
//! `!self.is_ready()`, which is candidate readiness: whether every skipped
//! key the plan expected has been supplied. Two sessions handed the *same*
//! same-chain frame `n` 1 both accept, but the one at `Nr` 0 planned a skip
//! and the one at `Nr` 1 did not, so freezing with no supplied derivations
//! fails for the first and succeeds for the second. Nothing about the build
//! differs between them.
//!
//! `NoProviderAdmitted` stays `PublicOnly`: whether a provider is wired in at
//! all really is the same for every session and every plaintext, and
//! collapsing it would hide a build defect behind an authentication failure.

#![cfg(feature = "test-support")]

use oqulta_dr_lab1::error::{Context, Disclosure, LabError};
use oqulta_dr_lab1::header::Header;
use oqulta_dr_lab1::identity::{Revision, SessionId, SESSION_ID_LEN};
use oqulta_dr_lab1::keys::{ChainKey, MessageKey};
use oqulta_dr_lab1::profile::{HEADER_DH_LEN, KEY_LEN};
use oqulta_dr_lab1::receive::{Authenticated, ReceiveReceipt, ReceiveSession, TentativeReceive};
use oqulta_dr_lab1::wire::{decode, encode};
use zeroize::Zeroizing;

const CHAIN_DH: u8 = 0xD0;
const NEW_DH: u8 = 0xE1;

fn sid(seed: u8) -> SessionId {
    SessionId::new([seed; SESSION_ID_LEN])
}
fn dh(seed: u8) -> [u8; HEADER_DH_LEN] {
    [seed; HEADER_DH_LEN]
}
fn ck(seed: u8) -> ChainKey {
    ChainKey::new([seed; KEY_LEN])
}
fn mk(seed: u8) -> MessageKey {
    MessageKey::new([seed; KEY_LEN])
}

/// A receiving session with an open chain, an identity and a revision.
fn session(seed: u8, revision: u64) -> ReceiveSession {
    ReceiveSession::with_chain(dh(CHAIN_DH), ck(0xC0))
        .with_identity(sid(seed), Revision::new(revision))
}

/// An authenticated witness for `header`, standing in for a MAC provider's
/// success. Authenticates nothing: there is no provider.
fn accept(s: &ReceiveSession, header: &Header, body: &[u8]) -> Result<TentativeReceive, LabError> {
    let framed = encode(header, body, &[0x7A; 32]).expect("frames");
    let frame = decode(&framed).expect("decodes");
    s.accept(
        Authenticated::unchecked_for_test(s.session(), &frame, &[]).expect("witness"),
        false,
    )
}

/// Supply every key the plan expects, so the candidate becomes ready.
fn make_ready(candidate: &mut TentativeReceive) {
    let ids: Vec<_> = candidate.expected_skipped_ids().to_vec();
    for (offset, id) in ids.iter().enumerate() {
        candidate
            .retain_derived(
                *id,
                mk(0x90_u8.wrapping_add(u8::try_from(offset).unwrap_or(0))),
            )
            .expect("retains");
    }
}

/// Receive one message at index 0, returning the session advanced to `Nr` 1.
///
/// The only way to move `Nr` through the public API, which is the point: the
/// advanced state is reached by doing the thing, not by constructing it.
fn advanced_by_one(seed: u8, revision: u64) -> ReceiveSession {
    let s = session(seed, revision);
    let header = Header::new(dh(CHAIN_DH), 0, 0);
    let mut candidate = accept(&s, &header, &[0xC1; 16]).expect("accepts index 0");
    make_ready(&mut candidate);
    candidate.freeze(&s, None).expect("freezes");
    let token = candidate.token();
    let receipt = ReceiveReceipt::for_receive(token, Revision::new(revision + 1));
    let (_plaintext, released) = candidate
        .release(
            session(seed, revision),
            Zeroizing::new(b"body".to_vec()),
            receipt,
        )
        .expect("releases");
    assert_eq!(released.nr().get(), 1, "the fixture did not advance Nr");
    released
}

// ------------------------------------------------- witness 1: reachability

#[test]
fn inconsistent_header_arises_after_authentication_and_depends_on_nr() {
    // The same authenticated frame, presented to two sessions that differ
    // only in their receiving index.
    let frame = Header::new(dh(NEW_DH), 0, 0);

    let fresh = session(0xA1, 10);
    assert_eq!(fresh.nr().get(), 0);
    accept(&fresh, &frame, &[0xC1; 16]).expect("a new DH key with pn 0 is fine at Nr 0");

    let advanced = advanced_by_one(0xA1, 10);
    let refused = accept(&advanced, &frame, &[0xC1; 16])
        .expect_err("pn below Nr on a new DH key must be refused");
    assert_eq!(
        refused,
        LabError::InconsistentHeader,
        "the originating path changed; this witness is about the class \
         `plan_receive` returns when `state.nr()` is behind `header.pn`"
    );
}

#[test]
fn inconsistent_header_collapses_after_authentication() {
    // The reviewer: "collapse state-dependent InconsistentHeader". It was
    // `Unreachable` after authentication, and `outward_in` forwarded
    // `Unreachable` unchanged, so the outward projection exposed exactly the
    // receiving-state distinction witness 1 demonstrates.
    assert_eq!(
        LabError::InconsistentHeader.disclosure_in(Context::PostAuthentication),
        Disclosure::MustCollapse,
    );
    assert_eq!(
        LabError::InconsistentHeader.outward_in(Context::PostAuthentication),
        LabError::OUTWARD_AFTER_AUTHENTICATION,
        "the receiving-index distinction reaches a caller again"
    );
    // The framing side is untouched: before authentication the same class is
    // a statement about bytes a passive observer already holds.
    assert_eq!(
        LabError::InconsistentHeader.disclosure_in(Context::Framing),
        Disclosure::PublicOnly,
    );
    assert_eq!(
        LabError::InconsistentHeader.outward_in(Context::Framing),
        LabError::InconsistentHeader,
        "the length-only framing split was collapsed, which the ruling keeps"
    );
}

// ------------------------------------------------- witness 2: readiness

#[test]
fn invalid_provider_output_reports_candidate_readiness_not_a_build_fact() {
    // Same frame, same build, no provider on either side. The only
    // difference is where each session's chain stands.
    let header = Header::new(dh(CHAIN_DH), 0, 1);

    let fresh = session(0xB2, 20);
    let mut planned_a_skip = accept(&fresh, &header, &[0xC1; 16]).expect("accepts");
    assert!(
        !planned_a_skip.expected_skipped_ids().is_empty(),
        "at Nr 0 a frame at n 1 must plan one skipped key"
    );
    assert!(!planned_a_skip.is_ready());
    let refused = planned_a_skip
        .freeze(&fresh, None)
        .expect_err("freezing an unready candidate must be refused");
    assert_eq!(
        refused,
        LabError::InvalidProviderOutput,
        "the originating path changed; this witness is about the class \
         `freeze` returns for `!is_ready()`"
    );

    let advanced = advanced_by_one(0xB2, 20);
    let mut planned_no_skip = accept(&advanced, &header, &[0xC1; 16]).expect("accepts");
    assert!(
        planned_no_skip.expected_skipped_ids().is_empty(),
        "at Nr 1 a frame at n 1 skips nothing"
    );
    assert!(planned_no_skip.is_ready());
    planned_no_skip
        .freeze(&advanced, None)
        .expect("a ready candidate freezes with no supplied derivations");
}

#[test]
fn invalid_provider_output_collapses_after_authentication() {
    assert_eq!(
        LabError::InvalidProviderOutput.disclosure_in(Context::PostAuthentication),
        Disclosure::MustCollapse,
        "a readiness class is classified as a build fact again"
    );
    assert_eq!(
        LabError::InvalidProviderOutput.outward_in(Context::PostAuthentication),
        LabError::OUTWARD_AFTER_AUTHENTICATION,
    );
}

#[test]
fn the_surviving_build_fact_stays_distinct() {
    // The correction narrows the exception rather than deleting it. Whether a
    // provider is wired in at all does not vary by session, and collapsing it
    // would hide a build defect behind an authentication failure.
    assert_eq!(
        LabError::NoProviderAdmitted.disclosure_in(Context::PostAuthentication),
        Disclosure::PublicOnly,
    );
    assert_eq!(
        LabError::NoProviderAdmitted.outward_in(Context::PostAuthentication),
        LabError::NoProviderAdmitted,
    );
}

// ------------------------------------------------- preserved controls

#[test]
fn the_positive_framing_and_plan_mismatch_controls_are_preserved() {
    // The reviewer's instruction: "preserve positive framing/PlanMismatch controls".
    // Asserted here as well as in disclosure_boundary.rs so that a
    // change to this correction cannot quietly take them with it.
    for class in [
        LabError::InvalidHeader,
        LabError::InconsistentHeader,
        LabError::InvalidFraming,
        LabError::LimitExceeded,
    ] {
        assert_eq!(
            class.disclosure_in(Context::Framing),
            Disclosure::PublicOnly,
            "{class:?} left the length-only framing split"
        );
        assert_eq!(
            class.outward_in(Context::Framing),
            class,
            "{class:?} is no longer reported as itself before authentication"
        );
    }
    // The PlanMismatch correction the reviewer verified at b532efae, pinned so this
    // change cannot regress it.
    assert_eq!(
        LabError::PlanMismatch.disclosure_in(Context::PostAuthentication),
        Disclosure::MustCollapse,
    );
    assert_eq!(
        LabError::PlanMismatch.outward_in(Context::PostAuthentication),
        LabError::OUTWARD_AFTER_AUTHENTICATION,
    );
}
