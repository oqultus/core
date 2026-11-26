//! RECV-A2 and RECV-A3: commit-receipt binding and candidate immutability on
//! the receiving half.
//!
//! The reviewer's findings, with the acceptance criteria from
//! the 2026-10-19 project decision. An integration test links as an
//! **external crate**, so this is the API an application sees. Sequencing and
//! binding only: no provider is admitted, every key is synthetic, and nothing
//! here is a readiness claim.
//!
//! ## What was wrong
//!
//! **RECV-A2.** `ReceiveToken` was `ReceiveToken(u64)` carrying `header.n`
//! alone, and `release` ignored the receipt's revision entirely. A receipt
//! minted for session A's message at index 5 released session B's at index 5,
//! and a spent receipt could be replayed.
//!
//! **RECV-A3.** `projected_receive_half`, `commit_record` and `release` each
//! took `current: &ReceiveSession` and `new_chain_key` as *separate*
//! parameters. Nothing tied them together, so a record could be committed for
//! state X under chain key K and then released against state Y under K' —
//! releasing a state that was never made durable. `projected_receive_half`
//! has been removed rather than left public, because a method that takes
//! fresh state and key keeps the hazard reachable no matter what `release`
//! does.
//!
//! The replacement is a frozen candidate: [`TentativeReceive::seal`] fixes the
//! post-state once, `commit_record` serialises exactly that and takes no state
//! or key argument, and `release` reproduces precisely the frozen candidate —
//! refusing any session that does not match what was frozen against, byte for
//! byte.

// Requires `test-support`: the only `Authenticated` constructor is gated
// there, because no provider is admitted and a default build must not be able
// to mint an authentication witness at all (RECV-A1). An integration test is
// an external crate, so `cfg(test)` does not reach it — only the feature
// does. Without the feature this file compiles to nothing, which is correct:
// there is no witness to test.
#![cfg(feature = "test-support")]

use oqulta_dr_lab1::error::LabError;
use oqulta_dr_lab1::header::Header;
use oqulta_dr_lab1::identity::{Revision, SessionId, SESSION_ID_LEN};
use oqulta_dr_lab1::keys::{ChainKey, MessageKey, RootKey};
use oqulta_dr_lab1::profile::{HEADER_DH_LEN, KEY_LEN};
use oqulta_dr_lab1::receive::{Authenticated, ReceiveReceipt, ReceiveSession, TentativeReceive};
use oqulta_dr_lab1::send::SendState;
use oqulta_dr_lab1::wire::{decode, encode};
use zeroize::Zeroizing;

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

/// A receiving session with an open chain, a real identity and a revision.
///
/// `SkippedKeys` is deliberately not `Clone`, so two identical sessions are
/// built rather than copied — which is also what makes the byte-equality
/// check in `release` meaningful: it compares state, not object identity.
fn session(seed: u8, revision: u64) -> ReceiveSession {
    ReceiveSession::with_chain(dh(0xD0), ck(0xC0)).with_identity(sid(seed), Revision::new(revision))
}

/// An authenticated witness for `header`, standing in for a MAC provider's
/// success. Authenticates nothing: there is no provider.
fn witness(header: &Header, body: &[u8]) -> Vec<u8> {
    encode(header, body, &[0x7A; 32]).expect("frames")
}

/// Accept a frame and supply every key the plan expects.
fn ready_candidate(s: &ReceiveSession, header: &Header, body: &[u8]) -> TentativeReceive {
    let framed = witness(header, body);
    let frame = decode(&framed).expect("decodes");
    let mut candidate = s
        .accept(
            Authenticated::unchecked_for_test(s.session(), &frame, &[]).expect("witness"),
            false,
        )
        .expect("accepts");
    let ids: Vec<_> = candidate.expected_skipped_ids().to_vec();
    for (offset, id) in ids.iter().enumerate() {
        candidate
            .retain_derived(
                *id,
                mk(0x90_u8.wrapping_add(u8::try_from(offset).unwrap_or(0))),
            )
            .expect("retains");
    }
    candidate
}

fn receipt_for(candidate: &TentativeReceive) -> ReceiveReceipt {
    let token = candidate.token();
    ReceiveReceipt::for_receive(token, Revision::new(token.parent_revision().get() + 1))
}

// ------------------------------------------------------------- RECV-A2

#[test]
fn a_receipt_is_bound_to_one_frame_in_one_session() {
    let s = session(0xA1, 10);
    let header = Header::new(dh(0xD0), 0, 0);
    let mut candidate = ready_candidate(&s, &header, &[0xC1; 16]);

    let token = candidate.token();
    assert_eq!(token.session(), sid(0xA1));
    assert_eq!(token.parent_revision(), Revision::new(10));

    candidate.freeze(&s, None).expect("seals");
    let receipt = receipt_for(&candidate);
    let (plaintext, released) = candidate
        .release(session(0xA1, 10), Zeroizing::new(b"body".to_vec()), receipt)
        .expect("releases");
    assert_eq!(plaintext.as_slice(), b"body");
    assert_eq!(released.nr().get(), 1, "Nr must be n + 1");
    assert_eq!(released.revision(), Revision::new(11), "revision binding");
    assert_ne!(released.generation(), s.generation(), "lineage advanced");
}

#[test]
fn a_receipt_from_another_session_is_refused() {
    // The headline RECV-A2 defect: before the fix both tokens were
    // `ReceiveToken(0)` and this release succeeded.
    let a = session(0xA1, 5);
    let b = session(0xB2, 5);
    let header = Header::new(dh(0xD0), 0, 0);

    let mut for_a = ready_candidate(&a, &header, &[0xC1; 16]);
    let for_b = ready_candidate(&b, &header, &[0xC1; 16]);
    assert_ne!(
        for_a.token(),
        for_b.token(),
        "two sessions receiving the same frame minted interchangeable tokens"
    );

    for_a.freeze(&a, None).expect("seals");
    assert_eq!(
        for_a
            .release(
                session(0xA1, 5),
                Zeroizing::new(Vec::new()),
                receipt_for(&for_b)
            )
            .unwrap_err(),
        LabError::StageMismatch,
        "session A's receive was released by session B's receipt"
    );
}

#[test]
fn a_receipt_for_a_different_frame_is_refused() {
    let s = session(0xA1, 1);
    let mut mine = ready_candidate(&s, &Header::new(dh(0xD0), 0, 0), &[0xC1; 16]);
    mine.freeze(&s, None).expect("seals");

    // Every component of the frame context is load-bearing: a different dh,
    // pn, n, or body length is a different receive.
    for (what, header, body) in [
        ("a later index", Header::new(dh(0xD0), 0, 1), vec![0xC1; 16]),
        (
            "a different pn",
            Header::new(dh(0xD0), 9, 0),
            vec![0xC1; 16],
        ),
        (
            "a different dh",
            Header::new(dh(0xE2), 0, 0),
            vec![0xC1; 16],
        ),
        ("a longer body", Header::new(dh(0xD0), 0, 0), vec![0xC1; 32]),
    ] {
        let other = ready_candidate(&s, &header, &body);
        assert_ne!(
            mine.token(),
            other.token(),
            "{what} produced the same token"
        );
    }
}

#[test]
fn a_receipt_that_does_not_advance_the_revision_is_refused() {
    let s = session(0xA1, 7);
    for stale in [0u64, 1, 6, 7] {
        let header = Header::new(dh(0xD0), 0, 0);
        let mut candidate = ready_candidate(&s, &header, &[0xC1; 16]);
        candidate.freeze(&s, None).expect("seals");
        let token = candidate.token();
        assert_eq!(
            candidate
                .release(
                    session(0xA1, 7),
                    Zeroizing::new(Vec::new()),
                    ReceiveReceipt::for_receive(token, Revision::new(stale))
                )
                .unwrap_err(),
            LabError::StaleReceipt,
            "a receipt at revision {stale} was accepted against parent 7"
        );
    }
}

#[test]
fn a_spent_receipt_cannot_be_replayed_against_a_later_receive() {
    let s = session(0xA1, 1);
    let mut first = ready_candidate(&s, &Header::new(dh(0xD0), 0, 0), &[0xC1; 16]);
    first.freeze(&s, None).expect("seals");
    let spent = receipt_for(&first);
    let (_pt, after) = first
        .release(session(0xA1, 1), Zeroizing::new(Vec::new()), spent)
        .expect("releases");
    assert_eq!(after.revision(), Revision::new(2));

    // The next receive is a different candidate in a later generation, so the
    // spent receipt names neither it nor a revision that advances.
    let mut second = ready_candidate(&after, &Header::new(dh(0xD0), 0, 1), &[0xC1; 16]);
    second.freeze(&after, None).expect("seals");
    assert_eq!(
        second
            .release(session(0xA1, 2), Zeroizing::new(Vec::new()), spent)
            .unwrap_err(),
        LabError::StageMismatch,
        "a spent receipt released a later receive"
    );
}

#[test]
fn a_released_candidate_cannot_be_released_again() {
    // Enforced by the type: `release` consumes the candidate.
    let s = session(0xA1, 1);
    let mut candidate = ready_candidate(&s, &Header::new(dh(0xD0), 0, 0), &[0xC1; 16]);
    candidate.freeze(&s, None).expect("seals");
    let receipt = receipt_for(&candidate);
    let _ = candidate
        .release(session(0xA1, 1), Zeroizing::new(Vec::new()), receipt)
        .expect("releases");

    // candidate.release(...);
    //   error[E0382]: use of moved value: `candidate`
    // Verified on 2026-10-19 by uncommenting it.
}

// ------------------------------------------------------------- RECV-A3

#[test]
fn release_refuses_a_session_other_than_the_one_sealed_against() {
    // The RECV-A3 defect, directly: commit for one state, release against
    // another. The frozen candidate records the state it was computed from,
    // and release compares the session it is handed byte for byte.
    let s = session(0xA1, 1);
    let mut candidate = ready_candidate(&s, &Header::new(dh(0xD0), 0, 3), &[0xC1; 16]);
    candidate.freeze(&s, None).expect("seals");
    let receipt = receipt_for(&candidate);

    // A session of the same identity and revision but a different receiving
    // position is a different state, and must not be substituted.
    let elsewhere =
        ReceiveSession::with_chain(dh(0xE2), ck(0xC0)).with_identity(sid(0xA1), Revision::new(1));
    assert_eq!(
        candidate
            .release(elsewhere, Zeroizing::new(Vec::new()), receipt)
            .unwrap_err(),
        LabError::StageMismatch,
        "a record committed for one state was released against another"
    );
}

#[test]
fn the_committed_record_and_the_released_state_are_the_same_bytes() {
    // The equality RECV-A3 names. `release` asserts it internally too, so
    // this is the external statement of the same property: what was made
    // durable is what the session ends up in.
    let s = session(0xA1, 4);
    let mut candidate = ready_candidate(&s, &Header::new(dh(0xD0), 0, 2), &[0xC1; 16]);
    candidate.freeze(&s, None).expect("seals");
    let frozen_bytes = candidate.frozen_receive_half().expect("frozen").to_vec();

    let receipt = receipt_for(&candidate);
    let (_pt, released) = candidate
        .release(session(0xA1, 4), Zeroizing::new(Vec::new()), receipt)
        .expect("releases");
    assert_eq!(
        released.serialise().to_vec(),
        frozen_bytes,
        "the durable record describes a state the session is not in"
    );
}

#[test]
fn a_new_chains_key_comes_from_the_seal_not_from_release() {
    // Before the fix, `release` took `new_chain_key` as a parameter, so the
    // released state could adopt a key the committed record never described.
    // `release` has no such parameter now; the key is whatever was frozen.
    let s = session(0xA1, 1);
    let header = Header::new(dh(0xE2), 0, 0); // a new chain
    let mut candidate = ready_candidate(&s, &header, &[0xC1; 16]);

    // Sealing a new chain without its key is refused outright.
    assert_eq!(
        candidate.freeze(&s, None).unwrap_err(),
        LabError::InvalidProviderOutput
    );
    assert!(!candidate.is_frozen());

    // With the key, the projection fixes it, and the released state carries
    // exactly that one.
    candidate.freeze(&s, Some(ck(0xEE))).expect("seals");
    let frozen_bytes = candidate.frozen_receive_half().expect("frozen").to_vec();
    let receipt = receipt_for(&candidate);
    let (_pt, released) = candidate
        .release(session(0xA1, 1), Zeroizing::new(Vec::new()), receipt)
        .expect("releases");
    assert_eq!(released.serialise().to_vec(), frozen_bytes);
    assert_eq!(released.ratchet_public(), Some(&dh(0xE2)));
}

#[test]
fn an_unfrozen_candidate_can_neither_commit_nor_release() {
    let s = session(0xA1, 1);
    let candidate = ready_candidate(&s, &Header::new(dh(0xD0), 0, 0), &[0xC1; 16]);
    assert!(!candidate.is_frozen());
    assert_eq!(
        candidate.frozen_receive_half().unwrap_err(),
        LabError::StageMismatch
    );

    let send = SendState::new_chain(sid(0xA1), dh(0xD0), ck(0x01));
    assert_eq!(
        candidate
            .commit_record(&RootKey::new([0x30; KEY_LEN]), &send)
            .unwrap_err(),
        LabError::StageMismatch,
        "an unfrozen candidate produced a commit record"
    );
}

#[test]
fn a_candidate_cannot_be_sealed_twice() {
    // A second seal would be a second candidate, and which one a later
    // receipt refers to would be ambiguous.
    let s = session(0xA1, 1);
    let mut candidate = ready_candidate(&s, &Header::new(dh(0xD0), 0, 0), &[0xC1; 16]);
    candidate.freeze(&s, None).expect("seals once");
    assert_eq!(
        candidate.freeze(&s, None).unwrap_err(),
        LabError::StageMismatch
    );
}

#[test]
fn freezing_against_a_foreign_session_is_refused() {
    // The candidate captured its session's identity at `accept`, so it
    // cannot be frozen against a different session's state even before a
    // receipt exists.
    let a = session(0xA1, 1);
    let mut candidate = ready_candidate(&a, &Header::new(dh(0xD0), 0, 0), &[0xC1; 16]);
    assert_eq!(
        candidate.freeze(&session(0xB2, 1), None).unwrap_err(),
        LabError::StageMismatch
    );
}

#[test]
fn an_uncertain_commit_can_be_retried_with_identical_bytes() {
    // Doc 23 and the reviewer's Q1 ruling: retain the exact candidate and retry
    // without fresh derivation. `commit_record` takes `&self` and reads only
    // the frozen projection, so repeated calls are byte-identical.
    let s = session(0xA1, 1);
    let mut candidate = ready_candidate(&s, &Header::new(dh(0xD0), 0, 0), &[0xC1; 16]);
    candidate.freeze(&s, None).expect("seals");
    let send = SendState::new_chain(sid(0xA1), dh(0xD0), ck(0x01));
    let root = RootKey::new([0x30; KEY_LEN]);

    let first = candidate
        .commit_record(&root, &send)
        .expect("record")
        .to_vec();
    let again = candidate
        .commit_record(&root, &send)
        .expect("record")
        .to_vec();
    assert_eq!(first, again, "a retry produced different bytes");

    // Still releasable, so retrying costs nothing.
    let receipt = receipt_for(&candidate);
    assert!(candidate
        .release(session(0xA1, 1), Zeroizing::new(Vec::new()), receipt)
        .is_ok());
}

#[test]
fn dropping_a_candidate_changes_nothing() {
    let s = session(0xA1, 1);
    {
        let mut abandoned = ready_candidate(&s, &Header::new(dh(0xD0), 0, 5), &[0xC1; 16]);
        abandoned.freeze(&s, None).expect("seals");
    }
    // The session is untouched: still at index 0, still retaining nothing.
    assert_eq!(s.nr().get(), 0);
    assert_eq!(s.skipped().len(), 0);
    assert_eq!(s.revision(), Revision::new(1));
}

// ------------------------------------------------- DISC-A1, end to end

#[test]
fn the_same_frame_against_different_state_yields_different_internal_classes() {
    // DISC-A1's state counterexample driven through the real receive path,
    // which is only possible here because minting a witness needs
    // `test-support` (RECV-A1).
    //
    // Two sessions that differ only in how far they have advanced. The same
    // public frame is answerable by one and stale for the other, so the
    // *internal* classes differ — which is exactly why the outward class
    // must not. The outward side is asserted in
    // `disclosure_boundary.rs`; this test establishes that the state
    // difference is real and observable internally, so that assertion is not
    // about a situation which never arises.
    use oqulta_dr_lab1::error::{Context, Disclosure};

    let fresh = session(0xA1, 1);
    let header = Header::new(dh(0xD0), 0, 0);

    // The fresh session accepts index 0.
    let candidate = ready_candidate(&fresh, &header, &[0xC1; 16]);
    assert_eq!(candidate.token().parent_revision(), Revision::new(1));

    // Advance a second session past index 0 by actually committing a receive.
    let advanced = {
        let s = session(0xA1, 1);
        let mut c = ready_candidate(&s, &header, &[0xC1; 16]);
        c.freeze(&s, None).expect("freezes");
        let receipt = receipt_for(&c);
        let (_pt, after) = c
            .release(session(0xA1, 1), Zeroizing::new(Vec::new()), receipt)
            .expect("releases");
        assert_eq!(after.nr().get(), 1, "the session advanced past index 0");
        after
    };

    // The same frame, now stale: index 0 is consumed and nothing is retained.
    let framed = witness(&header, &[0xC1; 16]);
    let frame = decode(&framed).expect("decodes");
    let stale = advanced
        .accept(
            Authenticated::unchecked_for_test(advanced.session(), &frame, &[]).expect("witness"),
            false,
        )
        .expect_err("a consumed index with no retained key must refuse");
    assert_eq!(
        stale,
        LabError::StaleCounter,
        "the state difference did not produce the class DISC-A1 is about"
    );

    // That class is state-dependent, so it must not be reported as itself.
    assert_eq!(
        stale.disclosure_in(Context::PostAuthentication),
        Disclosure::MustCollapse
    );
    assert_eq!(
        stale.outward_in(Context::PostAuthentication),
        LabError::OUTWARD_AFTER_AUTHENTICATION,
        "the same public frame discloses whether this session already \
         consumed that index"
    );

    // And the fresh session really does accept the same frame, so the two
    // outcomes genuinely diverge on state alone.
    assert!(!candidate.is_frozen());
    assert_eq!(candidate.token().session(), fresh.session());
}
