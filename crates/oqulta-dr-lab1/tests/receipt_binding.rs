//! SEND-A1 and SEND-A2: commit-receipt binding on the sending half.
//!
//! The reviewer's findings with the acceptance criteria named
//! in the 2026-10-19 project decision: candidate identity, session identity,
//! revision binding, receipt authenticity, and refusal of stale, replayed,
//! wrong-session and wrong-revision receipts.
//!
//! An integration test links as an **external crate**, so this is the API an
//! application sees. What it exercises is sequencing and binding only: this
//! crate still admits no cryptographic provider, every key below is synthetic
//! bytes, and nothing here is a readiness claim of any kind.
//!
//! ## What was wrong
//!
//! `StageToken` was `StageToken(u64)` carrying the chain index alone, and
//! `release` compared only that token — ignoring the receipt's revision
//! entirely. Two consequences, both reachable from this file's vantage point:
//! a receipt minted for session A's message 5 released session B's message 5,
//! and a receipt could be replayed because nothing required a commit to
//! advance the store revision.
//!
//! ## What is closed, and what is not
//!
//! SEND-A1 is closed: the token binds session, generation, index and parent
//! revision, and `release` checks both the token and that the receipt
//! advances past the parent revision.
//!
//! SEND-A2 is **partly** closed, and the residual is demonstrated rather than
//! hidden — see `a_superseded_state_can_still_stage_which_is_the_send_a2_residual`
//! at the end of this file.

use oqulta_dr_lab1::error::LabError;
use oqulta_dr_lab1::identity::{Revision, SessionId, SESSION_ID_LEN};
use oqulta_dr_lab1::keys::ChainKey;
use oqulta_dr_lab1::profile::{HEADER_DH_LEN, KEY_LEN};
use oqulta_dr_lab1::send::{DurabilityReceipt, SendState, StageToken};

fn sid(seed: u8) -> SessionId {
    SessionId::new([seed; SESSION_ID_LEN])
}
fn dh(seed: u8) -> [u8; HEADER_DH_LEN] {
    [seed; HEADER_DH_LEN]
}
fn ck(seed: u8) -> ChainKey {
    ChainKey::new([seed; KEY_LEN])
}

/// A session at `revision`, which is what a store would report on load.
fn session(seed: u8, revision: u64) -> SendState {
    SendState::new_chain(sid(seed), dh(0xD0), ck(0x01)).at_revision(Revision::new(revision))
}

/// The receipt a conforming store would produce: this candidate, at the next
/// revision after its parent.
fn good_receipt_for(token: StageToken) -> DurabilityReceipt {
    DurabilityReceipt::for_stage(token, Revision::new(token.parent_revision().get() + 1))
}

// ------------------------------------------------- candidate identity

#[test]
fn a_receipt_is_bound_to_one_candidate_and_releases_only_that_one() {
    let state = session(0xA1, 10);
    let staged = state.stage(ck(0x02)).expect("stages");

    // The token names this candidate completely.
    let token = staged.token();
    assert_eq!(token.session(), sid(0xA1));
    assert_eq!(token.parent_revision(), Revision::new(10));

    let (header, next) = staged.release(good_receipt_for(token)).expect("releases");
    assert_eq!(header.n, 0);
    // The released state records the revision the receipt asserted, not the
    // parent's: that is the revision binding.
    assert_eq!(next.revision(), Revision::new(11));
    // And it occupies the next lineage point.
    assert_ne!(next.generation(), state.generation());
}

#[test]
fn a_receipt_for_a_different_index_is_refused() {
    // Same session, same generation, different candidate.
    let state = session(0xA1, 1);
    let first = state.stage(ck(0x02)).expect("stages");
    let first_token = first.token();
    let (_h, advanced) = first
        .release(good_receipt_for(first_token))
        .expect("releases");

    let second = advanced.stage(ck(0x03)).expect("stages");
    assert_eq!(
        second.release(good_receipt_for(first_token)).unwrap_err(),
        LabError::StageMismatch,
        "a receipt for index 0 released the candidate at index 1"
    );
}

// --------------------------------------------------- session identity

#[test]
fn a_receipt_from_another_session_is_refused() {
    // The headline SEND-A1 defect: before the fix both tokens were
    // `StageToken(0)` and this release succeeded.
    let a = session(0xA1, 5);
    let b = session(0xB2, 5);
    let staged_a = a.stage(ck(0x02)).expect("stages");
    let staged_b = b.stage(ck(0x02)).expect("stages");

    assert_ne!(
        staged_a.token(),
        staged_b.token(),
        "two sessions at the same index minted interchangeable tokens"
    );
    let token_b = staged_b.token();
    assert_eq!(
        staged_a.release(good_receipt_for(token_b)).unwrap_err(),
        LabError::StageMismatch,
        "session A's candidate was released by session B's receipt"
    );
}

#[test]
fn two_sessions_differing_only_in_identity_still_mint_distinct_tokens() {
    // Same chain key, same ratchet key, same index, same revision: identity
    // is the only difference, and it must be enough.
    let a = SendState::new_chain(sid(0x01), dh(0xEE), ck(0x77)).at_revision(Revision::new(3));
    let b = SendState::new_chain(sid(0x02), dh(0xEE), ck(0x77)).at_revision(Revision::new(3));
    let ta = a.stage(ck(0x88)).expect("stages").token();
    let tb = b.stage(ck(0x88)).expect("stages").token();
    assert_ne!(ta, tb);
    assert_eq!(ta.session(), sid(0x01));
    assert_eq!(tb.session(), sid(0x02));
}

// -------------------------------------------- revision / stale refusal

#[test]
fn a_receipt_that_does_not_advance_the_revision_is_refused() {
    let state = session(0xA1, 7);
    for stale in [0u64, 1, 6, 7] {
        let staged = state.stage(ck(0x02)).expect("stages");
        let token = staged.token();
        assert_eq!(
            staged
                .release(DurabilityReceipt::for_stage(token, Revision::new(stale)))
                .unwrap_err(),
            LabError::StaleReceipt,
            "a receipt at revision {stale} was accepted against parent 7"
        );
    }
    // Anything strictly newer is fresh proof.
    let staged = state.stage(ck(0x02)).expect("stages");
    let token = staged.token();
    let (_h, next) = staged
        .release(DurabilityReceipt::for_stage(token, Revision::new(8)))
        .expect("a newer revision is accepted");
    assert_eq!(next.revision(), Revision::new(8));
}

#[test]
fn the_refusal_classes_are_distinguishable() {
    // A wrong candidate and a stale revision are different failures and must
    // not be collapsed: one is a caller or coordinator bug, the other is a
    // receipt that proves nothing new. Both are public-only facts, so telling
    // them apart is no oracle.
    let state = session(0xA1, 2);

    let staged = state.stage(ck(0x02)).expect("stages");
    let token = staged.token();
    assert_eq!(
        staged
            .release(DurabilityReceipt::for_stage(token, Revision::new(2)))
            .unwrap_err(),
        LabError::StaleReceipt
    );

    let other = session(0xB2, 2);
    let staged = state.stage(ck(0x02)).expect("stages");
    let foreign = other.stage(ck(0x02)).expect("stages").token();
    assert_eq!(
        staged.release(good_receipt_for(foreign)).unwrap_err(),
        LabError::StageMismatch
    );
}

// --------------------------------------------------------- replay

#[test]
fn a_released_candidate_cannot_be_released_again() {
    // Enforced by the type: `release` consumes the candidate, so there is no
    // second call to make. Asserted by construction below — the commented
    // line does not compile, which is the strongest form this can take.
    let state = session(0xA1, 1);
    let staged = state.stage(ck(0x02)).expect("stages");
    let token = staged.token();
    let (_header, _next) = staged.release(good_receipt_for(token)).expect("releases");

    // staged.release(good_receipt_for(token));
    //   error[E0382]: use of moved value: `staged`
    //
    // Verified empirically on 2026-10-19 by uncommenting it.
}

#[test]
fn replaying_a_receipt_against_a_later_candidate_is_refused_twice_over() {
    // A replayed receipt fails on BOTH checks, which is the belt-and-braces
    // the two refusals give: its token names an older candidate, and its
    // revision no longer advances past the new parent.
    let state = session(0xA1, 1);
    let first = state.stage(ck(0x02)).expect("stages");
    let used_token = first.token();
    let used = good_receipt_for(used_token);
    let (_h, advanced) = first.release(used).expect("releases");
    assert_eq!(advanced.revision(), Revision::new(2));

    let second = advanced.stage(ck(0x03)).expect("stages");
    assert_eq!(
        second.release(used).unwrap_err(),
        LabError::StageMismatch,
        "a spent receipt released a later candidate"
    );

    // Even re-minted for the right candidate, the old revision is stale.
    let second = advanced.stage(ck(0x03)).expect("stages");
    let token = second.token();
    assert_eq!(token.parent_revision(), Revision::new(2));
    assert_eq!(
        second
            .release(DurabilityReceipt::for_stage(token, Revision::new(2)))
            .unwrap_err(),
        LabError::StaleReceipt
    );
}

// ------------------------------------------------- generation / lineage

#[test]
fn a_superseded_states_receipt_cannot_release_its_successor() {
    // SEND-A2's reachable half. The stale state and the state that replaced
    // it mint tokens differing in generation, so neither can release the
    // other's candidate.
    let state = session(0xA1, 1);
    let staged = state.stage(ck(0x02)).expect("stages");
    let stale_token = staged.token();
    let (_h, successor) = staged
        .release(good_receipt_for(stale_token))
        .expect("releases");

    let from_successor = successor.stage(ck(0x03)).expect("stages");
    assert_ne!(
        from_successor.token().generation(),
        stale_token.generation(),
        "the superseded state and its successor share a generation"
    );
    assert_eq!(
        from_successor
            .release(good_receipt_for(stale_token))
            .unwrap_err(),
        LabError::StageMismatch
    );

    // And the reverse direction: a receipt for the successor's candidate
    // cannot release one staged from the superseded state.
    let successor_token = successor.stage(ck(0x03)).expect("stages").token();
    let from_stale = state.stage(ck(0x02)).expect("stages");
    assert_eq!(
        from_stale
            .release(good_receipt_for(successor_token))
            .unwrap_err(),
        LabError::StageMismatch
    );
}

#[test]
fn a_dh_step_keeps_the_session_and_lineage() {
    // A ratchet step is a new chain, not a new session and not a release, so
    // identity and generation carry over. If a step reset either, a receipt
    // minted across a step would stop being refused.
    let state = session(0xA1, 4);
    let stepped = state.begin_new_chain(dh(0xE2), ck(0x55));
    assert_eq!(stepped.session(), state.session());
    assert_eq!(stepped.generation(), state.generation());
    assert_eq!(stepped.revision(), state.revision());
}

// ---------------------------------------- uncertain commit / retry

#[test]
fn an_uncertain_commit_can_be_retried_with_identical_bytes() {
    // Doc 23 and the reviewer's Q1 ruling: on an uncertain commit, retain the exact
    // candidate and retry without fresh derivation. `commit_record` takes
    // `&self`, so the same bytes can be produced as many times as needed, and
    // the candidate is only consumed once a receipt actually arrives.
    let root = oqulta_dr_lab1::keys::RootKey::new([0x30; KEY_LEN]);
    let receive = oqulta_dr_lab1::receive::ReceiveSession::new();
    let state = session(0xA1, 1);
    let staged = state.stage(ck(0x02)).expect("stages");

    let first = staged.commit_record(&root, &receive).to_vec();
    let again = staged.commit_record(&root, &receive).to_vec();
    assert_eq!(first, again, "a retry produced different bytes");

    // Still releasable afterwards, so retrying costs nothing.
    let token = staged.token();
    assert!(staged.release(good_receipt_for(token)).is_ok());
}

#[test]
fn dropping_a_candidate_releases_nothing_and_leaves_the_state_usable() {
    // The property `stage(&self)` exists to preserve: a dropped candidate
    // must leave the session able to re-issue the same index, because nothing
    // was released. This is also why `stage` cannot simply consume `self` to
    // close the SEND-A2 residual below.
    let state = session(0xA1, 1);
    {
        let _abandoned = state.stage(ck(0x02)).expect("stages");
    }
    let staged = state
        .stage(ck(0x02))
        .expect("stages again at the same index");
    assert_eq!(staged.staged_index().get(), 0);
    let token = staged.token();
    let (header, _next) = staged.release(good_receipt_for(token)).expect("releases");
    assert_eq!(header.n, 0, "the index was burned by a dropped stage");
}

// ------------------------------------------------- the residual, stated

#[test]
fn a_superseded_state_can_still_stage_which_is_the_send_a2_residual() {
    // DEMONSTRATES AN OPEN GAP. This test asserts what currently happens, not
    // what should: it exists so the residual is visible in the suite instead
    // of living only in a comment.
    //
    // SEND-A2 asks that the original state not be able to stage or release
    // another result after committed advancement. The generation binding
    // stops it releasing *the successor's* candidate, and stops the successor
    // releasing *its* candidate. What it cannot stop is the caller staging a
    // fresh candidate from the superseded state and having the platform
    // commit that record at a new revision — which would put a second frame
    // on the wire at the same chain index under a different chain key.
    //
    // Closing it needs one of two things, both decisions rather than code
    // this crate should pick alone:
    //
    //   (a) `stage` consuming `self` — the "exclusive coordinator ownership"
    //       SEND-A2 names — which contradicts
    //       `dropping_a_candidate_releases_nothing_and_leaves_the_state_usable`
    //       above and the property the reviewer's own probe campaign pinned in
    //       `tests/no_provider_is_admitted.rs`; or
    //   (b) the platform store's compare-and-swap, where the second commit
    //       must present the same expected revision as the first and is
    //       refused. That is `oqulta-secure-core`'s `SessionStore` contract,
    //       outside this crate entirely.
    //
    // Raised to the reviewer as the open half of SEND-A2. Until it is resolved, the
    // binding here must not be described as closing SEND-A2 in full.
    let state = session(0xA1, 1);
    let staged = state.stage(ck(0x02)).expect("stages");
    let token = staged.token();
    let (first_header, _successor) = staged.release(good_receipt_for(token)).expect("releases");
    assert_eq!(first_header.n, 0);

    // The superseded state is still in hand and still stages index 0.
    let again = state
        .stage(ck(0x99))
        .expect("the residual: it still stages");
    assert_eq!(
        again.staged_index().get(),
        0,
        "the residual changed shape; re-read SEND-A2 before editing this test"
    );

    // And a store that committed this record at a *newer* revision would let
    // it release, producing a second frame at index 0. The revision binding
    // alone cannot distinguish this from a legitimate first send.
    let token = again.token();
    let (second_header, _) = again
        .release(DurabilityReceipt::for_stage(token, Revision::new(2)))
        .expect("the residual: this currently succeeds");
    assert_eq!(
        second_header.n, first_header.n,
        "two frames at one index is exactly the hazard SEND-A2 names"
    );
}
