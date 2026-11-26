//! DR-A1 to DR-A4: the public state/plan boundary, from outside the crate.
//!
//! The reviewer's review of `e675c6a1` reproduced four defects using
//! only the public API, and they were assigned for correction. This file
//! is the consumer-facing half of the correction: an integration test links
//! against `oqulta_dr_lab1` as an **external crate**, so everything
//! `pub(crate)` is genuinely out of reach here in exactly the way it is for
//! an application. In-crate unit checks live in `src/skip.rs`.
//!
//! The four findings, and what closes each:
//!
//! * **DR-A1** — `ChainIndex::from_header_field` was public and returned the
//!   same type `ReceiveState.nr` held, so a consumer could build
//!   committed-looking state with `nr = 42`; `ZERO.checked_advance(42)`
//!   reached it too. Constructor *names* were never a boundary. Now
//!   `ReceiveState`'s fields are private and every positioning method on
//!   `ChainIndex` is crate-private, so the only index a consumer can obtain
//!   in a default build is `ZERO`.
//! * **DR-A2** — `ReceiveState::after` accepted any plan with any header, so
//!   a plan valid for `Nr=11`/`n=11` applied with `n=0` returned `Nr=1`. A
//!   plan now records the state and header it was planned for, and anything
//!   else is `PlanMismatch`.
//! * **DR-A3** — `SkipPlan`'s fields were public, so a fabricated plan with
//!   `new_chain_skips: 1001, keys_to_store: 0` bypassed the planner's budget
//!   and advanced `Nr` to 1002. The fields are private and `plan_receive` is
//!   the only constructor, so holding a plan is evidence the checks ran.
//! * **DR-A4** — `combined_skips` was `old + new` under a comment asserting
//!   the fields had been checked; `u64::MAX + 1` panicked in debug and
//!   wrapped to 0 in release. The premise is now true *and* the addition is
//!   checked.
//!
//! ## What this file does not claim
//!
//! No cryptography is exercised: this crate still admits no provider, and
//! these are API-composition properties only. The reviewer's own framing holds —
//! "there is no application caller or cryptographic session in this crate, so
//! this does not claim an attacker can currently rewind a production
//! session". Nothing here is a provider, profile or readiness claim.

use oqulta_dr_lab1::counter::ChainIndex;
use oqulta_dr_lab1::error::LabError;
use oqulta_dr_lab1::header::Header;
use oqulta_dr_lab1::profile::{MAX_SKIP, MAX_STORED_SKIPPED};
use oqulta_dr_lab1::skip::{plan_receive, Chain, ReceiveState};

fn header(n: u64, pn: u64) -> Header {
    Header {
        dh: [7u8; 32],
        pn,
        n,
    }
}

/// Walk a fresh state forward to `target` the only way a consumer can: by
/// planning and committing one receive at a time.
///
/// There is deliberately no shortcut. That is the DR-A1 property: reaching
/// `Nr = 11` requires eleven planned, budget-checked, committed steps, and no
/// public call positions an index directly.
fn advance_to(target: u64) -> ReceiveState {
    let mut state = ReceiveState::new();
    for n in 0..target {
        let h = header(n, 0);
        let plan = plan_receive(&state, Chain::Same, &h, false).expect("in-order receive plans");
        state = state.after(&plan, &h).expect("its own plan commits");
    }
    assert_eq!(state.nr().get(), target);
    state
}

// ------------------------------------------------------------------- DR-A1

#[test]
fn a_consumer_cannot_position_a_chain_index() {
    // The only `ChainIndex` reachable from outside in a default build.
    assert_eq!(ChainIndex::ZERO.get(), 0);

    // Everything else is crate-private, verified empirically on 2026-10-19 by
    // compiling each line in an integration test and recording the exact
    // rejection. Reproduce by pasting any line into this file:
    //
    //   ChainIndex::from_header_field(42)
    //       error[E0624]: associated function `from_header_field` is private
    //   ChainIndex::ZERO.checked_advance(42)
    //       error[E0624]: method `checked_advance` is private
    //   ReceiveState { nr: ChainIndex::ZERO, stored_skipped: 0 }
    //       error[E0451]: fields `nr` and `stored_skipped` of struct
    //                     `ReceiveState` are private
    //   SkipPlan { old_chain_skips: 0, new_chain_skips: 1001, .. }
    //       error: cannot construct `SkipPlan` with struct literal syntax due
    //              to private fields
    //
    // These are recorded compile failures, not `trybuild` cases: adding that
    // dev-dependency would change `Cargo.lock`, which this crate's manifest
    // test exists to keep clean. `the_positioning_boundary_is_crate_private`
    // below asserts the visibility modifiers that produce them, so a
    // regression fails a test rather than only invalidating this comment.

    // And the legitimate route still works, so the boundary is restrictive,
    // not broken.
    assert_eq!(advance_to(11).nr().get(), 11);
}

#[test]
fn a_fresh_state_is_the_only_free_starting_point() {
    let fresh = ReceiveState::new();
    assert_eq!(fresh.nr(), ChainIndex::ZERO);
    assert_eq!(fresh.stored_skipped(), 0);
    assert_eq!(fresh, ReceiveState::default());
}

#[test]
fn the_positioning_boundary_is_crate_private() {
    // The visibility modifiers behind the recorded compile failures above,
    // asserted against the source so a regression is a test failure. Checked
    // by text because visibility is not observable at runtime: a `pub` route
    // would simply work here and nothing would complain.
    let counter = include_str!("../src/counter.rs");
    for name in [
        "from_header_field",
        "checked_advance",
        "distance_to",
        "next",
    ] {
        let crate_private = format!("pub(crate) fn {name}(");
        let crate_private_const = format!("pub(crate) const fn {name}(");
        assert!(
            counter.contains(&crate_private) || counter.contains(&crate_private_const),
            "`ChainIndex::{name}` is no longer `pub(crate)`. It positions or \
             derives an index, so a public route re-opens DR-A1: a consumer \
             could build committed-looking state again."
        );
    }
    // `at` must stay test-gated, and the gate must be adjacent to it.
    let at = counter.find("fn at(").expect("`at` still exists");
    let before = &counter[..at];
    let gate = before
        .rfind("#[cfg(any(test, feature = \"test-support\"))]")
        .expect("`at` is gated");
    assert!(
        before.len() - gate < 400,
        "the nearest test-support gate is too far above `ChainIndex::at` to \
         be the one gating it"
    );

    let skip = include_str!("../src/skip.rs");
    for field in ["nr: ChainIndex", "stored_skipped: usize"] {
        assert!(
            skip.contains(&format!("    {field}")),
            "`ReceiveState.{field}` lost its privacy, re-opening DR-A1"
        );
        assert!(
            !skip.contains(&format!("    pub {field}")),
            "`ReceiveState.{field}` is public again, which is DR-A1 exactly"
        );
    }
    for field in [
        "old_chain_skips: u64",
        "new_chain_skips: u64",
        "keys_to_store: usize",
        "uses_retained_key: bool",
    ] {
        assert!(
            !skip.contains(&format!("    pub {field}")),
            "`SkipPlan.{field}` is public again, so plans are forgeable \
             (DR-A3)"
        );
    }
}

// ------------------------------------------------------------------- DR-A2

#[test]
fn a_plan_cannot_be_applied_to_another_header() {
    // The reviewer's exact witness: Nr=11, header n=11, applied with n=0 returned
    // Nr=1 — a rewind assembled from a plan that was individually valid.
    let state = advance_to(11);
    let planned = header(11, 0);
    let plan = plan_receive(&state, Chain::Same, &planned, false).expect("plans");

    // Its own header commits, and lands where doc 23 says: Nr = n + 1.
    assert_eq!(
        state.after(&plan, &planned).expect("commits").nr().get(),
        12
    );

    // The rewind, now refused.
    assert_eq!(
        state.after(&plan, &header(0, 0)).unwrap_err(),
        LabError::PlanMismatch,
        "the DR-A2 rewind is still reachable"
    );

    // And every other mismatch, including one differing only in `dh`.
    let other_dh = Header {
        dh: [8u8; 32],
        pn: 0,
        n: 11,
    };
    for (what, h) in [
        ("lower n", header(10, 0)),
        ("higher n", header(12, 0)),
        ("different pn", header(11, 5)),
        ("different dh", other_dh),
    ] {
        assert_eq!(
            state.after(&plan, &h).unwrap_err(),
            LabError::PlanMismatch,
            "a plan was applied to a header differing in {what}"
        );
    }
}

#[test]
fn a_plan_cannot_be_applied_to_another_state() {
    let state = advance_to(11);
    let h = header(11, 0);
    let plan = plan_receive(&state, Chain::Same, &h, false).expect("plans");

    for (what, other) in [
        ("an earlier state", advance_to(10)),
        ("a later state", advance_to(12)),
        ("a fresh state", ReceiveState::new()),
    ] {
        assert_eq!(
            other.after(&plan, &h).unwrap_err(),
            LabError::PlanMismatch,
            "a plan was applied to {what}"
        );
    }

    // Its own state still commits, so the refusals above are specific.
    assert_eq!(state.after(&plan, &h).expect("commits").nr().get(), 12);
}

#[test]
fn applying_the_same_plan_twice_is_refused_by_the_binding() {
    // Replay at the model layer: the first commit moves the state, so the
    // plan no longer matches it. Not a replay-protection claim — RECV-A2/A3
    // own that — but the binding does make a second application visible.
    let state = advance_to(5);
    let h = header(5, 0);
    let plan = plan_receive(&state, Chain::Same, &h, false).expect("plans");

    let committed = state.after(&plan, &h).expect("first commit");
    assert_eq!(committed.nr().get(), 6);
    assert_eq!(
        committed.after(&plan, &h).unwrap_err(),
        LabError::PlanMismatch,
        "the same plan applied twice was accepted"
    );
}

// ------------------------------------------------------------- DR-A3, DR-A4

#[test]
fn the_skip_budget_cannot_be_bypassed_by_a_fabricated_plan() {
    // DR-A3's witness was a hand-built plan with new_chain_skips = 1001 and
    // keys_to_store = 0, which `after` accepted — advancing Nr to 1002 while
    // retaining nothing. A consumer can no longer build a plan at all, so the
    // only route is the planner, and the planner refuses.
    let state = ReceiveState::new();
    let over = header(MAX_SKIP + 1, 0);
    assert_eq!(
        plan_receive(&state, Chain::Same, &over, false).unwrap_err(),
        LabError::SkipBudgetExceeded
    );

    // At the boundary it is permitted, so the refusal is a boundary and not a
    // blanket rejection of large jumps.
    let at = header(MAX_SKIP, 0);
    let plan = plan_receive(&state, Chain::Same, &at, false).expect("MAX_SKIP is allowed");
    assert_eq!(plan.combined_skips().expect("no overflow"), MAX_SKIP);
    assert_eq!(plan.new_chain_skips(), MAX_SKIP);
    assert_eq!(
        state.after(&plan, &at).expect("commits").nr().get(),
        MAX_SKIP + 1
    );
}

#[test]
fn the_stored_ceiling_cannot_be_bypassed_either() {
    // The accounting half of DR-A3: keys_to_store must equal the derivations
    // the plan actually skips, and the projected total is checked against the
    // ceiling before anything is allocated.
    let state = ReceiveState::new();
    let h = header(9, 0);
    let plan = plan_receive(&state, Chain::Same, &h, false).expect("plans");
    assert_eq!(
        plan.keys_to_store(),
        usize::try_from(plan.combined_skips().expect("no overflow")).expect("fits"),
        "retained-key accounting and skipped derivations disagree, which is \
         the inconsistency DR-A3 named"
    );
    assert!(plan.keys_to_store() <= MAX_STORED_SKIPPED);
}

#[test]
fn combined_skips_returns_a_result_rather_than_wrapping() {
    // DR-A4 at the type level from outside: the accessor is fallible, so a
    // caller cannot receive a silently wrapped total. The overflowing input
    // itself is unreachable here — building such a plan needs private fields
    // — so `src/skip.rs::combined_skips_is_checked_in_both_profiles` drives
    // the overflow path in-crate, and this records that the public signature
    // forces the caller to handle it.
    let state = ReceiveState::new();
    let h = header(3, 0);
    let plan = plan_receive(&state, Chain::Same, &h, false).expect("plans");
    let total: Result<u64, LabError> = plan.combined_skips();
    assert_eq!(total.expect("no overflow for a planned value"), 3);
}

#[test]
fn a_stale_counter_with_no_retained_key_is_still_refused() {
    // Regression guard on the behaviour the boundary work must not have
    // changed: doc 23's "reject stale same-chain counters when no retained
    // key exists, before any subtraction; no reset".
    let state = advance_to(5);
    assert_eq!(
        plan_receive(&state, Chain::Same, &header(2, 0), false).unwrap_err(),
        LabError::StaleCounter
    );
    // With a retained key it is answerable, and Nr does not move backwards.
    let h = header(2, 0);
    let plan = plan_receive(&state, Chain::Same, &h, true).expect("retained key answers it");
    assert!(plan.uses_retained_key());
    let after = state.after(&plan, &h);
    assert_eq!(
        after.unwrap_err(),
        LabError::StaleCounter,
        "with nothing actually retained, committing must still refuse"
    );
}
