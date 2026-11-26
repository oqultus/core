//! Skipped-key accounting: the combined budget and the stored ceiling.
//!
//! Doc 23, Skips row: *"`MAX_SKIP`=1000 combined old/new-chain skipped
//! derivations per receive; at most 2000 stored skipped keys per session; cap
//! checked before derivation/allocation; reject without mutation rather than
//! silently evict."* Plus, from the prose below the table: *"Reject stale
//! same-chain counters when no retained skipped key exists, before any
//! subtraction; no reset. On a new DH key, pn below current Nr is
//! `InvalidHeader`; compute combined skip budget with checked
//! subtraction/addition before either loop."*
//!
//! Those rules are about **order of operations**, so they are implemented as a
//! planner that runs entirely before anything happens: [`plan_receive`] takes
//! `&ReceiveState` and returns a [`SkipPlan`] or an error. It cannot derive,
//! allocate or mutate, because it has no mutable access to anything — the
//! "reject without mutation" requirement is enforced by the signature rather
//! than by review. Committing a plan is a separate, explicit step
//! ([`ReceiveState::after`]).
//!
//! No cryptography happens here; "derivation" below means a count of
//! derivations a provider would later be asked to perform.

use crate::counter::ChainIndex;
use crate::error::{LabError, LabResult};
use crate::header::Header;
use crate::profile::{MAX_SKIP, MAX_STORED_SKIPPED};

/// Which chain a received header belongs to, decided by comparing its DH
/// field with the current receiving ratchet key.
///
/// The comparison is byte for byte on the **original received bytes**: doc 23
/// forbids normalising them, so an equivalent-but-different encoding is a new
/// chain, not the same one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chain {
    /// The header's DH field equals the current receiving ratchet key.
    Same,
    /// The header carries a ratchet key this session has not received before.
    New,
}

/// The receiving half of the session state this planner reasons about.
///
/// **Fields are private, and that is the DR-A1 boundary** (found in
/// review). They were public, so a default-feature consumer could assemble
/// committed-looking state with an arbitrary `Nr` — `from_header_field(42)`
/// and `ZERO.checked_advance(42)` both reached it — and distinct constructor
/// names on `ChainIndex` did not prevent that. Outside this crate the only
/// ways to obtain a `ReceiveState` are now [`Self::new`], which is index
/// zero, and [`Self::after`], which requires a plan the planner produced for
/// that exact state and header. There is no way to name an index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiveState {
    /// Next index expected on the current receiving chain (`Nr`).
    nr: ChainIndex,
    /// Skipped message keys currently retained for this session.
    stored_skipped: usize,
}

impl ReceiveState {
    /// A fresh receiving state: chain index zero, nothing retained.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            nr: ChainIndex::ZERO,
            stored_skipped: 0,
        }
    }

    /// Build the planner's view from a session's own committed fields.
    ///
    /// `pub(crate)`: this is the one construction that names an index, and it
    /// exists so [`crate::receive::ReceiveSession::planning_state`] can
    /// present state it already holds. A consumer reaching this would be
    /// exactly DR-A1.
    #[must_use]
    pub(crate) const fn from_session(nr: ChainIndex, stored_skipped: usize) -> Self {
        Self { nr, stored_skipped }
    }

    /// Next index expected on the current receiving chain.
    #[must_use]
    pub const fn nr(&self) -> ChainIndex {
        self.nr
    }

    /// Skipped message keys currently retained.
    #[must_use]
    pub const fn stored_skipped(&self) -> usize {
        self.stored_skipped
    }

    /// The state that committing `plan` for `header` would produce.
    ///
    /// Separate from [`plan_receive`] on purpose: doc 23 requires the new
    /// state be committed *"atomically before releasing plaintext"*, so the
    /// post-state is computed explicitly rather than accumulated as a side
    /// effect of planning.
    pub fn after(self, plan: &SkipPlan, header: &Header) -> LabResult<Self> {
        // DR-A2: a plan is applied only to the state and header it was
        // planned against. Without this, a plan validated for Nr=11 / n=11
        // applied with n=0 returned Nr=1 — a silent rewind from a plan that
        // was individually valid. The binding is recorded by `plan_receive`
        // and cannot be set by a caller.
        if plan.planned_for != self || plan.header != *header {
            return Err(LabError::PlanMismatch);
        }
        if plan.uses_retained_key() {
            // An out-of-order message answered from a retained key: the key is
            // consumed and deleted (Retention row), and Nr does **not** move
            // backwards — doc 23's "no reset".
            let stored_skipped = self
                .stored_skipped()
                .checked_sub(1)
                .ok_or(LabError::StaleCounter)?;
            return Ok(Self {
                nr: self.nr(),
                stored_skipped,
            });
        }
        // The message's own key is consumed immediately, so only the keys
        // jumped over are retained.
        let stored_skipped = self
            .stored_skipped()
            .checked_add(plan.keys_to_store())
            .filter(|total| *total <= MAX_STORED_SKIPPED)
            .ok_or(LabError::SkipBudgetExceeded)?;
        Ok(Self {
            nr: ChainIndex::ZERO.checked_advance(header.n)?.next()?,
            stored_skipped,
        })
    }
}

impl Default for ReceiveState {
    fn default() -> Self {
        Self::new()
    }
}

/// What a receive would cost, computed before any of it happens.
///
/// **Unforgeable by construction**. Every
/// field was public, so a caller could assemble
/// `SkipPlan { new_chain_skips: 1001, keys_to_store: 0, .. }` — over the
/// budget, retaining nothing — and `after` accepted it, advancing `Nr` to
/// 1002 with the planner's checks bypassed entirely. The fields are now
/// private and the only constructor is [`plan_receive`], so a plan in hand is
/// evidence that the budget and ceiling checks ran.
///
/// It also carries the state and header it was planned for, which is what
/// [`ReceiveState::after`] verifies (DR-A2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkipPlan {
    /// Derivations to skip on the chain being closed.
    old_chain_skips: u64,
    /// Derivations to skip on the chain being opened, or on the current one.
    new_chain_skips: u64,
    /// Skipped keys this receive would retain.
    keys_to_store: usize,
    /// Whether this message is answered from an already-retained key, in
    /// which case nothing is derived and one key is consumed.
    uses_retained_key: bool,
    /// The state this plan was computed against.
    planned_for: ReceiveState,
    /// The header this plan was computed for.
    header: Header,
}

impl SkipPlan {
    /// Derivations to skip on the chain being closed.
    #[must_use]
    pub const fn old_chain_skips(&self) -> u64 {
        self.old_chain_skips
    }

    /// Derivations to skip on the chain being opened, or on the current one.
    #[must_use]
    pub const fn new_chain_skips(&self) -> u64 {
        self.new_chain_skips
    }

    /// Skipped keys this receive would retain.
    #[must_use]
    pub const fn keys_to_store(&self) -> usize {
        self.keys_to_store
    }

    /// Whether this message is answered from an already-retained key.
    #[must_use]
    pub const fn uses_retained_key(&self) -> bool {
        self.uses_retained_key
    }

    /// Combined skipped derivations, which is what [`MAX_SKIP`] bounds.
    ///
    /// Checked, not `+`. DR-A4: the previous body was `old + new` under the
    /// comment *"Both fields were produced by a checked addition against
    /// `MAX_SKIP`, so this cannot overflow"* — a premise the `pub` fields made
    /// false. `old = u64::MAX, new = 1` panicked in debug and wrapped to 0 in
    /// release. Private fields restore the premise, and this stays checked
    /// anyway: an invariant worth asserting is worth not depending on, and
    /// the two together mean the same refusal in both profiles.
    pub fn combined_skips(&self) -> LabResult<u64> {
        self.old_chain_skips
            .checked_add(self.new_chain_skips)
            .ok_or(LabError::SkipBudgetExceeded)
    }
}

/// Decide whether a receive is permissible, and at what cost.
///
/// Performs no derivation and no allocation, and cannot mutate `state`.
/// Errors, in the order doc 23 requires them:
///
/// * a stale same-chain counter with no retained key is [`LabError::StaleCounter`],
///   decided **before** any subtraction;
/// * `pn` below `Nr` on a new DH key is [`LabError::InconsistentHeader`];
/// * a combined budget over [`MAX_SKIP`], or a stored total over
///   [`MAX_STORED_SKIPPED`], is [`LabError::SkipBudgetExceeded`] — a refusal,
///   never an eviction.
pub fn plan_receive(
    state: &ReceiveState,
    chain: Chain,
    header: &Header,
    retained_key_available: bool,
) -> LabResult<SkipPlan> {
    let plan = match chain {
        Chain::Same => {
            // Staleness first: doc 23 says decide this before subtracting, so
            // a backwards counter can never become a plausible small gap.
            if state
                .nr()
                .is_behind(ChainIndex::from_header_field(header.n))
            {
                if retained_key_available {
                    return Ok(SkipPlan {
                        old_chain_skips: 0,
                        new_chain_skips: 0,
                        keys_to_store: 0,
                        uses_retained_key: true,
                        planned_for: *state,
                        header: *header,
                    });
                }
                return Err(LabError::StaleCounter);
            }
            let skips = state
                .nr()
                .distance_to(ChainIndex::from_header_field(header.n))
                .ok_or(LabError::StaleCounter)?;
            SkipPlan {
                old_chain_skips: 0,
                new_chain_skips: skips,
                keys_to_store: 0,
                uses_retained_key: false,
                planned_for: *state,
                header: *header,
            }
        }
        Chain::New => {
            let pn = ChainIndex::from_header_field(header.pn);
            // "On a new DH key, pn below current Nr is InvalidHeader."
            if state.nr().is_behind(pn) {
                return Err(LabError::InconsistentHeader);
            }
            let old = state
                .nr()
                .distance_to(pn)
                .ok_or(LabError::InconsistentHeader)?;
            // The new chain starts at zero, so reaching index n skips n keys.
            let new = header.n;
            // "compute combined skip budget with checked subtraction/addition
            // before either loop" — the addition is checked, and an overflow
            // is a budget refusal, not a wrap.
            let combined = old.checked_add(new).ok_or(LabError::SkipBudgetExceeded)?;
            if combined > MAX_SKIP {
                return Err(LabError::SkipBudgetExceeded);
            }
            SkipPlan {
                old_chain_skips: old,
                new_chain_skips: new,
                keys_to_store: 0,
                uses_retained_key: false,
                planned_for: *state,
                header: *header,
            }
        }
    };

    let combined = plan.combined_skips()?;
    if combined > MAX_SKIP {
        return Err(LabError::SkipBudgetExceeded);
    }
    // Every skipped derivation produces a key that must be retained, so the
    // stored ceiling is checked here, before anything is allocated.
    let keys_to_store = usize::try_from(combined).map_err(|_| LabError::SkipBudgetExceeded)?;
    let projected = state
        .stored_skipped()
        .checked_add(keys_to_store)
        .ok_or(LabError::SkipBudgetExceeded)?;
    if projected > MAX_STORED_SKIPPED {
        return Err(LabError::SkipBudgetExceeded);
    }

    Ok(SkipPlan {
        keys_to_store,
        ..plan
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(pn: u64, n: u64) -> Header {
        Header::new([0x42; 32], pn, n)
    }

    fn state(nr: u64, stored: usize) -> ReceiveState {
        ReceiveState {
            nr: ChainIndex::at(nr),
            stored_skipped: stored,
        }
    }

    #[test]
    fn an_in_order_message_skips_nothing() {
        let plan = plan_receive(&state(5, 0), Chain::Same, &header(0, 5), false).unwrap();
        assert_eq!(plan.combined_skips().unwrap(), 0);
        assert_eq!(plan.keys_to_store(), 0);
        assert!(!plan.uses_retained_key());
    }

    #[test]
    fn a_gap_on_the_same_chain_costs_the_gap() {
        let plan = plan_receive(&state(5, 0), Chain::Same, &header(0, 9), false).unwrap();
        assert_eq!(plan.new_chain_skips(), 4);
        assert_eq!(plan.old_chain_skips(), 0);
        assert_eq!(plan.keys_to_store(), 4);
    }

    #[test]
    fn a_stale_same_chain_counter_is_refused_when_nothing_was_retained() {
        assert_eq!(
            plan_receive(&state(10, 0), Chain::Same, &header(0, 9), false).unwrap_err(),
            LabError::StaleCounter
        );
        assert_eq!(
            plan_receive(&state(10, 0), Chain::Same, &header(0, 0), false).unwrap_err(),
            LabError::StaleCounter
        );
    }

    #[test]
    fn a_stale_same_chain_counter_is_served_from_a_retained_key() {
        let plan = plan_receive(&state(10, 3), Chain::Same, &header(0, 4), true).unwrap();
        assert!(plan.uses_retained_key());
        assert_eq!(
            plan.combined_skips().unwrap(),
            0,
            "a retained key derives nothing"
        );
        assert_eq!(plan.keys_to_store(), 0);
    }

    #[test]
    fn a_new_chain_with_pn_below_nr_is_an_inconsistent_header() {
        assert_eq!(
            plan_receive(&state(10, 0), Chain::New, &header(9, 0), false).unwrap_err(),
            LabError::InconsistentHeader
        );
        assert_eq!(
            plan_receive(&state(1, 0), Chain::New, &header(0, 0), false).unwrap_err(),
            LabError::InconsistentHeader
        );
    }

    #[test]
    fn a_new_chain_splits_the_budget_across_both_chains() {
        let plan = plan_receive(&state(4, 0), Chain::New, &header(7, 6), false).unwrap();
        assert_eq!(plan.old_chain_skips(), 3, "7 - 4 on the closing chain");
        assert_eq!(plan.new_chain_skips(), 6, "0 -> 6 on the opening chain");
        assert_eq!(plan.combined_skips().unwrap(), 9);
        assert_eq!(plan.keys_to_store(), 9);
    }

    #[test]
    fn the_combined_budget_is_accepted_exactly_at_max_skip() {
        // At-boundary ACCEPTANCE: a ceiling off by one in the refusing
        // direction passes a suite that only checks MAX_SKIP + 1.
        let plan = plan_receive(&state(0, 0), Chain::New, &header(400, 600), false)
            .expect("combined 1000 must be accepted");
        assert_eq!(plan.combined_skips().unwrap(), MAX_SKIP);
        assert_eq!(
            plan.keys_to_store(),
            usize::try_from(MAX_SKIP).expect("the budget fits a usize")
        );

        // And on the same chain.
        let same = plan_receive(&state(0, 0), Chain::Same, &header(0, MAX_SKIP), false)
            .expect("a same-chain gap of 1000 must be accepted");
        assert_eq!(same.combined_skips().unwrap(), MAX_SKIP);
    }

    #[test]
    fn one_derivation_over_the_budget_is_refused() {
        assert_eq!(
            plan_receive(&state(0, 0), Chain::New, &header(400, 601), false).unwrap_err(),
            LabError::SkipBudgetExceeded
        );
        assert_eq!(
            plan_receive(&state(0, 0), Chain::Same, &header(0, MAX_SKIP + 1), false).unwrap_err(),
            LabError::SkipBudgetExceeded
        );
    }

    #[test]
    fn the_stored_ceiling_is_accepted_exactly_at_its_limit() {
        // stored + to_store == 2000 is allowed; one more is not.
        let at = plan_receive(
            &state(0, MAX_STORED_SKIPPED - 10),
            Chain::Same,
            &header(0, 10),
            false,
        )
        .expect("reaching exactly 2000 stored keys must be accepted");
        assert_eq!(at.keys_to_store(), 10);

        assert_eq!(
            plan_receive(
                &state(0, MAX_STORED_SKIPPED - 10),
                Chain::Same,
                &header(0, 11),
                false
            )
            .unwrap_err(),
            LabError::SkipBudgetExceeded
        );
        // A session already at the ceiling can still receive in order.
        assert!(plan_receive(
            &state(5, MAX_STORED_SKIPPED),
            Chain::Same,
            &header(0, 5),
            false
        )
        .is_ok());
    }

    #[test]
    fn absurd_counters_refuse_rather_than_wrap() {
        // Checked subtraction and addition, before either loop.
        assert_eq!(
            plan_receive(&state(0, 0), Chain::New, &header(u64::MAX, u64::MAX), false).unwrap_err(),
            LabError::SkipBudgetExceeded
        );
        assert_eq!(
            plan_receive(&state(0, 0), Chain::Same, &header(0, u64::MAX), false).unwrap_err(),
            LabError::SkipBudgetExceeded
        );
    }

    #[test]
    fn a_refused_plan_leaves_the_state_byte_identical() {
        // "reject without mutation": the planner takes &ReceiveState, so this
        // is a compile-time guarantee, asserted here as behaviour too.
        let before = state(10, MAX_STORED_SKIPPED);
        let mut after = before;
        for (chain, h, retained) in [
            (Chain::Same, header(0, 9), false),
            (Chain::New, header(9, 0), false),
            (Chain::Same, header(0, MAX_SKIP + 1), false),
            (Chain::New, header(u64::MAX, u64::MAX), false),
        ] {
            assert!(plan_receive(&after, chain, &h, retained).is_err());
            assert_eq!(after, before, "a refusal changed the state");
            after = before;
        }
    }

    #[test]
    fn committing_a_plan_advances_nr_past_the_received_index() {
        let before = state(5, 0);
        let h = header(0, 9);
        let plan = plan_receive(&before, Chain::Same, &h, false).unwrap();
        let committed = before.after(&plan, &h).unwrap();
        assert_eq!(committed.nr().get(), 10, "Nr must be n + 1");
        assert_eq!(committed.stored_skipped(), 4);
    }

    #[test]
    fn committing_a_retained_key_consumes_it_and_never_resets_nr() {
        let before = state(10, 3);
        let h = header(0, 4);
        let plan = plan_receive(&before, Chain::Same, &h, true).unwrap();
        let committed = before.after(&plan, &h).unwrap();
        assert_eq!(
            committed.nr(),
            before.nr(),
            "Nr moved on an out-of-order receive"
        );
        assert_eq!(
            committed.stored_skipped(),
            2,
            "the consumed key was not deleted"
        );
    }

    #[test]
    fn committing_cannot_exceed_the_stored_ceiling() {
        // Defence in depth: the planner already refuses this, so the plan is
        // built by hand to prove the commit step checks independently.
        //
        // Note what this test can and cannot be. Only code inside this module
        // can build a plan field by field, because the fields are private
        // (DR-A3) — so this is an in-crate check that the ceiling is enforced
        // at commit, not a demonstration that a consumer could forge one. The
        // consumer-facing half is
        // `tests/dr_boundary.rs::a_plan_cannot_be_constructed_by_a_consumer`,
        // and the plan here is correctly *bound* so that the binding check
        // passes and the ceiling check is the one under test.
        let before = state(0, MAX_STORED_SKIPPED);
        let h = header(0, 1);
        let forged = SkipPlan {
            old_chain_skips: 0,
            new_chain_skips: 1,
            keys_to_store: 1,
            uses_retained_key: false,
            planned_for: before,
            header: h,
        };
        assert_eq!(
            before.after(&forged, &h).unwrap_err(),
            LabError::SkipBudgetExceeded
        );
    }

    #[test]
    fn a_correctly_bound_plan_is_refused_for_a_different_header() {
        // DR-A2, as the in-crate unit check. The reviewer's witness: a plan valid for
        // Nr=11 / n=11 applied with n=0 returned Nr=1 — a rewind produced from
        // a plan that was itself entirely valid.
        let before = state(11, 0);
        let planned = header(0, 11);
        let plan = plan_receive(&before, Chain::Same, &planned, false).unwrap();

        // Its own header still works.
        assert_eq!(before.after(&plan, &planned).unwrap().nr().get(), 12);

        // Any other header is refused rather than silently applied.
        for other in [header(0, 0), header(0, 10), header(0, 12), header(1, 11)] {
            assert_eq!(
                before.after(&plan, &other).unwrap_err(),
                LabError::PlanMismatch,
                "a plan was applied to a header it was not planned for"
            );
        }
    }

    #[test]
    fn a_correctly_bound_plan_is_refused_for_a_different_state() {
        // The other half of DR-A2: the plan is bound to the state as well, so
        // a stale or unrelated state cannot consume it.
        let before = state(11, 0);
        let h = header(0, 11);
        let plan = plan_receive(&before, Chain::Same, &h, false).unwrap();

        for other in [state(10, 0), state(12, 0), state(11, 1)] {
            assert_eq!(
                other.after(&plan, &h).unwrap_err(),
                LabError::PlanMismatch,
                "a plan was applied to a state it was not planned for"
            );
        }
        // Replaying it against its own state remains deterministic, which is
        // what makes the refusals above meaningful rather than universal.
        assert_eq!(before.after(&plan, &h).unwrap().nr().get(), 12);
    }

    #[test]
    fn combined_skips_is_checked_in_both_profiles() {
        // DR-A4. The old body was `old + new` under a comment asserting the
        // fields had been checked by the planner — a premise the `pub` fields
        // made false. u64::MAX + 1 panicked in debug and wrapped to 0 in
        // release. Fields are private now, so the premise holds; the addition
        // stays checked anyway, and this asserts the same refusal regardless
        // of profile.
        let s = state(0, 0);
        let h = header(0, 0);
        let extreme = SkipPlan {
            old_chain_skips: u64::MAX,
            new_chain_skips: 1,
            keys_to_store: 0,
            uses_retained_key: false,
            planned_for: s,
            header: h,
        };
        assert_eq!(
            extreme.combined_skips().unwrap_err(),
            LabError::SkipBudgetExceeded,
            "combined_skips wrapped or panicked instead of refusing"
        );
        // Exactly at the boundary, with no overflow, still adds.
        let ok = SkipPlan {
            old_chain_skips: u64::MAX - 1,
            new_chain_skips: 1,
            keys_to_store: 0,
            uses_retained_key: false,
            planned_for: s,
            header: h,
        };
        assert_eq!(ok.combined_skips().unwrap(), u64::MAX);
    }

    #[test]
    fn a_fresh_state_starts_empty() {
        let fresh = ReceiveState::new();
        assert_eq!(fresh, ReceiveState::default());
        assert_eq!(fresh.nr(), ChainIndex::ZERO);
        assert_eq!(fresh.stored_skipped(), 0);
    }
}
