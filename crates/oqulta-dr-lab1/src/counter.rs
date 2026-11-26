//! Chain indices: `u64`, monotonic, checked, never wrapping.
//!
//! Doc 23, Counter policy: *"u64 monotonic checked arithmetic; exhaustion
//! requires new session, no wrap."*
//!
//! For this profile the safety argument is about **message-key reuse**, not
//! nonce counters: the CBC IV comes from the encryption KDF over the message
//! key (*"last16 IV"*), so a repeated IV happens only if a message key
//! repeats, which happens only if a chain index is issued twice. That makes
//! the index the thing that must never go backwards or wrap, and the thing
//! that must be durable across a restart.
//!
//! This type therefore has **no public constructor for an arbitrary value**.
//! Restoring an index from persisted state is the open question recorded in
//! `docs/restart-and-key-reuse.md`; until the reviewer rules on it, nothing here can
//! be positioned anywhere but zero. `MessageCounter` in the core crate is
//! deliberately shaped the same way, for the same reason.

use crate::error::{LabError, LabResult};

/// An index into a sending or receiving chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainIndex(u64);

impl ChainIndex {
    /// The first index in a chain.
    pub const ZERO: Self = Self(0);

    /// The largest representable index. Reaching it ends the session: it can
    /// be issued, but nothing can follow it.
    pub const MAX: Self = Self(u64::MAX);

    /// An index *named by a received header*, which is untrusted wire data.
    ///
    /// This is a label to compare against, not an index this session has
    /// issued or may issue: a header can name any `u64`, including one far
    /// beyond anything reachable.
    ///
    /// `pub(crate)` since 2026-10-19. The reviewer's DR-A1 showed
    /// that distinct constructor *names* are not a boundary: this returned
    /// the same `ChainIndex` that `ReceiveState` held, so a default-feature
    /// consumer could build committed-looking state with
    /// `from_header_field(42)` — and `ZERO.checked_advance(42)` reached the
    /// same place by another route. The boundary is now enforced in two
    /// layers: `ReceiveState` cannot be constructed outside this crate at
    /// all, and every positioning method here is crate-private, so the only
    /// `ChainIndex` a consumer can obtain in a default build is
    /// [`Self::ZERO`].
    #[must_use]
    pub(crate) const fn from_header_field(value: u64) -> Self {
        Self(value)
    }

    /// An index restored from a durable commit record.
    ///
    /// `pub(crate)` on purpose: the **only** public route to a committed index
    /// is parsing a versioned record through [`crate::send::SendState::restore_from_committed`],
    /// so an index cannot be positioned from an arbitrary number anywhere in
    /// the public API. The reviewer ruled the send-side commit rule on 2026-10-17
    /// (`docs/restart-and-key-reuse.md` question 1); this is the
    /// restore half of it.
    pub(crate) const fn from_committed_record(value: u64) -> Self {
        Self(value)
    }

    /// Test-only (`test-support`): a *committed* index at `value`.
    ///
    /// There is no safe general rule for choosing a starting index — that is
    /// the restart question — so a default build does not expose one.
    ///
    /// Since DR-A1 (2026-10-19) this is the *only* way to name an index from
    /// outside the crate, and it exists for tests alone. Wire values are
    /// converted by `from_header_field`, which is crate-private — plain code
    /// formatting rather than an intra-doc link, because a public item may
    /// not link to a private one.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn at(value: u64) -> Self {
        Self(value)
    }

    /// The raw index, for the header's `n`/`pn` fields.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The next index, or [`LabError::CounterExhausted`] at [`Self::MAX`].
    ///
    /// Never wraps. Doc 23 requires exhaustion to force a new session rather
    /// than reuse index zero.
    pub(crate) fn next(self) -> LabResult<Self> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(LabError::CounterExhausted)
    }

    /// `self + delta`, or [`LabError::CounterExhausted`] on overflow.
    ///
    /// Used by the skip planner, which doc 23 requires to *"compute combined
    /// skip budget with checked subtraction/addition before either loop"*.
    pub(crate) fn checked_advance(self, delta: u64) -> LabResult<Self> {
        self.0
            .checked_add(delta)
            .map(Self)
            .ok_or(LabError::CounterExhausted)
    }

    /// How many indices lie between `self` and the later `target`.
    ///
    /// `None` when `target` is **not** at or after `self`. Returning an
    /// option rather than saturating is the point: doc 23 requires stale
    /// counters be rejected *"before any subtraction"*, so the caller must
    /// handle the backwards case explicitly instead of silently getting zero.
    #[must_use]
    pub(crate) fn distance_to(self, target: Self) -> Option<u64> {
        target.0.checked_sub(self.0)
    }

    /// Whether `other` is strictly before `self`.
    #[must_use]
    pub const fn is_behind(self, other: Self) -> bool {
        other.0 < self.0
    }

    /// Whether this index can still advance.
    #[must_use]
    pub const fn is_exhausted(self) -> bool {
        self.0 == u64::MAX
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_at_zero_and_advances_by_one() {
        let mut index = ChainIndex::ZERO;
        assert_eq!(index.get(), 0);
        for expected in 1..=1000u64 {
            index = index.next().unwrap();
            assert_eq!(index.get(), expected);
        }
    }

    #[test]
    fn exhaustion_is_refused_and_never_wraps() {
        let last = ChainIndex::MAX;
        assert!(last.is_exhausted());
        assert_eq!(last.next().unwrap_err(), LabError::CounterExhausted);
        // Repeatedly, and without ever yielding zero.
        for _ in 0..4 {
            assert_eq!(last.next().unwrap_err(), LabError::CounterExhausted);
        }
        assert_eq!(last.get(), u64::MAX);
    }

    #[test]
    fn the_last_usable_index_advances_exactly_once_more() {
        let penultimate = ChainIndex::at(u64::MAX - 1);
        assert!(!penultimate.is_exhausted());
        let last = penultimate.next().unwrap();
        assert_eq!(last, ChainIndex::MAX);
        assert_eq!(last.next().unwrap_err(), LabError::CounterExhausted);
    }

    #[test]
    fn checked_advance_refuses_overflow_rather_than_wrapping() {
        assert_eq!(ChainIndex::ZERO.checked_advance(10).unwrap().get(), 10);
        assert_eq!(
            ChainIndex::at(u64::MAX - 5).checked_advance(5).unwrap(),
            ChainIndex::MAX
        );
        assert_eq!(
            ChainIndex::at(u64::MAX - 5).checked_advance(6).unwrap_err(),
            LabError::CounterExhausted
        );
        assert_eq!(
            ChainIndex::at(1).checked_advance(u64::MAX).unwrap_err(),
            LabError::CounterExhausted
        );
    }

    #[test]
    fn distance_is_none_backwards_so_staleness_cannot_be_subtracted_away() {
        let at_ten = ChainIndex::at(10);
        assert_eq!(at_ten.distance_to(ChainIndex::at(10)), Some(0));
        assert_eq!(at_ten.distance_to(ChainIndex::at(13)), Some(3));
        assert_eq!(
            at_ten.distance_to(ChainIndex::at(9)),
            None,
            "a backwards distance must not yield a number"
        );
        assert_eq!(at_ten.distance_to(ChainIndex::ZERO), None);
    }

    #[test]
    fn is_behind_reports_strictly_earlier_indices() {
        let at_five = ChainIndex::at(5);
        assert!(at_five.is_behind(ChainIndex::at(4)));
        assert!(!at_five.is_behind(ChainIndex::at(5)));
        assert!(!at_five.is_behind(ChainIndex::at(6)));
    }

    #[test]
    fn indices_order_as_numbers() {
        assert!(ChainIndex::ZERO < ChainIndex::at(1));
        assert!(ChainIndex::at(u64::MAX - 1) < ChainIndex::MAX);
    }
}
