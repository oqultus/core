//! Session and lineage identity for commit-receipt binding.
//!
//! The reviewer's SEND-A1 and RECV-A2 require a successful
//! receipt to be bound to the *exact* candidate, the session, and the state
//! revision. Before this module there was no session identity in the crate at
//! all: a send-side `StageToken` was the chain index alone and a
//! `ReceiveToken` was `header.n` alone, so a receipt minted for one session's
//! message at index 5 released any other session's message at index 5.
//!
//! Three identifiers, each with one job:
//!
//! * [`SessionId`] — which session. Caller-supplied and opaque; this crate
//!   never derives, compares or interprets it beyond equality.
//! * [`Generation`] — which point in one session's lineage. Advances on every
//!   release, so a state that has been superseded is distinguishable from the
//!   one that replaced it.
//! * [`Revision`] — the store revision a state is committed at. Supplied by
//!   the platform store, never invented here, and required to advance on
//!   every commit.
//!
//! None of these is secret. A `SessionId` is linkable metadata, so `Debug`
//! prints a short prefix rather than the whole value — the same treatment the
//! public key types get, and for the same reason: a full identifier in a log
//! line is a correlation handle.
//!
//! No cryptography. Nothing here is hashed, signed or authenticated: these are
//! plain comparisons. A receipt bound by these values is bound only as
//! strongly as the caller's own control over them, which is why the platform
//! store's compare-and-swap remains the authority on what is actually
//! committed.

use core::fmt;

/// Length of a [`SessionId`] in bytes.
pub const SESSION_ID_LEN: usize = 16;

/// Opaque identity of one session.
///
/// Supplied by the caller. This crate stores it, serialises it and compares it
/// for equality; it never derives one, because choosing session identifiers is
/// a protocol decision and no protocol is ratified.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId([u8; SESSION_ID_LEN]);

impl SessionId {
    /// Wrap caller-supplied identifier bytes.
    #[must_use]
    pub const fn new(bytes: [u8; SESSION_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw identifier, for serialisation into a durable record.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SESSION_ID_LEN] {
        &self.0
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Not secret, but a full identifier in a log is a correlation handle,
        // so only a prefix is printed. Same rule as the public key types.
        write!(f, "SessionId({:02x}{:02x}..)", self.0[0], self.0[1])
    }
}

/// Which point in one session's lineage a state occupies.
///
/// Advances by one on every release. Its purpose is narrow and worth stating
/// exactly: it makes a *superseded* state distinguishable from the state that
/// replaced it, so a receipt minted for one cannot release a candidate staged
/// from the other. It does **not**, by itself, stop a caller that still holds
/// a superseded state from staging a fresh candidate from it — see the
/// residual recorded on [`crate::send::SendState::stage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Generation(u64);

impl Generation {
    /// The generation a freshly created state occupies.
    pub const FIRST: Self = Self(0);

    /// The next generation. Saturating rather than wrapping: a wrap would make
    /// an ancient state's tokens collide with a current one's, which is the
    /// confusion this type exists to prevent. At `u64::MAX` the value sticks,
    /// so collisions remain impossible and the counter simply stops
    /// distinguishing further — a session that has released 2^64 messages has
    /// exhausted its chain index long before.
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }

    /// The raw value, for serialisation.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Reconstruct from a durable record.
    #[must_use]
    pub(crate) const fn from_committed_record(value: u64) -> Self {
        Self(value)
    }
}

/// A store revision: the platform's statement of what is durable.
///
/// Never invented by this crate. A commit must advance it, which is what makes
/// a stale receipt detectable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Revision(u64);

impl Revision {
    /// The revision of a state that has never been committed.
    pub const UNCOMMITTED: Self = Self(0);

    /// Wrap a revision the platform store reported.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The raw value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Whether `self` is strictly newer than `other`.
    #[must_use]
    pub const fn is_newer_than(self, other: Self) -> bool {
        self.0 > other.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_id_round_trips_and_redacts_its_tail() {
        let id = SessionId::new([0xAB; SESSION_ID_LEN]);
        assert_eq!(id.as_bytes(), &[0xAB; SESSION_ID_LEN]);
        let shown = format!("{id:?}");
        assert!(shown.starts_with("SessionId(abab"), "unexpected: {shown}");
        // A prefix, not the whole identifier.
        assert!(
            !shown.contains(&"ab".repeat(SESSION_ID_LEN)),
            "Debug printed the whole identifier: {shown}"
        );
    }

    #[test]
    fn distinct_session_ids_are_unequal() {
        let mut a = [0u8; SESSION_ID_LEN];
        let mut b = [0u8; SESSION_ID_LEN];
        a[SESSION_ID_LEN - 1] = 1;
        b[SESSION_ID_LEN - 1] = 2;
        assert_ne!(SessionId::new(a), SessionId::new(b));
        // Including a difference in the bytes `Debug` does not print, which is
        // what stops the redaction from making two sessions look alike.
        assert_eq!(
            format!("{:?}", SessionId::new(a)),
            format!("{:?}", SessionId::new(b))
        );
    }

    #[test]
    fn generations_advance_and_saturate_rather_than_wrap() {
        assert_eq!(Generation::FIRST.get(), 0);
        assert_eq!(Generation::FIRST.next().get(), 1);
        let last = Generation::from_committed_record(u64::MAX);
        assert_eq!(
            last.next(),
            last,
            "a wrapping generation would let an ancient state's tokens collide \
             with a current one's"
        );
    }

    #[test]
    fn revisions_order_strictly() {
        assert_eq!(Revision::UNCOMMITTED.get(), 0);
        assert!(Revision::new(2).is_newer_than(Revision::new(1)));
        assert!(!Revision::new(1).is_newer_than(Revision::new(1)));
        assert!(!Revision::new(1).is_newer_than(Revision::new(2)));
    }
}
