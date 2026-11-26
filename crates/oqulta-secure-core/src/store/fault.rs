//! Crash-point fault injection for any [`SessionStore`] provider.
//!
//! [`CrashPoints`] wraps a provider and fails one chosen operation at a
//! chosen point, once. Together with the conformance suite it turns the
//! storage contract's crash matrix into executable checks that a platform
//! adapter runs against its real engine:
//!
//! | point | what it simulates |
//! |---|---|
//! | [`Point::BeforeCommit`] | process dies before the engine writes anything |
//! | [`Point::AfterCommit`] | engine made the commit durable, acknowledgement lost |
//! | [`Point::BeforeAckOutbound`] | transport ack never reaches the store |
//! | [`Point::BeforeAckEvents`] | app ack never reaches the store |
//! | [`Point::BeforeDelete`] | delete requested, never applied |
//!
//! The shim only models *where* a failure is observed; it cannot model an
//! engine that corrupts or partially applies a transaction. That is exactly
//! what the real-engine tests in the adapter crate (gate G3) exist for, and
//! this shim is their baseline, not their replacement.

// Every case here is an executable assertion; per-function "# Panics"
// sections would only repeat "panics if the provider violates the contract".
#![allow(clippy::missing_panics_doc)]

use alloc::vec::Vec;

use super::{
    Commit, CommitOutcome, Event, Outbound, Record, RequestId, Revision, SessionId, SessionStore,
};
use crate::error::{Error, Result};

/// Where the next failure is injected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Point {
    /// `commit` fails with `Indeterminate` before the inner provider runs.
    BeforeCommit,
    /// `commit` runs on the inner provider, then `Indeterminate` is returned.
    AfterCommit,
    /// `ack_outbound` fails with `StorageFailure` before the inner provider runs.
    BeforeAckOutbound,
    /// `ack_events` fails with `StorageFailure` before the inner provider runs.
    BeforeAckEvents,
    /// `delete` fails with `StorageFailure` before the inner provider runs.
    BeforeDelete,
}

/// A provider wrapper that fails once at a chosen [`Point`].
pub struct CrashPoints<S> {
    inner: S,
    armed: Option<Point>,
    fired: Vec<Point>,
}

impl<S: SessionStore> CrashPoints<S> {
    /// Wrap `inner` with no failure armed.
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            armed: None,
            fired: Vec::new(),
        }
    }

    /// Arm the next failure. Replaces any previously armed point.
    pub fn arm(&mut self, point: Point) {
        self.armed = Some(point);
    }

    /// Points that have fired, in order.
    #[must_use]
    pub fn fired(&self) -> &[Point] {
        &self.fired
    }

    /// The wrapped provider.
    pub fn inner(&self) -> &S {
        &self.inner
    }

    fn take(&mut self, point: Point) -> bool {
        if self.armed == Some(point) {
            self.armed = None;
            self.fired.push(point);
            true
        } else {
            false
        }
    }
}

impl<S: SessionStore> SessionStore for CrashPoints<S> {
    fn load(&self, id: &SessionId) -> Result<Option<Record>> {
        self.inner.load(id)
    }

    fn commit(
        &mut self,
        id: &SessionId,
        expected: Option<Revision>,
        c: Commit<'_>,
    ) -> Result<CommitOutcome> {
        if self.take(Point::BeforeCommit) {
            return Err(Error::Indeterminate);
        }
        let out = self.inner.commit(id, expected, c)?;
        if self.take(Point::AfterCommit) {
            return Err(Error::Indeterminate);
        }
        Ok(out)
    }

    fn pending_outbound(&self, id: &SessionId) -> Result<Vec<Outbound>> {
        self.inner.pending_outbound(id)
    }

    fn ack_outbound(&mut self, id: &SessionId, request: RequestId) -> Result<()> {
        if self.take(Point::BeforeAckOutbound) {
            return Err(Error::StorageFailure);
        }
        self.inner.ack_outbound(id, request)
    }

    fn pending_events(&self, id: &SessionId) -> Result<Vec<Event>> {
        self.inner.pending_events(id)
    }

    fn ack_events(&mut self, id: &SessionId, upto: u64) -> Result<()> {
        if self.take(Point::BeforeAckEvents) {
            return Err(Error::StorageFailure);
        }
        self.inner.ack_events(id, upto)
    }

    fn delete(&mut self, id: &SessionId, expected: Revision) -> Result<()> {
        if self.take(Point::BeforeDelete) {
            return Err(Error::StorageFailure);
        }
        self.inner.delete(id, expected)
    }
}

/// Crash-matrix conformance: every point, injected once, leaves the
/// provider in a state the contract allows, and the same call re-presented
/// afterwards completes exactly once. Run by the in-memory provider in CI;
/// adapter crates run it against their engine as well.
pub fn run_crash_matrix<S: SessionStore>(mut fresh: impl FnMut() -> S) {
    before_commit_leaves_nothing(fresh());
    after_commit_is_durable_and_replays(fresh());
    before_ack_outbound_keeps_item(fresh());
    before_ack_events_keeps_event(fresh());
    before_delete_keeps_record(fresh());
}

fn scope() -> SessionId {
    SessionId::new([1; 16])
}
fn req(n: u8) -> RequestId {
    RequestId::new([n; 16])
}
fn commit(n: u8) -> Commit<'static> {
    Commit {
        state: b"state",
        request: req(n),
        operation: 0x21,
        args: super::ArgsDigest::new([n; 32]),
        result: b"result",
        outbound: Some(b"ct"),
        events: Some(b"ev"),
    }
}

/// `BeforeCommit`: nothing durable; the retry commits exactly once.
pub fn before_commit_leaves_nothing<S: SessionStore>(inner: S) {
    let id = scope();
    let mut s = CrashPoints::new(inner);
    s.arm(Point::BeforeCommit);
    assert_eq!(
        s.commit(&id, None, commit(1)).unwrap_err(),
        Error::Indeterminate,
        "BeforeCommit"
    );
    assert!(
        s.load(&id).unwrap().is_none(),
        "BeforeCommit: nothing durable"
    );
    assert_eq!(
        s.commit(&id, None, commit(1)).unwrap(),
        CommitOutcome::Committed(1),
        "retry"
    );
    assert_eq!(s.pending_outbound(&id).unwrap().len(), 1);
    assert_eq!(s.pending_events(&id).unwrap().len(), 1);
    assert_eq!(s.fired(), &[Point::BeforeCommit]);
}

/// `AfterCommit`: durable; the retry replays the stored result; nothing duplicated.
pub fn after_commit_is_durable_and_replays<S: SessionStore>(inner: S) {
    let id = scope();
    let mut s = CrashPoints::new(inner);
    s.arm(Point::AfterCommit);
    assert_eq!(
        s.commit(&id, None, commit(1)).unwrap_err(),
        Error::Indeterminate,
        "AfterCommit"
    );
    assert_eq!(
        s.load(&id).unwrap().unwrap().revision,
        1,
        "AfterCommit: durable"
    );
    assert_eq!(
        s.commit(&id, None, commit(1)).unwrap(),
        CommitOutcome::Replayed {
            revision: 1,
            result: b"result".to_vec()
        },
        "AfterCommit: retry replays"
    );
    assert_eq!(s.pending_outbound(&id).unwrap().len(), 1);
    assert_eq!(s.pending_events(&id).unwrap().len(), 1);
}

/// `BeforeAckOutbound`: the ack is lost; the item stays pending; the retry acks once.
pub fn before_ack_outbound_keeps_item<S: SessionStore>(inner: S) {
    let id = scope();
    let mut s = CrashPoints::new(inner);
    s.commit(&id, None, commit(1)).unwrap();
    s.arm(Point::BeforeAckOutbound);
    assert_eq!(
        s.ack_outbound(&id, req(1)).unwrap_err(),
        Error::StorageFailure,
        "BeforeAckOutbound"
    );
    assert_eq!(s.pending_outbound(&id).unwrap().len(), 1, "still pending");
    s.ack_outbound(&id, req(1)).unwrap();
    assert_eq!(s.pending_outbound(&id).unwrap(), Vec::<Outbound>::new());
}

/// `BeforeAckEvents`: the ack is lost; the event stays pending; the retry acks once.
pub fn before_ack_events_keeps_event<S: SessionStore>(inner: S) {
    let id = scope();
    let mut s = CrashPoints::new(inner);
    s.commit(&id, None, commit(1)).unwrap();
    s.arm(Point::BeforeAckEvents);
    assert_eq!(
        s.ack_events(&id, 1).unwrap_err(),
        Error::StorageFailure,
        "BeforeAckEvents"
    );
    assert_eq!(s.pending_events(&id).unwrap().len(), 1, "still pending");
    s.ack_events(&id, 1).unwrap();
    assert_eq!(s.pending_events(&id).unwrap(), Vec::<Event>::new());
}

/// `BeforeDelete`: the delete is lost; the record is intact; the retry deletes
/// once and the scope is tombstoned.
pub fn before_delete_keeps_record<S: SessionStore>(inner: S) {
    let id = scope();
    let mut s = CrashPoints::new(inner);
    s.commit(&id, None, commit(1)).unwrap();
    s.arm(Point::BeforeDelete);
    assert_eq!(
        s.delete(&id, 1).unwrap_err(),
        Error::StorageFailure,
        "BeforeDelete"
    );
    assert_eq!(
        s.load(&id).unwrap().unwrap().revision,
        1,
        "BeforeDelete: intact"
    );
    s.delete(&id, 1).unwrap();
    assert!(s.load(&id).unwrap().is_none());
    assert_eq!(
        s.commit(&id, None, commit(2)).unwrap_err(),
        Error::StaleState {
            expected: 0,
            actual: 1
        },
        "BeforeDelete: tombstoned"
    );
    assert_eq!(s.fired(), &[Point::BeforeDelete]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::memory::MemoryStore;

    #[test]
    fn in_memory_provider_passes_the_crash_matrix() {
        run_crash_matrix(MemoryStore::default);
    }

    #[test]
    fn armed_point_fires_once_and_only_where_armed() {
        let mut s = CrashPoints::new(MemoryStore::default());
        s.arm(Point::BeforeAckEvents);
        let id = SessionId::new([2; 16]);
        assert!(s.load(&id).unwrap().is_none());
        assert_eq!(s.ack_outbound(&id, RequestId::new([1; 16])), Ok(()));
        assert_eq!(s.ack_events(&id, 0).unwrap_err(), Error::StorageFailure);
        assert_eq!(s.ack_events(&id, 0), Ok(()));
        assert_eq!(s.fired(), &[Point::BeforeAckEvents]);
        assert!(s.inner().load(&id).unwrap().is_none());
    }
}
