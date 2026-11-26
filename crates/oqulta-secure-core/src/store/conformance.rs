//! Provider conformance suite for [`SessionStore`].
//!
//! Every platform provider (`SQLite` on Android/iOS, `IndexedDB` in the browser,
//! the in-memory test provider here) must pass this suite unchanged. It
//! encodes the storage contract as executable checks: CAS, core-wide request
//! ledger with stored results, outbound isolation, sequenced events with
//! retry-safe acks, tombstones, the issued high-water mark, and recovery
//! after a commit of unknown durability.
//!
//! What it does **not** cover, by construction: real crash boundaries, disk
//! corruption, backup/restore, retention expiry and transport handoff. Those
//! are provider-specific and are tested in the adapter
//! crate against the real engine, using this suite as the baseline plus
//! engine-level fault injection.
//!
//! Sixteen cases; the two fault-injection shims are helpers, not cases.
//!
//! Available under the opt-in `test-support` feature (and always in this
//! crate's own tests). The feature is a Cargo feature like any other: nothing
//! makes it impossible to enable in a production build, so the binding crate
//! must not enable it; CI for the binding crate should assert that. Call [`run_all`] with a factory that returns a fresh, empty
//! provider for each case.

// Every case in this module is an executable assertion: panicking on a
// failed check is the whole point, so per-function "# Panics" sections
// would only repeat "panics if the provider violates the contract".
#![allow(clippy::missing_panics_doc)]

use alloc::vec;
use alloc::vec::Vec;

use super::{
    ArgsDigest, Commit, CommitOutcome, Event, Outbound, Record, RequestId, Revision, SessionId,
    SessionStore,
};
use crate::error::{Error, Result};

fn id(n: u8) -> SessionId {
    SessionId::new([n; 16])
}
fn req(n: u8) -> RequestId {
    RequestId::new([n; 16])
}
fn args(n: u8) -> ArgsDigest {
    ArgsDigest::new([n; 32])
}
fn commit(state: &[u8], r: u8, a: u8) -> Commit<'_> {
    Commit {
        state,
        request: req(r),
        operation: 0x21,
        args: args(a),
        result: b"result",
        outbound: None,
        events: None,
    }
}
fn seqs<S: SessionStore>(s: &S, scope: &SessionId) -> Vec<u64> {
    s.pending_events(scope)
        .unwrap()
        .iter()
        .map(|e| e.seq)
        .collect()
}

/// Run every conformance case (16 cases: original 13 + 3 added in M8c; shims
/// are not counted as separate cases), each against a fresh provider from `fresh`.
///
/// # Panics
///
/// Panics on the first failed check, naming the case.
pub fn run_all<S: SessionStore>(mut fresh: impl FnMut() -> S) {
    cas_create_and_update(&mut fresh());
    stale_write_refused_without_mutation(&mut fresh());
    create_over_existing_and_update_of_missing_refused(&mut fresh());
    replay_returns_stored_result_without_writing(&mut fresh());
    conflict_on_different_args_operation_or_scope(&mut fresh());
    refused_commit_records_nothing_and_does_not_consume_request(&mut fresh());
    outbound_isolated_from_ledger(&mut fresh());
    events_sequenced_and_ack_retry_safe(&mut fresh());
    future_ack_refused_without_mutation(&mut fresh());
    ack_on_absent_or_eventless_scope_accepts_only_zero(&mut fresh());
    high_water_mark_survives_full_drain(&mut fresh());
    tombstone_forbids_reuse_but_answers_old_requests(&mut fresh());
    two_live_scopes_are_isolated(&mut fresh());
    replay_duplicates_neither_outbound_nor_events(&mut fresh());
    indeterminate_commit_is_recovered_by_re_presenting(LoseAckOnce::new(fresh()));
    indeterminate_before_commit_leaves_nothing_and_re_presenting_commits_once(
        FailBeforeCommitOnce::new(fresh()),
    );
}

/// CAS: create at revision 1, update with the matching revision.
pub fn cas_create_and_update<S: SessionStore>(s: &mut S) {
    assert_eq!(
        s.commit(&id(1), None, commit(b"v1", 1, 1)).unwrap(),
        CommitOutcome::Committed(1)
    );
    let rec: Record = s.load(&id(1)).unwrap().expect("record exists");
    assert_eq!(rec.state.as_bytes(), b"v1");
    assert_eq!(rec.revision, 1);
    assert_eq!(
        s.commit(&id(1), Some(1), commit(b"v2", 2, 2)).unwrap(),
        CommitOutcome::Committed(2)
    );
    assert_eq!(s.load(&id(1)).unwrap().unwrap().state.as_bytes(), b"v2");
}

/// A writer with a stale revision loses and changes nothing.
pub fn stale_write_refused_without_mutation<S: SessionStore>(s: &mut S) {
    s.commit(&id(1), None, commit(b"v1", 1, 1)).unwrap();
    s.commit(&id(1), Some(1), commit(b"v2", 2, 2)).unwrap();
    assert_eq!(
        s.commit(&id(1), Some(1), commit(b"stale", 3, 3))
            .unwrap_err(),
        Error::StaleState {
            expected: 1,
            actual: 2
        }
    );
    let rec = s.load(&id(1)).unwrap().unwrap();
    assert_eq!((rec.state.as_bytes(), rec.revision), (&b"v2"[..], 2));
}

/// `expected = None` only creates; `Some(r)` only updates an existing record.
pub fn create_over_existing_and_update_of_missing_refused<S: SessionStore>(s: &mut S) {
    s.commit(&id(1), None, commit(b"v1", 1, 1)).unwrap();
    assert_eq!(
        s.commit(&id(1), None, commit(b"again", 2, 2)).unwrap_err(),
        Error::StaleState {
            expected: 0,
            actual: 1
        }
    );
    assert_eq!(
        s.commit(&id(9), Some(1), commit(b"x", 3, 3)).unwrap_err(),
        Error::StaleState {
            expected: 1,
            actual: 0
        }
    );
}

/// Same request, same binding: the stored result comes back, nothing is written,
/// even with a stale `expected` and even after the transport acked the output.
pub fn replay_returns_stored_result_without_writing<S: SessionStore>(s: &mut S) {
    let first = Commit {
        result: b"exact-answer-1",
        outbound: Some(b"ct-1"),
        ..commit(b"v1", 7, 1)
    };
    s.commit(&id(1), None, first).unwrap();
    s.ack_outbound(&id(1), req(7)).unwrap();
    s.commit(&id(1), Some(1), commit(b"v2", 8, 8)).unwrap();
    let retry = Commit {
        result: b"ignored",
        outbound: Some(b"ct-1"),
        ..commit(b"v1", 7, 1)
    };
    assert_eq!(
        s.commit(&id(1), None, retry).unwrap(),
        CommitOutcome::Replayed {
            revision: 1,
            result: b"exact-answer-1".to_vec()
        }
    );
    assert_eq!(s.pending_outbound(&id(1)).unwrap(), Vec::<Outbound>::new());
    assert_eq!(s.load(&id(1)).unwrap().unwrap().state.as_bytes(), b"v2");
}

/// The ledger is core-wide: one id, one `(scope, operation, args)` binding.
pub fn conflict_on_different_args_operation_or_scope<S: SessionStore>(s: &mut S) {
    s.commit(&id(1), None, commit(b"v1", 1, 1)).unwrap();
    assert_eq!(
        s.commit(&id(1), Some(1), commit(b"o", 1, 9)).unwrap_err(),
        Error::RequestConflict
    );
    let c = Commit {
        operation: 0x22,
        ..commit(b"o", 1, 1)
    };
    assert_eq!(
        s.commit(&id(1), Some(1), c).unwrap_err(),
        Error::RequestConflict
    );
    assert_eq!(
        s.commit(&id(2), None, commit(b"b", 1, 1)).unwrap_err(),
        Error::RequestConflict
    );
    assert_eq!(
        s.commit(&id(2), None, commit(b"b", 1, 2)).unwrap_err(),
        Error::RequestConflict
    );
    assert!(s.load(&id(2)).unwrap().is_none());
    assert_eq!(s.load(&id(1)).unwrap().unwrap().revision, 1);
}

/// A refused commit leaves no outbound, no event, and does not consume the id.
pub fn refused_commit_records_nothing_and_does_not_consume_request<S: SessionStore>(s: &mut S) {
    s.commit(&id(1), None, commit(b"v1", 1, 1)).unwrap();
    let c = Commit {
        outbound: Some(b"never"),
        events: Some(b"never"),
        ..commit(b"v2", 2, 2)
    };
    assert!(s.commit(&id(1), Some(99), c).is_err());
    assert_eq!(s.pending_outbound(&id(1)).unwrap(), Vec::<Outbound>::new());
    assert_eq!(s.pending_events(&id(1)).unwrap(), Vec::<Event>::new());
    assert_eq!(
        s.commit(&id(1), Some(1), commit(b"v2", 2, 2)).unwrap(),
        CommitOutcome::Committed(2)
    );
}

/// Outbound and events are durable with the state; acking outbound is
/// idempotent and never touches the ledger.
pub fn outbound_isolated_from_ledger<S: SessionStore>(s: &mut S) {
    let c = Commit {
        outbound: Some(b"ciphertext"),
        events: Some(b"event"),
        ..commit(b"v1", 1, 1)
    };
    s.commit(&id(1), None, c).unwrap();
    let pending = s.pending_outbound(&id(1)).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].request, req(1));
    assert_eq!(pending[0].bytes, b"ciphertext");
    assert_eq!(
        s.pending_events(&id(1)).unwrap(),
        vec![Event {
            seq: 1,
            bytes: b"event".to_vec()
        }]
    );
    s.ack_outbound(&id(1), req(1)).unwrap();
    s.ack_outbound(&id(1), req(1)).unwrap();
    s.ack_outbound(&id(7), req(1)).unwrap();
    assert_eq!(s.pending_outbound(&id(1)).unwrap(), Vec::<Outbound>::new());
    assert!(matches!(
        s.commit(&id(1), None, commit(b"v1", 1, 1)).unwrap(),
        CommitOutcome::Replayed { revision: 1, .. }
    ));
}

/// Events are sequenced from 1 and never restart; a repeated valid ack keeps
/// events committed after it was first issued.
pub fn events_sequenced_and_ack_retry_safe<S: SessionStore>(s: &mut S) {
    let ev = |n: u8| Commit {
        events: Some(b"e"),
        ..commit(b"st", n, n)
    };
    s.commit(&id(1), None, ev(1)).unwrap();
    s.commit(&id(1), Some(1), ev(2)).unwrap();
    s.commit(&id(1), Some(2), ev(3)).unwrap();
    assert_eq!(seqs(s, &id(1)), vec![1, 2, 3]);
    s.ack_events(&id(1), 2).unwrap();
    assert_eq!(seqs(s, &id(1)), vec![3]);
    s.commit(&id(1), Some(3), ev(4)).unwrap();
    s.ack_events(&id(1), 2).unwrap();
    assert_eq!(seqs(s, &id(1)), vec![3, 4]);
    s.ack_events(&id(1), 4).unwrap();
    assert_eq!(seqs(s, &id(1)), Vec::<u64>::new());
    s.ack_events(&id(1), 0).unwrap();
}

/// An ack above the issued high-water mark is refused and mutates nothing.
pub fn future_ack_refused_without_mutation<S: SessionStore>(s: &mut S) {
    let ev = |n: u8| Commit {
        operation: 0x22,
        events: Some(b"e"),
        ..commit(b"st", n, n)
    };
    s.commit(&id(1), None, ev(1)).unwrap();
    assert_eq!(s.ack_events(&id(1), 100).unwrap_err(), Error::InvalidInput);
    assert_eq!(seqs(s, &id(1)), vec![1]);
    s.commit(&id(1), Some(1), ev(2)).unwrap();
    assert_eq!(s.ack_events(&id(1), 100).unwrap_err(), Error::InvalidInput);
    assert_eq!(seqs(s, &id(1)), vec![1, 2]);
    s.ack_events(&id(1), 2).unwrap();
    assert_eq!(seqs(s, &id(1)), Vec::<u64>::new());
}

/// A scope that never issued an event (absent or present) accepts only `upto = 0`.
pub fn ack_on_absent_or_eventless_scope_accepts_only_zero<S: SessionStore>(s: &mut S) {
    s.ack_events(&id(9), 0).unwrap();
    assert_eq!(s.ack_events(&id(9), 1).unwrap_err(), Error::InvalidInput);
    s.commit(&id(1), None, commit(b"v1", 1, 1)).unwrap();
    s.ack_events(&id(1), 0).unwrap();
    assert_eq!(s.ack_events(&id(1), 1).unwrap_err(), Error::InvalidInput);
}

/// After the queue is fully drained the issued mark is kept: the next event
/// continues the sequence and an ack beyond the mark is still refused.
pub fn high_water_mark_survives_full_drain<S: SessionStore>(s: &mut S) {
    let ev = |n: u8| Commit {
        events: Some(b"e"),
        ..commit(b"st", n, n)
    };
    s.commit(&id(1), None, ev(1)).unwrap();
    s.commit(&id(1), Some(1), ev(2)).unwrap();
    s.ack_events(&id(1), 2).unwrap();
    assert_eq!(seqs(s, &id(1)), Vec::<u64>::new());
    assert_eq!(s.ack_events(&id(1), 3).unwrap_err(), Error::InvalidInput);
    s.commit(&id(1), Some(2), ev(3)).unwrap();
    s.ack_events(&id(1), 2).unwrap();
    assert_eq!(seqs(s, &id(1)), vec![3]);
}

/// A deleted scope can never be recreated and a stale writer loses, but a
/// request committed before the delete is still answered from the ledger.
pub fn tombstone_forbids_reuse_but_answers_old_requests<S: SessionStore>(s: &mut S) {
    s.commit(&id(1), None, commit(b"v1", 1, 1)).unwrap();
    s.commit(&id(1), Some(1), commit(b"v2", 2, 2)).unwrap();
    assert_eq!(
        s.delete(&id(1), 1).unwrap_err(),
        Error::StaleState {
            expected: 1,
            actual: 2
        }
    );
    s.delete(&id(1), 2).unwrap();
    assert!(s.load(&id(1)).unwrap().is_none());
    assert_eq!(
        s.commit(&id(1), None, commit(b"reborn", 3, 3)).unwrap_err(),
        Error::StaleState {
            expected: 0,
            actual: 2
        }
    );
    assert_eq!(
        s.commit(&id(1), Some(1), commit(b"stale", 4, 4))
            .unwrap_err(),
        Error::StaleState {
            expected: 1,
            actual: 2
        }
    );
    assert_eq!(
        s.delete(&id(1), 2).unwrap_err(),
        Error::StaleState {
            expected: 2,
            actual: 2
        }
    );
    assert!(matches!(
        s.commit(&id(1), Some(1), commit(b"v2", 2, 2)).unwrap(),
        CommitOutcome::Replayed { revision: 2, .. }
    ));
}

/// Two live scopes: acks and events on one scope never touch the other, and
/// an ack addressed to the wrong scope cannot delete the rightful scope's
/// still-pending output or event.
pub fn two_live_scopes_are_isolated<S: SessionStore>(s: &mut S) {
    let ev = |n: u8, out: &'static [u8]| Commit {
        events: Some(b"e"),
        outbound: Some(out),
        ..commit(b"st", n, n)
    };
    s.commit(&id(1), None, ev(1, b"ct-1")).unwrap();
    s.commit(&id(2), None, ev(2, b"ct-2")).unwrap();
    s.commit(&id(2), Some(1), ev(3, b"ct-3")).unwrap();
    assert_eq!(seqs(s, &id(1)), vec![1]);
    assert_eq!(seqs(s, &id(2)), vec![1, 2]);
    // Scope 1 has issued one event: an ack of 2 on scope 1 is a future ack
    // for scope 1 even though scope 2 has two events. Refused, nothing moves.
    assert_eq!(s.ack_events(&id(1), 2).unwrap_err(), Error::InvalidInput);
    assert_eq!(seqs(s, &id(1)), vec![1]);
    assert_eq!(seqs(s, &id(2)), vec![1, 2]);
    // A valid ack on scope 2 leaves scope 1 untouched.
    s.ack_events(&id(2), 2).unwrap();
    assert_eq!(seqs(s, &id(1)), vec![1]);
    assert_eq!(seqs(s, &id(2)), Vec::<u64>::new());
    // Acking scope 1's request id on scope 2 removes nothing anywhere.
    s.ack_outbound(&id(2), req(1)).unwrap();
    assert_eq!(s.pending_outbound(&id(1)).unwrap().len(), 1);
    assert_eq!(s.pending_outbound(&id(2)).unwrap().len(), 2);
    s.ack_outbound(&id(1), req(1)).unwrap();
    assert_eq!(s.pending_outbound(&id(1)).unwrap(), Vec::<Outbound>::new());
    assert_eq!(s.pending_outbound(&id(2)).unwrap().len(), 2);
    // Ledger scope binding holds across live scopes.
    assert_eq!(
        s.commit(&id(1), Some(1), commit(b"x", 2, 2)).unwrap_err(),
        Error::RequestConflict
    );
}

/// A replayed commit re-creates neither its outbound item nor its event.
pub fn replay_duplicates_neither_outbound_nor_events<S: SessionStore>(s: &mut S) {
    let make = || Commit {
        result: b"r",
        outbound: Some(b"ct"),
        events: Some(b"ev"),
        ..commit(b"v1", 1, 1)
    };
    s.commit(&id(1), None, make()).unwrap();
    assert_eq!(s.pending_outbound(&id(1)).unwrap().len(), 1);
    assert_eq!(seqs(s, &id(1)), vec![1]);
    for _ in 0..3 {
        assert!(matches!(
            s.commit(&id(1), None, make()).unwrap(),
            CommitOutcome::Replayed { revision: 1, .. }
        ));
    }
    assert_eq!(s.pending_outbound(&id(1)).unwrap().len(), 1);
    assert_eq!(seqs(s, &id(1)), vec![1]);
    // After the transport and app have acked, a replay still re-creates nothing.
    s.ack_outbound(&id(1), req(1)).unwrap();
    s.ack_events(&id(1), 1).unwrap();
    assert!(matches!(
        s.commit(&id(1), None, make()).unwrap(),
        CommitOutcome::Replayed { revision: 1, .. }
    ));
    assert_eq!(s.pending_outbound(&id(1)).unwrap(), Vec::<Outbound>::new());
    assert_eq!(seqs(s, &id(1)), Vec::<u64>::new());
}

/// Fault-injection shim: the provider fails with `Indeterminate` *before*
/// anything is written, once. Nothing may be durable afterwards.
pub struct FailBeforeCommitOnce<S> {
    inner: S,
    armed: bool,
}

impl<S: SessionStore> FailBeforeCommitOnce<S> {
    /// Wrap `inner`, armed to fail the next commit before writing.
    pub fn new(inner: S) -> Self {
        Self { inner, armed: true }
    }
}

impl<S: SessionStore> SessionStore for FailBeforeCommitOnce<S> {
    fn load(&self, id: &SessionId) -> Result<Option<Record>> {
        self.inner.load(id)
    }
    fn commit(
        &mut self,
        id: &SessionId,
        expected: Option<Revision>,
        c: Commit<'_>,
    ) -> Result<CommitOutcome> {
        if self.armed {
            self.armed = false;
            return Err(Error::Indeterminate);
        }
        self.inner.commit(id, expected, c)
    }
    fn pending_outbound(&self, id: &SessionId) -> Result<Vec<Outbound>> {
        self.inner.pending_outbound(id)
    }
    fn ack_outbound(&mut self, id: &SessionId, request: RequestId) -> Result<()> {
        self.inner.ack_outbound(id, request)
    }
    fn pending_events(&self, id: &SessionId) -> Result<Vec<Event>> {
        self.inner.pending_events(id)
    }
    fn ack_events(&mut self, id: &SessionId, upto: u64) -> Result<()> {
        self.inner.ack_events(id, upto)
    }
    fn delete(&mut self, id: &SessionId, expected: Revision) -> Result<()> {
        self.inner.delete(id, expected)
    }
}

/// `Indeterminate` raised before the write: the caller reloads, finds no
/// record, re-presents the same request, and it commits exactly once.
pub fn indeterminate_before_commit_leaves_nothing_and_re_presenting_commits_once<
    S: SessionStore,
>(
    mut s: FailBeforeCommitOnce<S>,
) {
    let make = || Commit {
        result: b"answer",
        outbound: Some(b"ct"),
        events: Some(b"ev"),
        ..commit(b"v1", 1, 1)
    };
    assert_eq!(
        s.commit(&id(1), None, make()).unwrap_err(),
        Error::Indeterminate
    );
    assert!(s.load(&id(1)).unwrap().is_none());
    assert_eq!(s.pending_outbound(&id(1)).unwrap(), Vec::<Outbound>::new());
    assert_eq!(s.pending_events(&id(1)).unwrap(), Vec::<Event>::new());
    assert_eq!(
        s.commit(&id(1), None, make()).unwrap(),
        CommitOutcome::Committed(1)
    );
    assert_eq!(s.pending_outbound(&id(1)).unwrap().len(), 1);
    assert_eq!(seqs(&s, &id(1)), vec![1]);
    assert!(matches!(
        s.commit(&id(1), None, make()).unwrap(),
        CommitOutcome::Replayed { revision: 1, .. }
    ));
}

/// Fault-injection shim: the wrapped provider makes the commit durable, then
/// the acknowledgement is lost once. Adapter crates wrap their real provider
/// in this to run [`indeterminate_commit_is_recovered_by_re_presenting`].
pub struct LoseAckOnce<S> {
    inner: S,
    armed: bool,
}

impl<S: SessionStore> LoseAckOnce<S> {
    /// Wrap `inner`, armed to lose the next successful commit's acknowledgement.
    pub fn new(inner: S) -> Self {
        Self { inner, armed: true }
    }
}

impl<S: SessionStore> SessionStore for LoseAckOnce<S> {
    fn load(&self, id: &SessionId) -> Result<Option<Record>> {
        self.inner.load(id)
    }
    fn commit(
        &mut self,
        id: &SessionId,
        expected: Option<Revision>,
        c: Commit<'_>,
    ) -> Result<CommitOutcome> {
        let out = self.inner.commit(id, expected, c)?;
        if self.armed {
            self.armed = false;
            return Err(Error::Indeterminate);
        }
        Ok(out)
    }
    fn pending_outbound(&self, id: &SessionId) -> Result<Vec<Outbound>> {
        self.inner.pending_outbound(id)
    }
    fn ack_outbound(&mut self, id: &SessionId, request: RequestId) -> Result<()> {
        self.inner.ack_outbound(id, request)
    }
    fn pending_events(&self, id: &SessionId) -> Result<Vec<Event>> {
        self.inner.pending_events(id)
    }
    fn ack_events(&mut self, id: &SessionId, upto: u64) -> Result<()> {
        self.inner.ack_events(id, upto)
    }
    fn delete(&mut self, id: &SessionId, expected: Revision) -> Result<()> {
        self.inner.delete(id, expected)
    }
}

/// After `Indeterminate`, re-presenting the same request recovers the stored
/// result and every effect is durable exactly once.
pub fn indeterminate_commit_is_recovered_by_re_presenting<S: SessionStore>(mut s: LoseAckOnce<S>) {
    let make = || Commit {
        result: b"answer",
        outbound: Some(b"ct"),
        events: Some(b"ev"),
        ..commit(b"v1", 1, 1)
    };
    assert_eq!(
        s.commit(&id(1), None, make()).unwrap_err(),
        Error::Indeterminate
    );
    assert_eq!(s.load(&id(1)).unwrap().unwrap().revision, 1);
    assert_eq!(
        s.commit(&id(1), None, make()).unwrap(),
        CommitOutcome::Replayed {
            revision: 1,
            result: b"answer".to_vec()
        }
    );
    assert_eq!(s.pending_outbound(&id(1)).unwrap().len(), 1);
    assert_eq!(s.pending_events(&id(1)).unwrap().len(), 1);
}
