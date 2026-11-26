//! Persistence boundary: one durable, compare-and-swap transaction per commit.
//!
//! The platform owns the database; the core owns the state machine. The
//! contract between them:
//!
//! * **One transaction per commit.** A [`Commit`] carries the new sealed
//!   state, the request id and argument digest it answers, any outbound
//!   ciphertext to enqueue, and any receive/replay event record. The provider
//!   makes all of them durable together or none of them. Two independent
//!   writes reported as atomic are a contract violation.
//! * **Single writer, monotonic revision.** A commit names the revision it
//!   was derived from; if the store holds a different one, the commit is
//!   refused with [`crate::error::Error::StaleState`] and nothing changes.
//! * **Request id binds the result, core-wide.** The request ledger is
//!   scoped to the whole store (one core/device), not to a session. An entry
//!   binds `(scope, operation, args)` and keeps the exact `result` bytes the
//!   commit answered with. Re-presenting the same request id with the same
//!   binding answers [`CommitOutcome::Replayed`] carrying that stored result,
//!   without writing: this is how a caller recovers an acknowledgement lost
//!   after a durable commit, and the result is recovered from the ledger,
//!   never re-derived from a revision. The same id with a different scope,
//!   operation or digest is [`crate::error::Error::RequestConflict`], never a
//!   stale success.
//! * **Results are not the transport queue.** `outbound` is what the
//!   transport sends and may be acknowledged away; `result` is what the
//!   caller was told and stays in the ledger for the retention period. Acking
//!   outbound never affects replay.
//! * **Receive events are durable and queryable.** A commit that consumed
//!   input records an opaque event; [`SessionStore::pending_events`] returns
//!   unacknowledged events in order and [`SessionStore::ack_events`] releases
//!   them. Crash recovery after a receive replays the events, never the
//!   decryption.
//! * **Retention floor.** A provider keeps ledger entries and events for at
//!   least the documented floor (recommended: 7 days or 10 000 entries,
//!   whichever is larger) and never evicts an entry younger than the
//!   platform's maximum retry window. Beyond the floor exactly-once is not
//!   promised and callers must not reuse ids. The in-memory provider keeps
//!   everything.
//! * **No id reuse after delete.** [`SessionStore::delete`] leaves a
//!   tombstone that keeps the final revision. A later create or a stale
//!   writer on the old id is refused; incarnations never restart at 1.
//! * **Persist before release.** Protocol code commits *before* returning
//!   ciphertext or plaintext to the caller. This is necessary, not
//!   sufficient: a whole-database rollback (backup restore, snapshot) defeats
//!   it, and the migration/threat-model documents own that case. A crash
//!   after the write loses at most a message; a crash before it can never
//!   reuse a nonce or re-accept a replay.
//! * **Opaque, sealed state.** The store sees bytes the core has already
//!   sealed; it must never need to interpret them. In memory those bytes live
//!   in [`SealedState`], which zeroizes on drop and redacts in `Debug`.
//! * **No callbacks while locked.** Providers must not re-enter the core or
//!   run application callbacks from inside any method here.
//!
//! Only a test-only in-memory provider lives in this crate. The executable
//! form of this contract is the `conformance` module and the crash matrix
//! in the `fault` module (both under the opt-in feature `test-support`);
//! every provider must pass both unchanged.

#[cfg(any(test, feature = "test-support"))]
pub mod conformance;
#[cfg(any(test, feature = "test-support"))]
pub mod fault;

use alloc::vec::Vec;
use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::Result;

/// Version of the [`SessionStore`] trait contract. Adapter crates pin the
/// version they implement (implementation packet STORE-01: agree the
/// `SessionStore` API version with the store implementer first). Bumped on any change
/// to the trait's methods or documented semantics.
pub const SESSION_STORE_API_VERSION: u32 = 1;

/// Monotonic record revision. Starts at 1 on creation; never restarts.
pub type Revision = u64;

/// Opaque session identifier chosen by the core (never by the peer).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId([u8; 16]);

impl SessionId {
    /// Length in bytes.
    pub const LEN: usize = 16;

    /// Wrap raw identifier bytes.
    #[must_use]
    pub const fn new(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// Raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SessionId({:02x}{:02x}{:02x}{:02x}…)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

/// Caller-chosen idempotency key for one commit, scoped to one core.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestId([u8; 16]);

impl RequestId {
    /// Length in bytes.
    pub const LEN: usize = 16;

    /// Wrap raw identifier bytes.
    #[must_use]
    pub const fn new(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// Raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Debug for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RequestId({:02x}{:02x}{:02x}{:02x}…)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

/// Digest of a commit's semantic arguments, computed by the core. The store
/// only compares it; it never needs to know what was hashed.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ArgsDigest([u8; 32]);

impl ArgsDigest {
    /// Wrap a digest.
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for ArgsDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ArgsDigest({:02x}{:02x}{:02x}{:02x}…)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

/// Sealed session state as the core hands it to the provider and gets it
/// back. Zeroizes on drop, compares in constant time, redacts in `Debug`.
#[derive(Clone)]
pub struct SealedState(Zeroizing<Vec<u8>>);

impl SealedState {
    /// Wrap sealed bytes. The caller's copy should itself be zeroized.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Borrow the bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the state is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SealedState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SealedState([REDACTED; {} bytes])", self.0.len())
    }
}

impl PartialEq for SealedState {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len() && bool::from(self.0.ct_eq(&other.0))
    }
}

impl Eq for SealedState {}

/// A loaded record: sealed state plus the revision it was read at.
#[derive(Debug, PartialEq, Eq)]
pub struct Record {
    /// Sealed state as the core committed it.
    pub state: SealedState,
    /// Revision to pass back as `expected` on the next commit.
    pub revision: Revision,
}

/// Everything one commit makes durable, together.
pub struct Commit<'a> {
    /// New sealed state.
    pub state: &'a [u8],
    /// Idempotency key for this commit. Core-scoped: unique across sessions.
    pub request: RequestId,
    /// Operation the request performed (the command kind byte). Part of the
    /// ledger binding so one id cannot answer for two different operations.
    pub operation: u8,
    /// Digest of the semantic arguments the core derived the commit from.
    pub args: ArgsDigest,
    /// The exact result payload the caller is told. Stored in the ledger so a
    /// retry recovers it verbatim. Possibly plaintext; redacted in `Debug`.
    pub result: &'a [u8],
    /// Ciphertext to enqueue for transport, if this commit produced any.
    pub outbound: Option<&'a [u8]>,
    /// Receive-event / replay-ledger record, if this commit consumed input.
    /// Opaque to the provider.
    pub events: Option<&'a [u8]>,
}

impl fmt::Debug for Commit<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Commit")
            .field(
                "state",
                &format_args!("[REDACTED; {} bytes]", self.state.len()),
            )
            .field("request", &self.request)
            .field("operation", &self.operation)
            .field("args", &self.args)
            .field(
                "result",
                &format_args!("[REDACTED; {} bytes]", self.result.len()),
            )
            .field("outbound", &self.outbound.map(<[u8]>::len))
            .field("events", &self.events.map(<[u8]>::len))
            .finish()
    }
}

/// What a commit did.
#[derive(Clone, PartialEq, Eq)]
pub enum CommitOutcome {
    /// Written now; the new revision.
    Committed(Revision),
    /// This request id, with the same `(scope, operation, args)` binding, was
    /// already durable. Nothing was written. `result` is the exact payload
    /// the original commit answered with.
    Replayed {
        /// Revision the original commit produced.
        revision: Revision,
        /// Stored result of the original commit. Possibly plaintext.
        result: Vec<u8>,
    },
}

impl CommitOutcome {
    /// The revision in either case.
    #[must_use]
    pub fn revision(&self) -> Revision {
        match self {
            Self::Committed(r) | Self::Replayed { revision: r, .. } => *r,
        }
    }
}

impl fmt::Debug for CommitOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Committed(r) => write!(f, "Committed({r})"),
            Self::Replayed { revision, result } => {
                write!(
                    f,
                    "Replayed {{ revision: {revision}, result: [REDACTED; {} bytes] }}",
                    result.len()
                )
            }
        }
    }
}

/// One durable receive event recorded by a commit.
#[derive(Clone, PartialEq, Eq)]
pub struct Event {
    /// Monotonic per-session sequence number, starting at 1.
    pub seq: u64,
    /// Opaque event record as the core committed it. Possibly plaintext.
    pub bytes: Vec<u8>,
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Event {{ seq: {}, bytes: [REDACTED; {} bytes] }}",
            self.seq,
            self.bytes.len()
        )
    }
}

/// One queued outbound item.
#[derive(Clone, PartialEq, Eq)]
pub struct Outbound {
    /// The commit that produced it.
    pub request: RequestId,
    /// Ciphertext for the transport. Opaque.
    pub bytes: Vec<u8>,
}

impl fmt::Debug for Outbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Outbound {{ request: {:?}, bytes: [{} bytes] }}",
            self.request,
            self.bytes.len()
        )
    }
}

/// Transactional, CAS-gated session persistence provided by the platform.
pub trait SessionStore {
    /// Load the live record for `id`, or `None` if absent or tombstoned.
    fn load(&self, id: &SessionId) -> Result<Option<Record>>;

    /// Make `commit` durable for `id`, atomically, if `expected` matches.
    ///
    /// * `expected = None` creates the record; refused with
    ///   [`crate::error::Error::StaleState`] if one exists or ever existed (tombstone).
    /// * `expected = Some(r)` replaces the record only if its current revision
    ///   is exactly `r`; otherwise [`crate::error::Error::StaleState`] with the actual
    ///   revision, and nothing changes.
    /// * Before the CAS, the core-wide request ledger is consulted: same id
    ///   with the same `(scope, operation, args)` → [`CommitOutcome::Replayed`]
    ///   carrying the stored result (no write); same id with any difference →
    ///   [`crate::error::Error::RequestConflict`].
    ///
    /// Must not return until the whole commit is durable. If durability is
    /// unknown (I/O error after the write was issued), return
    /// [`crate::error::Error::Indeterminate`]; the caller will reload and re-present the
    /// same request id to learn the truth.
    fn commit(
        &mut self,
        id: &SessionId,
        expected: Option<Revision>,
        commit: Commit<'_>,
    ) -> Result<CommitOutcome>;

    /// Outbound items committed for `id` and not yet acknowledged, oldest first.
    fn pending_outbound(&self, id: &SessionId) -> Result<Vec<Outbound>>;

    /// Mark the outbound item from `request` as handed to the transport.
    /// Idempotent: acknowledging an unknown or already-acknowledged item is `Ok`.
    /// Never affects the request ledger or replay.
    fn ack_outbound(&mut self, id: &SessionId, request: RequestId) -> Result<()>;

    /// Receive events committed for `id` and not yet acknowledged, in
    /// sequence order.
    fn pending_events(&self, id: &SessionId) -> Result<Vec<Event>>;

    /// Acknowledge every event with `seq <= upto`.
    ///
    /// `upto` must not exceed the highest sequence number ever issued for
    /// `id` (the issued high-water mark, which survives queue drains and
    /// restarts); a larger value is refused with
    /// [`crate::error::Error::InvalidInput`] and nothing changes. This is what
    /// makes a retried ack safe: an ack names a set of events that existed
    /// when it was first issued, so retransmitting it can never remove an
    /// event committed later. Acknowledging an already-acknowledged range, or
    /// `upto = 0`, is `Ok`.
    fn ack_events(&mut self, id: &SessionId, upto: u64) -> Result<()>;

    /// Tombstone `id` if its revision is exactly `expected`. The id can never
    /// be created again; its final revision is retained for CAS answers.
    fn delete(&mut self, id: &SessionId, expected: Revision) -> Result<()>;
}

/// In-memory provider for tests. Not durable, not for production, and
/// compiled only under `cfg(test)` so it cannot be wired in by accident.
/// Its request ledger is unbounded; a real provider documents its retention.
#[cfg(test)]
pub(crate) mod memory {
    use alloc::vec::Vec;
    use std::collections::HashMap;

    use zeroize::Zeroizing;

    use super::{
        ArgsDigest, Commit, CommitOutcome, Event, Outbound, Record, RequestId, Result, Revision,
        SealedState, SessionId, SessionStore,
    };
    use crate::error::Error;

    struct Entry {
        state: Zeroizing<Vec<u8>>,
        revision: Revision,
        outbox: Vec<Outbound>,
        events: Vec<Event>,
        next_event_seq: u64,
    }

    struct LedgerEntry {
        scope: SessionId,
        operation: u8,
        args: ArgsDigest,
        revision: Revision,
        result: Zeroizing<Vec<u8>>,
    }

    #[derive(Default)]
    pub(crate) struct MemoryStore {
        live: HashMap<SessionId, Entry>,
        tombstones: HashMap<SessionId, Revision>,
        /// Core-wide: one request id, one binding, regardless of session.
        ledger: HashMap<RequestId, LedgerEntry>,
    }

    impl SessionStore for MemoryStore {
        fn load(&self, id: &SessionId) -> Result<Option<Record>> {
            Ok(self.live.get(id).map(|e| Record {
                state: SealedState::new(e.state.to_vec()),
                revision: e.revision,
            }))
        }

        fn commit(
            &mut self,
            id: &SessionId,
            expected: Option<Revision>,
            commit: Commit<'_>,
        ) -> Result<CommitOutcome> {
            // Ledger first: a retry must be answered even for a tombstoned
            // scope, and a conflicting reuse must be refused before CAS.
            if let Some(le) = self.ledger.get(&commit.request) {
                return if le.scope == *id
                    && le.operation == commit.operation
                    && le.args == commit.args
                {
                    Ok(CommitOutcome::Replayed {
                        revision: le.revision,
                        result: le.result.to_vec(),
                    })
                } else {
                    Err(Error::RequestConflict)
                };
            }
            if let Some(&final_rev) = self.tombstones.get(id) {
                return Err(Error::StaleState {
                    expected: expected.unwrap_or(0),
                    actual: final_rev,
                });
            }
            let current = self.live.get(id).map(|e| e.revision);
            let next = match (expected, current) {
                (None, None) => 1,
                (Some(e), Some(a)) if e == a => a.checked_add(1).ok_or(Error::StorageFailure)?,
                (None, Some(a)) => {
                    return Err(Error::StaleState {
                        expected: 0,
                        actual: a,
                    })
                }
                (Some(e), Some(a)) => {
                    return Err(Error::StaleState {
                        expected: e,
                        actual: a,
                    })
                }
                (Some(e), None) => {
                    return Err(Error::StaleState {
                        expected: e,
                        actual: 0,
                    })
                }
            };
            let entry = self.live.entry(*id).or_insert_with(|| Entry {
                state: Zeroizing::new(Vec::new()),
                revision: 0,
                outbox: Vec::new(),
                events: Vec::new(),
                next_event_seq: 1,
            });
            // All-or-nothing: every record is updated here, with no fallible
            // step in between, so a partial commit cannot be observed.
            entry.state = Zeroizing::new(commit.state.to_vec());
            entry.revision = next;
            if let Some(bytes) = commit.outbound {
                entry.outbox.push(Outbound {
                    request: commit.request,
                    bytes: bytes.to_vec(),
                });
            }
            if let Some(ev) = commit.events {
                entry.events.push(Event {
                    seq: entry.next_event_seq,
                    bytes: ev.to_vec(),
                });
                entry.next_event_seq += 1;
            }
            self.ledger.insert(
                commit.request,
                LedgerEntry {
                    scope: *id,
                    operation: commit.operation,
                    args: commit.args,
                    revision: next,
                    result: Zeroizing::new(commit.result.to_vec()),
                },
            );
            Ok(CommitOutcome::Committed(next))
        }

        fn pending_outbound(&self, id: &SessionId) -> Result<Vec<Outbound>> {
            Ok(self
                .live
                .get(id)
                .map(|e| e.outbox.clone())
                .unwrap_or_default())
        }

        fn ack_outbound(&mut self, id: &SessionId, request: RequestId) -> Result<()> {
            if let Some(e) = self.live.get_mut(id) {
                e.outbox.retain(|o| o.request != request);
            }
            Ok(())
        }

        fn pending_events(&self, id: &SessionId) -> Result<Vec<Event>> {
            Ok(self
                .live
                .get(id)
                .map(|e| e.events.clone())
                .unwrap_or_default())
        }

        fn ack_events(&mut self, id: &SessionId, upto: u64) -> Result<()> {
            // Issued high-water mark: next_event_seq - 1 for a live scope, 0
            // for a scope that never issued an event. Checked before any
            // mutation so a refused ack leaves the queue untouched.
            let high_water = self.live.get(id).map_or(0, |e| e.next_event_seq - 1);
            if upto > high_water {
                return Err(Error::InvalidInput);
            }
            if let Some(e) = self.live.get_mut(id) {
                e.events.retain(|ev| ev.seq > upto);
            }
            Ok(())
        }

        fn delete(&mut self, id: &SessionId, expected: Revision) -> Result<()> {
            match self.live.get(id).map(|e| e.revision) {
                Some(actual) if actual == expected => {
                    self.live.remove(id);
                    self.tombstones.insert(*id, actual);
                    Ok(())
                }
                Some(actual) => Err(Error::StaleState { expected, actual }),
                None => Err(Error::StaleState {
                    expected,
                    actual: self.tombstones.get(id).copied().unwrap_or(0),
                }),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::memory::MemoryStore;
    use super::*;
    use crate::error::Error;
    use alloc::format;
    use alloc::vec;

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
    fn committed(n: Revision) -> CommitOutcome {
        CommitOutcome::Committed(n)
    }

    #[test]
    fn in_memory_provider_passes_the_conformance_suite() {
        super::conformance::run_all(MemoryStore::default);
    }

    #[test]
    fn create_then_update_with_correct_revision() {
        let mut s = MemoryStore::default();
        assert_eq!(
            s.commit(&id(1), None, commit(b"v1", 1, 1)).unwrap(),
            committed(1)
        );
        let rec = s.load(&id(1)).unwrap().unwrap();
        assert_eq!(rec.state.as_bytes(), b"v1");
        assert_eq!(rec.revision, 1);
        assert_eq!(
            s.commit(&id(1), Some(1), commit(b"v2", 2, 2)).unwrap(),
            committed(2)
        );
        assert_eq!(s.load(&id(1)).unwrap().unwrap().state.as_bytes(), b"v2");
    }

    #[test]
    fn stale_write_is_refused_and_changes_nothing() {
        let mut s = MemoryStore::default();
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

    #[test]
    fn create_over_existing_and_update_of_missing_are_refused() {
        let mut s = MemoryStore::default();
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

    #[test]
    fn same_request_same_binding_replays_stored_result_without_writing() {
        let mut s = MemoryStore::default();
        s.commit(&id(1), None, commit(b"v1", 1, 1)).unwrap();
        let c = Commit {
            result: b"the-exact-answer",
            ..commit(b"v2", 2, 2)
        };
        assert_eq!(s.commit(&id(1), Some(1), c).unwrap(), committed(2));
        // Ack lost; caller retries with the same request, and a stale
        // `expected` because it never learned revision 2.
        let c = Commit {
            result: b"the-exact-answer",
            ..commit(b"v2", 2, 2)
        };
        assert_eq!(
            s.commit(&id(1), Some(1), c).unwrap(),
            CommitOutcome::Replayed {
                revision: 2,
                result: b"the-exact-answer".to_vec()
            }
        );
        assert_eq!(s.load(&id(1)).unwrap().unwrap().revision, 2);
    }

    #[test]
    fn same_request_different_args_operation_or_scope_is_a_conflict() {
        let mut s = MemoryStore::default();
        s.commit(&id(1), None, commit(b"v1", 1, 1)).unwrap();
        // different args
        assert_eq!(
            s.commit(&id(1), Some(1), commit(b"other", 1, 9))
                .unwrap_err(),
            Error::RequestConflict
        );
        // different operation
        let c = Commit {
            operation: 0x22,
            ..commit(b"other", 1, 1)
        };
        assert_eq!(
            s.commit(&id(1), Some(1), c).unwrap_err(),
            Error::RequestConflict
        );
        // different scope (review m4_storage_gaps probe (a), inverted)
        assert_eq!(
            s.commit(&id(2), None, commit(b"state-b", 1, 2))
                .unwrap_err(),
            Error::RequestConflict
        );
        assert_eq!(
            s.commit(&id(2), None, commit(b"state-b", 1, 1))
                .unwrap_err(),
            Error::RequestConflict
        );
        assert!(s.load(&id(2)).unwrap().is_none());
        assert_eq!(s.load(&id(1)).unwrap().unwrap().revision, 1);
    }

    #[test]
    fn acknowledged_output_is_recoverable_from_replayed_result() {
        // Review m4_storage_gaps probe (b), inverted: after the transport has
        // acked the outbound and a later commit has moved the state on, a
        // retry of the first request still recovers its exact result.
        let mut s = MemoryStore::default();
        let first = Commit {
            state: b"first-state",
            request: req(7),
            operation: 0x21,
            args: args(1),
            result: b"PUBLIC-SYNTHETIC-RESULT-1",
            outbound: Some(b"PUBLIC-SYNTHETIC-CIPHERTEXT"),
            events: None,
        };
        s.commit(&id(1), None, first).unwrap();
        s.ack_outbound(&id(1), req(7)).unwrap();
        s.commit(&id(1), Some(1), commit(b"newer-state", 8, 8))
            .unwrap();
        let retry = Commit {
            state: b"first-state",
            request: req(7),
            operation: 0x21,
            args: args(1),
            result: b"ignored-on-replay",
            outbound: Some(b"PUBLIC-SYNTHETIC-CIPHERTEXT"),
            events: None,
        };
        assert_eq!(
            s.commit(&id(1), None, retry).unwrap(),
            CommitOutcome::Replayed {
                revision: 1,
                result: b"PUBLIC-SYNTHETIC-RESULT-1".to_vec()
            }
        );
        assert_eq!(s.pending_outbound(&id(1)).unwrap(), Vec::<Outbound>::new());
        assert_eq!(
            s.load(&id(1)).unwrap().unwrap().state.as_bytes(),
            b"newer-state"
        );
    }

    #[test]
    fn outbound_and_events_are_committed_atomically_with_state() {
        let mut s = MemoryStore::default();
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
        // A refused commit enqueues nothing and records nothing.
        let c2 = Commit {
            outbound: Some(b"never"),
            events: Some(b"never"),
            ..commit(b"v2", 2, 2)
        };
        assert!(s.commit(&id(1), Some(99), c2).is_err());
        assert_eq!(s.pending_outbound(&id(1)).unwrap().len(), 1);
        assert_eq!(s.pending_events(&id(1)).unwrap().len(), 1);
        // The refused request id was not consumed by the ledger.
        assert_eq!(
            s.commit(&id(1), Some(1), commit(b"v2", 2, 2)).unwrap(),
            committed(2)
        );
    }

    #[test]
    fn events_are_sequenced_and_ack_is_idempotent() {
        let mut s = MemoryStore::default();
        s.commit(
            &id(1),
            None,
            Commit {
                events: Some(b"e1"),
                ..commit(b"v1", 1, 1)
            },
        )
        .unwrap();
        s.commit(
            &id(1),
            Some(1),
            Commit {
                events: Some(b"e2"),
                ..commit(b"v2", 2, 2)
            },
        )
        .unwrap();
        s.commit(
            &id(1),
            Some(2),
            Commit {
                events: Some(b"e3"),
                ..commit(b"v3", 3, 3)
            },
        )
        .unwrap();
        let ev = s.pending_events(&id(1)).unwrap();
        assert_eq!(ev.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![1, 2, 3]);
        s.ack_events(&id(1), 2).unwrap();
        assert_eq!(
            s.pending_events(&id(1)).unwrap(),
            vec![Event {
                seq: 3,
                bytes: b"e3".to_vec()
            }]
        );
        s.ack_events(&id(1), 2).unwrap();
        s.ack_events(&id(1), 3).unwrap();
        assert_eq!(s.pending_events(&id(1)).unwrap(), Vec::<Event>::new());
        s.ack_events(&id(1), 0).unwrap();
        // Sequence numbers never restart after ack or drain.
        s.commit(
            &id(1),
            Some(3),
            Commit {
                events: Some(b"e4"),
                ..commit(b"v4", 4, 4)
            },
        )
        .unwrap();
        assert_eq!(s.pending_events(&id(1)).unwrap()[0].seq, 4);
    }

    #[test]
    fn future_watermark_ack_is_refused_without_mutation() {
        // Review probe R3d (`m6_event_ack.rs`), inverted: an ack beyond
        // the issued high-water mark is refused, so retransmitting it later
        // cannot delete an event committed in between.
        let mut s = MemoryStore::default();
        let ev = |n: u8| Commit {
            operation: 0x22,
            events: Some(b"synthetic-event"),
            ..commit(b"st", n, n)
        };
        s.commit(&id(1), None, ev(1)).unwrap();
        assert_eq!(s.pending_events(&id(1)).unwrap()[0].seq, 1);
        assert_eq!(s.ack_events(&id(1), 100).unwrap_err(), Error::InvalidInput);
        assert_eq!(
            s.pending_events(&id(1)).unwrap().len(),
            1,
            "refused ack must not mutate"
        );
        s.commit(&id(1), Some(1), ev(2)).unwrap();
        assert_eq!(s.ack_events(&id(1), 100).unwrap_err(), Error::InvalidInput);
        let seqs: Vec<u64> = s
            .pending_events(&id(1))
            .unwrap()
            .iter()
            .map(|e| e.seq)
            .collect();
        assert_eq!(seqs, vec![1, 2]);
        // Exactly the high-water mark is valid.
        s.ack_events(&id(1), 2).unwrap();
        assert_eq!(s.pending_events(&id(1)).unwrap(), Vec::<Event>::new());
    }

    #[test]
    fn repeated_valid_ack_with_intervening_event_keeps_the_new_event() {
        let mut s = MemoryStore::default();
        let ev = |n: u8| Commit {
            events: Some(b"e"),
            ..commit(b"st", n, n)
        };
        s.commit(&id(1), None, ev(1)).unwrap();
        s.commit(&id(1), Some(1), ev(2)).unwrap();
        s.ack_events(&id(1), 2).unwrap();
        s.commit(&id(1), Some(2), ev(3)).unwrap();
        // The transport retransmits its earlier ack.
        s.ack_events(&id(1), 2).unwrap();
        let seqs: Vec<u64> = s
            .pending_events(&id(1))
            .unwrap()
            .iter()
            .map(|e| e.seq)
            .collect();
        assert_eq!(seqs, vec![3]);
    }

    #[test]
    fn ack_on_absent_scope_accepts_only_zero() {
        let mut s = MemoryStore::default();
        s.ack_events(&id(9), 0).unwrap();
        assert_eq!(s.ack_events(&id(9), 1).unwrap_err(), Error::InvalidInput);
        // A scope that exists but never issued an event behaves the same.
        s.commit(&id(1), None, commit(b"v1", 1, 1)).unwrap();
        s.ack_events(&id(1), 0).unwrap();
        assert_eq!(s.ack_events(&id(1), 1).unwrap_err(), Error::InvalidInput);
    }

    #[test]
    fn high_water_mark_survives_a_full_drain() {
        // A full queue drain is NOT a process restart; the in-memory provider
        // cannot restart. This shows only that draining every event keeps the
        // issued mark: the next event continues the sequence and the old
        // watermark stays valid. Real restart/restore is a G3 adapter test.
        let mut s = MemoryStore::default();
        let ev = |n: u8| Commit {
            events: Some(b"e"),
            ..commit(b"st", n, n)
        };
        s.commit(&id(1), None, ev(1)).unwrap();
        s.commit(&id(1), Some(1), ev(2)).unwrap();
        s.ack_events(&id(1), 2).unwrap();
        assert_eq!(s.pending_events(&id(1)).unwrap(), Vec::<Event>::new());
        assert_eq!(s.ack_events(&id(1), 3).unwrap_err(), Error::InvalidInput);
        s.commit(&id(1), Some(2), ev(3)).unwrap();
        s.ack_events(&id(1), 2).unwrap();
        assert_eq!(s.pending_events(&id(1)).unwrap()[0].seq, 3);
        s.ack_events(&id(1), 3).unwrap();
        assert_eq!(s.pending_events(&id(1)).unwrap(), Vec::<Event>::new());
    }

    #[test]
    fn ack_outbound_is_idempotent_and_does_not_touch_ledger() {
        let mut s = MemoryStore::default();
        s.commit(
            &id(1),
            None,
            Commit {
                outbound: Some(b"c"),
                ..commit(b"v1", 1, 1)
            },
        )
        .unwrap();
        s.ack_outbound(&id(1), req(1)).unwrap();
        assert_eq!(s.pending_outbound(&id(1)).unwrap(), Vec::<Outbound>::new());
        s.ack_outbound(&id(1), req(1)).unwrap();
        s.ack_outbound(&id(7), req(1)).unwrap();
        assert!(matches!(
            s.commit(&id(1), None, commit(b"v1", 1, 1)).unwrap(),
            CommitOutcome::Replayed { revision: 1, .. }
        ));
    }

    #[test]
    fn delete_tombstones_and_id_is_never_reusable() {
        let mut s = MemoryStore::default();
        s.commit(&id(1), None, commit(b"v1", 1, 1)).unwrap();
        s.commit(&id(1), Some(1), commit(b"v2", 2, 2)).unwrap();
        assert_eq!(
            s.delete(&id(1), 1).unwrap_err(),
            Error::StaleState {
                expected: 1,
                actual: 2
            }
        );
        assert_eq!(s.delete(&id(1), 2), Ok(()));
        assert_eq!(s.load(&id(1)).unwrap(), None);
        // The reviewer R4 regression: re-create after delete must not restart at 1,
        // and a stale writer that still believes revision 1 must lose.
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
        // A retry of a request committed before the delete is still answered
        // from the ledger, so a lost ack across a delete is recoverable.
        assert!(matches!(
            s.commit(&id(1), Some(1), commit(b"v2", 2, 2)).unwrap(),
            CommitOutcome::Replayed { revision: 2, .. }
        ));
    }

    /// A provider that makes the commit durable and then loses the
    /// acknowledgement (I/O error after the write was issued). The second
    /// presentation of the same request must recover the stored result.
    struct LoseAckOnce {
        inner: MemoryStore,
        armed: bool,
    }

    impl SessionStore for LoseAckOnce {
        fn load(&self, id: &SessionId) -> Result<Option<Record>> {
            self.inner.load(id)
        }
        fn commit(
            &mut self,
            id: &SessionId,
            expected: Option<Revision>,
            commit: Commit<'_>,
        ) -> Result<CommitOutcome> {
            let out = self.inner.commit(id, expected, commit)?;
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

    #[test]
    fn unknown_durability_is_recovered_by_re_presenting_the_request() {
        let mut s = LoseAckOnce {
            inner: MemoryStore::default(),
            armed: true,
        };
        let c = Commit {
            result: b"answer",
            outbound: Some(b"ct"),
            events: Some(b"ev"),
            ..commit(b"v1", 1, 1)
        };
        assert_eq!(s.commit(&id(1), None, c).unwrap_err(), Error::Indeterminate);
        // The caller must not retry the mutation blindly: it reloads, sees the
        // store moved on, and re-presents the same request to learn the truth.
        assert_eq!(s.load(&id(1)).unwrap().unwrap().revision, 1);
        let c = Commit {
            result: b"answer",
            outbound: Some(b"ct"),
            events: Some(b"ev"),
            ..commit(b"v1", 1, 1)
        };
        assert_eq!(
            s.commit(&id(1), None, c).unwrap(),
            CommitOutcome::Replayed {
                revision: 1,
                result: b"answer".to_vec()
            }
        );
        // Effects were durable exactly once.
        assert_eq!(s.pending_outbound(&id(1)).unwrap().len(), 1);
        assert_eq!(s.pending_events(&id(1)).unwrap().len(), 1);
    }

    #[test]
    fn debug_output_redacts_state_result_and_events() {
        let rec = Record {
            state: SealedState::new(b"PUBLIC-TEST-STATE".to_vec()),
            revision: 1,
        };
        let out = format!("{rec:?}");
        assert!(out.contains("[REDACTED; 17 bytes]"), "{out}");
        assert!(!out.contains("PUBLIC-TEST-STATE"));
        let c = Commit {
            state: b"PUBLIC-TEST-STATE",
            request: req(1),
            operation: 0x21,
            args: args(1),
            result: b"PUBLIC-RESULT",
            outbound: Some(b"PUBLIC-CT"),
            events: Some(b"PUBLIC-EV"),
        };
        let out = format!("{c:?}");
        for m in [
            "PUBLIC-TEST-STATE",
            "PUBLIC-RESULT",
            "PUBLIC-CT",
            "PUBLIC-EV",
        ] {
            assert!(!out.contains(m), "{out}");
        }
        let r = CommitOutcome::Replayed {
            revision: 3,
            result: b"PUBLIC-RESULT".to_vec(),
        };
        assert_eq!(
            format!("{r:?}"),
            "Replayed { revision: 3, result: [REDACTED; 13 bytes] }"
        );
        let e = Event {
            seq: 2,
            bytes: b"PUBLIC-EV".to_vec(),
        };
        assert_eq!(
            format!("{e:?}"),
            "Event { seq: 2, bytes: [REDACTED; 9 bytes] }"
        );
        assert_eq!(format!("{:?}", id(0xAB)), "SessionId(abababab…)");
    }

    #[test]
    fn sealed_state_equality_is_by_value() {
        assert_eq!(
            SealedState::new(b"a".to_vec()),
            SealedState::new(b"a".to_vec())
        );
        assert_ne!(
            SealedState::new(b"a".to_vec()),
            SealedState::new(b"b".to_vec())
        );
        assert_ne!(
            SealedState::new(b"a".to_vec()),
            SealedState::new(b"ab".to_vec())
        );
    }
}
