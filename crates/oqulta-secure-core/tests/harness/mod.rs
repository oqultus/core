//! Reusable two-peer laboratory harness: two independent cores, two
//! independent platforms, one hostile link.
//!
//! This is the fixture the pairwise milestones are built on, written so it
//! does not have to be rewritten when one arrives. It supplies the three
//! things a `Core` needs that the crate deliberately does not ship:
//!
//! * [`SharedStore`] — a platform-shaped [`SessionStore`] the test keeps a
//!   handle to, so a peer's "device" survives its `Core` being dropped and
//!   rebuilt. Its correctness is not asserted by this file: it is proved by
//!   running the crate's own published provider contract
//!   (`store::conformance::run_all`) and crash matrix against it, which is
//!   exactly what a real platform adapter must do.
//! * [`PeerWrap`] — an authenticated [`KeyWrap`] with a per-peer wrapping key
//!   and real nonce discipline through
//!   [`MessageCounter`](oqulta_secure_core::primitives::aead::MessageCounter).
//!   The blob is `nonce || ciphertext||tag`, because `KeyWrap::wrap` takes
//!   `&self` and an unwrapper must recover the nonce it was sealed under.
//! * [`Link`] — an in-process transport that can reorder, duplicate, drop and
//!   corrupt frames, so a peer only ever sees bytes.
//!
//! **What this harness is not.** It is not an encryption demonstration. No
//! protocol is ratified (SC-01 is open), every protocol command in this build
//! answers `UnsupportedCapability`, and nothing here establishes a session,
//! authenticates an account or produces ciphertext for a message. It is also
//! not the reviewer's R3 "two-endpoint classical laboratory exchange"
//! (design record 91), which requires R0,
//! R1 and an accepted R2 implementation first.

#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use oqulta_secure_core::core::Core;
use oqulta_secure_core::primitives::aead::{self, MessageCounter, NONCE_LEN};
use oqulta_secure_core::primitives::keys::KeyWrap;
use oqulta_secure_core::store::{
    ArgsDigest, Commit, CommitOutcome, Event, Outbound, Record, RequestId, Revision, SealedState,
    SessionId, SessionStore,
};
use oqulta_secure_core::{Error, Result};
use zeroize::Zeroizing;

// ---------------------------------------------------------------- store

#[derive(Default)]
struct Entry {
    state: Zeroizing<Vec<u8>>,
    revision: Revision,
    outbox: Vec<Outbound>,
    events: Vec<Event>,
    issued_events: u64,
}

struct Ledgered {
    scope: SessionId,
    operation: u8,
    args: ArgsDigest,
    revision: Revision,
    result: Zeroizing<Vec<u8>>,
}

/// A platform-shaped provider. Independently written against the documented
/// contract in `oqulta_secure_core::store`, then held to it by that module's
/// own conformance suite; it is not a copy of the crate's internal test
/// provider, which is `cfg(test)`-only and unreachable from here.
#[derive(Default)]
pub(crate) struct Device {
    live: HashMap<SessionId, Entry>,
    tombstones: HashMap<SessionId, Revision>,
    ledger: HashMap<RequestId, Ledgered>,
    /// Durable writes this device has performed. A test asserting "nothing
    /// was written" compares this across the operation.
    writes: u64,
}

impl Device {
    /// Number of commits that changed durable state.
    #[must_use]
    pub(crate) fn writes(&self) -> u64 {
        self.writes
    }
}

/// A handle to one peer's [`Device`]. Cloning shares the device, which is how
/// a platform behaves: dropping and rebuilding a `Core` must not lose it.
#[derive(Clone, Default)]
pub(crate) struct SharedStore(Rc<RefCell<Device>>);

impl SharedStore {
    /// A fresh, empty device.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Durable writes performed so far.
    #[must_use]
    pub(crate) fn writes(&self) -> u64 {
        self.0.borrow().writes()
    }

    /// Whether any record or ledger entry exists at all.
    #[must_use]
    pub(crate) fn is_pristine(&self) -> bool {
        let d = self.0.borrow();
        d.live.is_empty() && d.tombstones.is_empty() && d.ledger.is_empty() && d.writes == 0
    }
}

impl SessionStore for SharedStore {
    fn load(&self, id: &SessionId) -> Result<Option<Record>> {
        Ok(self.0.borrow().live.get(id).map(|e| Record {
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
        let mut d = self.0.borrow_mut();

        // The core-wide request ledger is consulted before the CAS, so a
        // retry is answered even for a scope that has since been tombstoned,
        // and a reused id with a different binding is refused rather than
        // being reported as a stale success.
        if let Some(entry) = d.ledger.get(&commit.request) {
            return if entry.scope == *id
                && entry.operation == commit.operation
                && entry.args == commit.args
            {
                Ok(CommitOutcome::Replayed {
                    revision: entry.revision,
                    result: entry.result.to_vec(),
                })
            } else {
                Err(Error::RequestConflict)
            };
        }

        if let Some(&final_revision) = d.tombstones.get(id) {
            return Err(Error::StaleState {
                expected: expected.unwrap_or(0),
                actual: final_revision,
            });
        }

        let current = d.live.get(id).map(|e| e.revision);
        let next = match (expected, current) {
            (None, None) => 1,
            (Some(e), Some(actual)) if e == actual => {
                actual.checked_add(1).ok_or(Error::StorageFailure)?
            }
            (None, Some(actual)) => {
                return Err(Error::StaleState {
                    expected: 0,
                    actual,
                });
            }
            (Some(expected), Some(actual)) => return Err(Error::StaleState { expected, actual }),
            (Some(expected), None) => {
                return Err(Error::StaleState {
                    expected,
                    actual: 0,
                });
            }
        };

        // One transaction: every field below is written with no fallible step
        // in between, so no partial commit is observable.
        let entry = d.live.entry(*id).or_default();
        entry.state = Zeroizing::new(commit.state.to_vec());
        entry.revision = next;
        if let Some(bytes) = commit.outbound {
            entry.outbox.push(Outbound {
                request: commit.request,
                bytes: bytes.to_vec(),
            });
        }
        if let Some(bytes) = commit.events {
            entry.issued_events += 1;
            let seq = entry.issued_events;
            entry.events.push(Event {
                seq,
                bytes: bytes.to_vec(),
            });
        }
        d.ledger.insert(
            commit.request,
            Ledgered {
                scope: *id,
                operation: commit.operation,
                args: commit.args,
                revision: next,
                result: Zeroizing::new(commit.result.to_vec()),
            },
        );
        d.writes += 1;
        Ok(CommitOutcome::Committed(next))
    }

    fn pending_outbound(&self, id: &SessionId) -> Result<Vec<Outbound>> {
        Ok(self
            .0
            .borrow()
            .live
            .get(id)
            .map(|e| e.outbox.clone())
            .unwrap_or_default())
    }

    fn ack_outbound(&mut self, id: &SessionId, request: RequestId) -> Result<()> {
        if let Some(e) = self.0.borrow_mut().live.get_mut(id) {
            e.outbox.retain(|o| o.request != request);
        }
        Ok(())
    }

    fn pending_events(&self, id: &SessionId) -> Result<Vec<Event>> {
        Ok(self
            .0
            .borrow()
            .live
            .get(id)
            .map(|e| e.events.clone())
            .unwrap_or_default())
    }

    fn ack_events(&mut self, id: &SessionId, upto: u64) -> Result<()> {
        let mut d = self.0.borrow_mut();
        // The issued high-water mark, not the queue length: an ack names the
        // events that existed when it was first issued, so a retransmitted
        // ack can never remove an event committed afterwards. Checked before
        // any mutation.
        let high_water = d.live.get(id).map_or(0, |e| e.issued_events);
        if upto > high_water {
            return Err(Error::InvalidInput);
        }
        if let Some(e) = d.live.get_mut(id) {
            e.events.retain(|ev| ev.seq > upto);
        }
        Ok(())
    }

    fn delete(&mut self, id: &SessionId, expected: Revision) -> Result<()> {
        let mut d = self.0.borrow_mut();
        match d.live.get(id).map(|e| e.revision) {
            Some(actual) if actual == expected => {
                d.live.remove(id);
                d.tombstones.insert(*id, actual);
                Ok(())
            }
            Some(actual) => Err(Error::StaleState { expected, actual }),
            None => Err(Error::StaleState {
                expected,
                actual: d.tombstones.get(id).copied().unwrap_or(0),
            }),
        }
    }
}

// ---------------------------------------------------------------- key wrap

/// Per-peer authenticated key wrapping with counter-based nonces.
///
/// A real platform wrapper is the Keystore, the Secure Enclave or an HSM.
/// This one stands in for it with the primitives the crate already has, and
/// it is deliberately built the way the contract requires: authenticated
/// (so a tampered blob fails rather than returning garbage), bound to the
/// peer via the AAD, and never reusing a nonce under its wrapping key.
#[derive(Clone)]
pub(crate) struct PeerWrap {
    key: [u8; aead::KEY_LEN],
    label: &'static str,
    nonces: Rc<RefCell<MessageCounter>>,
    wraps: Rc<Cell<usize>>,
}

impl PeerWrap {
    /// A wrapper for `label` under `key`, starting its nonce counter at zero.
    #[must_use]
    pub(crate) fn new(label: &'static str, key: [u8; aead::KEY_LEN], nonce_prefix: u32) -> Self {
        Self {
            key,
            label,
            nonces: Rc::new(RefCell::new(MessageCounter::new(nonce_prefix))),
            wraps: Rc::new(Cell::new(0)),
        }
    }

    /// How many blobs this wrapper has sealed.
    #[must_use]
    pub(crate) fn wrap_count(&self) -> usize {
        self.wraps.get()
    }

    /// The counter position, which must always equal [`Self::wrap_count`].
    #[must_use]
    pub(crate) fn nonce_position(&self) -> u64 {
        self.nonces.borrow().position()
    }

    fn aead_key(&self) -> aead::AeadKey {
        aead::AeadKey::new(self.key)
    }
}

impl KeyWrap for PeerWrap {
    fn wrap(&self, secret: &[u8]) -> Result<Vec<u8>> {
        // Fresh nonce per call, refused rather than repeated on exhaustion.
        let nonce = self.nonces.borrow_mut().checked_next()?;
        let sealed = aead::seal(&self.aead_key(), &nonce, self.label.as_bytes(), secret)?;
        self.wraps.set(self.wraps.get() + 1);
        let mut blob = Vec::with_capacity(NONCE_LEN + sealed.len());
        blob.extend_from_slice(nonce.as_bytes());
        blob.extend_from_slice(&sealed);
        Ok(blob)
    }

    fn unwrap(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if blob.len() < NONCE_LEN {
            return Err(Error::AuthenticationFailed);
        }
        let (nonce_bytes, sealed) = blob.split_at(NONCE_LEN);
        let nonce =
            aead::Nonce::from_slice(nonce_bytes).map_err(|_| Error::AuthenticationFailed)?;
        aead::open(&self.aead_key(), &nonce, self.label.as_bytes(), sealed).map(Zeroizing::new)
    }
}

// ---------------------------------------------------------------- transport

/// What the link does to a frame on its way across.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    /// Deliver every frame once, in order.
    None,
    /// Deliver every frame twice.
    Duplicate,
    /// Deliver in reverse order.
    Reorder,
    /// Deliver nothing.
    DropAll,
    /// Flip one bit at `(byte, bit)` in every frame long enough to have it.
    FlipBit(usize, u8),
}

/// An in-process link between two peers. Frames are opaque bytes; the link
/// has no idea what a command or an outcome is, which is the point.
#[derive(Default)]
pub(crate) struct Link {
    queue: Vec<Vec<u8>>,
    delivered: usize,
}

impl Link {
    /// An empty link.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Put a frame in flight.
    pub(crate) fn send(&mut self, frame: Vec<u8>) {
        self.queue.push(frame);
    }

    /// Frames currently in flight.
    #[must_use]
    pub(crate) fn in_flight(&self) -> usize {
        self.queue.len()
    }

    /// Total frames ever delivered by this link.
    #[must_use]
    pub(crate) fn delivered(&self) -> usize {
        self.delivered
    }

    /// Drain everything in flight, applying `fault` on the way out.
    pub(crate) fn deliver(&mut self, fault: Fault) -> Vec<Vec<u8>> {
        let frames = core::mem::take(&mut self.queue);
        let out = match fault {
            Fault::None => frames,
            Fault::Duplicate => frames.iter().flat_map(|f| [f.clone(), f.clone()]).collect(),
            Fault::Reorder => frames.into_iter().rev().collect(),
            Fault::DropAll => Vec::new(),
            Fault::FlipBit(byte, bit) => frames
                .into_iter()
                .map(|mut f| {
                    if let Some(target) = f.get_mut(byte) {
                        *target ^= 1u8 << (bit % 8);
                    }
                    f
                })
                .collect(),
        };
        self.delivered += out.len();
        out
    }
}

// ---------------------------------------------------------------- peer

/// One peer: a `Core`, plus the handles to the platform it was built over.
pub(crate) struct Peer {
    /// Human-readable name, used in assertion messages only.
    pub(crate) label: &'static str,
    /// The core under test.
    pub(crate) core: Core<SharedStore, PeerWrap>,
    /// The device the core was built over; survives [`Peer::restart`].
    pub(crate) device: SharedStore,
    /// The wrapper the core was built over.
    pub(crate) wrap: PeerWrap,
}

impl Peer {
    /// Build a peer. `seed` separates its wrapping key and nonce prefix from
    /// every other peer's; it is synthetic test material, never a real key.
    #[must_use]
    pub(crate) fn new(label: &'static str, seed: u8) -> Self {
        let device = SharedStore::new();
        let wrap = PeerWrap::new(label, [seed; aead::KEY_LEN], u32::from(seed) << 24);
        Self {
            label,
            core: Core::new(device.clone(), wrap.clone()),
            device,
            wrap,
        }
    }

    /// Drop this peer's `Core` and build a new one over the same device and
    /// wrapper: a process restart, not a factory reset. The device is the
    /// platform's, so whatever it made durable is still there.
    pub(crate) fn restart(&mut self) {
        self.core = Core::new(self.device.clone(), self.wrap.clone());
    }

    /// Run one encoded command through this peer's core.
    pub(crate) fn execute(&mut self, command: &[u8]) -> Vec<u8> {
        self.core.execute(command)
    }
}

/// Peer A and peer B with a link in each direction. Nothing is shared between
/// them: separate devices, separate wrapping keys, separate nonce spaces.
pub(crate) struct TwoPeers {
    /// The initiating peer.
    pub(crate) a: Peer,
    /// The responding peer.
    pub(crate) b: Peer,
    /// A to B.
    pub(crate) a_to_b: Link,
    /// B to A.
    pub(crate) b_to_a: Link,
}

impl Default for TwoPeers {
    fn default() -> Self {
        Self::new()
    }
}

impl TwoPeers {
    /// Two fresh peers on fresh devices.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            a: Peer::new("peer-a", 0xA1),
            b: Peer::new("peer-b", 0xB2),
            a_to_b: Link::new(),
            b_to_a: Link::new(),
        }
    }
}
