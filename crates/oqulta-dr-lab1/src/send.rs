//! Commit-before-release sequencing for the sending side.
//!
//! **Ruled by the reviewer on 2026-10-17**, question 1 of
//! `docs/restart-and-key-reuse.md`: the sending side commits
//! before it releases, symmetric with the receive rule doc 23 already states
//! (*"Commit new state, replay disposition, result and event atomically
//! before releasing plaintext"*), with the sending chain key persisted
//! alongside the index.
//!
//! ## Why the rule is what it is
//!
//! For this profile the CBC IV is derived from the message key — doc 23's
//! encryption KDF yields *"first32 AES-256-CBC key, next32 HMAC-SHA256 key,
//! last16 IV"* — so IV uniqueness is **not** an independent property. It
//! follows from message-key uniqueness, which follows from `(chain key, chain
//! index)` uniqueness. Re-issuing an index reproduces the cipher key, the MAC
//! key *and* the IV at once.
//!
//! The precise hazard is narrower than "re-issuing an index", and the
//! distinction is what makes the rule cheap:
//!
//! * Derive a message key for index `n`, encrypt, then crash **without having
//!   released the frame**. No ciphertext under that key exists anywhere, so
//!   re-deriving `n` after the restart is safe.
//! * Derive, encrypt, **release the frame**, then crash before the advanced
//!   state is durable. Now a ciphertext under `(CK, n)` is in the world and
//!   the restarted session would issue `n` again. That is the catastrophe.
//!
//! So the invariant is exactly: **a frame must not be released until the
//! advanced state is durable.** A crash before the commit loses a message; it
//! can never reuse a key.
//!
//! ## How the rule is made unavoidable
//!
//! Not by documentation. [`SendState::stage`] advances nothing and hands back
//! a [`StagedSend`] that holds the advanced state but will not give up the
//! header. The only way to obtain the header and the new [`SendState`] is
//! [`StagedSend::release`], which consumes a [`DurabilityReceipt`] — and a
//! receipt is bound to the specific stage it was minted for, so one stage's
//! frame can never be released against another stage's commit. Dropping a
//! [`StagedSend`] releases nothing and advances nothing, which is the safe
//! outcome above.
//!
//! What the types **cannot** do is verify that the platform really wrote to
//! disk. [`DurabilityReceipt::for_stage`] is an assertion by the platform
//! adapter, to be called only after its store returned a committed revision.
//! Calling it earlier is the one way to defeat the rule and is a named review
//! item in the adapter, not something this crate can detect.
//!
//! ## Still no cryptography
//!
//! Nothing here derives a key, encrypts, or produces a tag. `stage` takes the
//! message key a provider would have produced as an opaque value and never
//! looks at it; there is no provider to produce one, so the sequencing is
//! exercised by tests with synthetic bytes and nothing else.

use zeroize::Zeroizing;

use crate::counter::ChainIndex;
use crate::error::{LabError, LabResult};
use crate::header::Header;
use crate::identity::{Generation, Revision, SessionId};
use crate::keys::ChainKey;
use crate::profile::{HEADER_DH_LEN, KEY_LEN};

/// Version byte of the durable sending record. Bumped on any layout change.
pub const SEND_RECORD_VERSION: u8 = 0x02;

/// Encoded length of the durable sending record:
/// `version(1) || session(16) || generation:u64BE(8) || ratchet_public(32) ||
/// pn:u64BE(8) || ns:u64BE(8) || chain_key(32)`.
///
/// Version 0x02 added `session` and `generation` for SEND-A1 (found in
/// review): a restored state must keep its identity, or a receipt minted
/// after a restart could release a candidate from another session. The
/// revision is deliberately **not** in the record — it is the store's
/// bookkeeping, not the session's, and is supplied by
/// [`SendState::at_revision`] on restore.
pub const SEND_RECORD_LEN: usize =
    1 + crate::identity::SESSION_ID_LEN + 8 + HEADER_DH_LEN + 8 + 8 + KEY_LEN;

/// A stage identifier: which candidate, in which session, at which point in
/// its lineage, against which revision.
///
/// Opaque and obtainable only from a [`StagedSend`]. It binds a
/// [`DurabilityReceipt`] to one candidate, which is what stops a
/// reserve-ahead implementation releasing one message against another's
/// commit.
///
/// All four components are load-bearing, and SEND-A1 (found in
/// review) is why. Until 2026-10-19 this was `StageToken(u64)` carrying the
/// chain index alone, so two different states at the same index minted
/// interchangeable tokens: a receipt for session A's message 5 released
/// session B's message 5, and a receipt for a superseded state released the
/// state that replaced it.
///
/// * `session` — cross-session release is refused.
/// * `generation` — a superseded state's candidate cannot be released by a
///   receipt minted for its successor, or the reverse.
/// * `index` — same-session, same-generation candidates at different indices
///   stay distinct.
/// * `parent_revision` — the revision the staged state was committed at, so a
///   receipt that does not advance past it is stale rather than fresh proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StageToken {
    session: SessionId,
    generation: Generation,
    index: u64,
    parent_revision: Revision,
}

impl StageToken {
    /// Which session this candidate belongs to.
    #[must_use]
    pub const fn session(&self) -> SessionId {
        self.session
    }

    /// Which point in the session's lineage staged it.
    #[must_use]
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// The revision the staging state was committed at.
    #[must_use]
    pub const fn parent_revision(&self) -> Revision {
        self.parent_revision
    }
}

/// The sending half of a session's state: everything that must be durable for
/// the session to send safely.
#[derive(Debug, PartialEq, Eq)]
pub struct SendState {
    session: SessionId,
    generation: Generation,
    revision: Revision,
    ratchet_public: [u8; HEADER_DH_LEN],
    previous_chain_length: u64,
    chain_index: ChainIndex,
    chain_key: ChainKey,
}

impl SendState {
    /// Begin a sending chain. `chain_key` is the chain key a provider
    /// produced for it; `ratchet_public` is the public key that goes in every
    /// header of this chain.
    #[must_use]
    pub fn new_chain(
        session: SessionId,
        ratchet_public: [u8; HEADER_DH_LEN],
        chain_key: ChainKey,
    ) -> Self {
        Self {
            session,
            generation: Generation::FIRST,
            revision: Revision::UNCOMMITTED,
            ratchet_public,
            previous_chain_length: 0,
            chain_index: ChainIndex::ZERO,
            chain_key,
        }
    }

    /// Which session this state belongs to.
    #[must_use]
    pub const fn session(&self) -> SessionId {
        self.session
    }

    /// Which point in this session's lineage the state occupies.
    #[must_use]
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// The store revision this state is committed at.
    #[must_use]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// Record the revision a freshly restored state was loaded at.
    ///
    /// `restore_from_committed` cannot know it: the revision is the store's
    /// bookkeeping, not part of the record. A state restored without it sits
    /// at [`Revision::UNCOMMITTED`], which would make the first receipt after
    /// a restart look like it advanced from zero.
    #[must_use]
    pub const fn at_revision(mut self, revision: Revision) -> Self {
        self.revision = revision;
        self
    }

    /// Step the DH ratchet: a new sending chain under a new ratchet key.
    ///
    /// The index this chain reached becomes the next headers' `pn`, and the
    /// new chain starts at index zero — doc 23's section-3 state machine.
    #[must_use]
    pub fn begin_new_chain(
        &self,
        ratchet_public: [u8; HEADER_DH_LEN],
        chain_key: ChainKey,
    ) -> Self {
        Self {
            session: self.session,
            // A DH step is a new chain, not a new lineage point: nothing has
            // been released, so the generation stands. Release is the only
            // thing that advances it.
            generation: self.generation,
            revision: self.revision,
            ratchet_public,
            previous_chain_length: self.chain_index.get(),
            chain_index: ChainIndex::ZERO,
            chain_key,
        }
    }

    /// The index the next message will carry.
    #[must_use]
    pub fn chain_index(&self) -> ChainIndex {
        self.chain_index
    }

    /// The `pn` the next header will carry.
    #[must_use]
    pub fn previous_chain_length(&self) -> u64 {
        self.previous_chain_length
    }

    /// The ratchet public key this chain's headers carry.
    #[must_use]
    pub fn ratchet_public(&self) -> &[u8; HEADER_DH_LEN] {
        &self.ratchet_public
    }

    /// The chain key, for handing to a KDF provider.
    #[must_use]
    pub fn chain_key(&self) -> &ChainKey {
        &self.chain_key
    }

    /// Stage the next message.
    ///
    /// **Advances nothing.** `next_chain_key` is the chain key a provider
    /// derived for the following message; this crate never derives it. Fails
    /// with [`LabError::CounterExhausted`] when the chain cannot advance,
    /// which doc 23 says *"requires a new session, no wrap"*.
    ///
    /// Takes `&self` deliberately, and
    /// `stage_takes_a_shared_reference_so_it_cannot_advance_the_session` in
    /// `tests/no_provider_is_admitted.rs` pins that: a dropped stage must
    /// leave the session able to re-issue the same index, which is safe only
    /// because nothing was released.
    ///
    /// # Residual on SEND-A2, stated rather than papered over
    ///
    /// The receipt binding below closes the part of SEND-A2 reachable from
    /// here: a superseded state and its successor mint tokens that differ in
    /// [`Generation`], so neither can release the other's candidate. What a
    /// `&self` receiver cannot prevent is a caller that still holds a
    /// superseded state staging a *fresh* candidate from it and having the
    /// platform commit that record at a new revision — producing a second
    /// frame at the same chain index under a different chain key.
    ///
    /// Closing that needs one of two things, and both are decisions rather
    /// than code this crate should pick unilaterally:
    ///
    /// * `stage` consuming `self`, giving the "exclusive coordinator
    ///   ownership" SEND-A2 asks for — but that contradicts the pinned
    ///   property above, since a dropped stage would then destroy the
    ///   session's only state; or
    /// * the platform store's compare-and-swap, where the second commit must
    ///   present the same expected revision as the first and is refused. That
    ///   is `oqulta-secure-core`'s `SessionStore` contract, outside this
    ///   crate.
    ///
    /// `a_superseded_state_can_still_stage_which_is_the_send_a2_residual` in
    /// `tests/receipt_binding.rs` demonstrates the residual rather than
    /// asserting it away, and the question is raised to the reviewer as the open half
    /// of SEND-A2.
    pub fn stage(&self, next_chain_key: ChainKey) -> LabResult<StagedSend> {
        let advanced = self.chain_index.next()?;
        Ok(StagedSend {
            token: StageToken {
                session: self.session,
                generation: self.generation,
                index: self.chain_index.get(),
                parent_revision: self.revision,
            },
            header: Header::new(
                self.ratchet_public,
                self.previous_chain_length,
                self.chain_index.get(),
            ),
            next_state: Self {
                session: self.session,
                generation: self.generation.next(),
                // Filled in from the receipt at release: the state is
                // committed at whatever revision the store reported, and
                // until then it has no claim to one.
                revision: self.revision,
                ratchet_public: self.ratchet_public,
                previous_chain_length: self.previous_chain_length,
                chain_index: advanced,
                chain_key: next_chain_key,
            },
        })
    }

    /// Serialise for sealing and durable storage.
    ///
    /// Returns zeroizing bytes because the chain key is in them. The platform
    /// seals this through its key-wrapping boundary before it reaches a disk;
    /// this crate never writes it anywhere.
    #[must_use]
    pub fn serialise_for_commit(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Vec::with_capacity(SEND_RECORD_LEN);
        out.push(SEND_RECORD_VERSION);
        out.extend_from_slice(self.session.as_bytes());
        out.extend_from_slice(&self.generation.get().to_be_bytes());
        out.extend_from_slice(&self.ratchet_public);
        out.extend_from_slice(&self.previous_chain_length.to_be_bytes());
        out.extend_from_slice(&self.chain_index.get().to_be_bytes());
        out.extend_from_slice(self.chain_key.expose());
        Zeroizing::new(out)
    }

    /// Restore from a record this crate produced and the platform made
    /// durable.
    ///
    /// Strict: exactly [`SEND_RECORD_LEN`] bytes with the expected version
    /// byte, or [`LabError::InvalidProviderOutput`]. This is the **only**
    /// public route to a positioned chain index: the constructor behind it,
    /// `ChainIndex::from_committed_record`, is crate-private on purpose, so an
    /// index cannot be placed from an arbitrary number anywhere in the public
    /// API.
    pub fn restore_from_committed(record: &[u8]) -> LabResult<Self> {
        let fixed: &[u8; SEND_RECORD_LEN] = record
            .try_into()
            .map_err(|_| LabError::InvalidProviderOutput)?;
        if fixed[0] != SEND_RECORD_VERSION {
            return Err(LabError::InvalidProviderOutput);
        }
        let session_at = 1;
        let gen_at = session_at + crate::identity::SESSION_ID_LEN;
        let public_at = gen_at + 8;
        let pn_at = public_at + HEADER_DH_LEN;
        let ns_at = pn_at + 8;
        let key_at = ns_at + 8;

        let to_err = |_| LabError::InvalidProviderOutput;
        let session: [u8; crate::identity::SESSION_ID_LEN] =
            fixed[session_at..gen_at].try_into().map_err(to_err)?;
        let gen_bytes: [u8; 8] = fixed[gen_at..public_at].try_into().map_err(to_err)?;
        let ratchet_public: [u8; HEADER_DH_LEN] =
            fixed[public_at..pn_at].try_into().map_err(to_err)?;
        let pn_bytes: [u8; 8] = fixed[pn_at..ns_at].try_into().map_err(to_err)?;
        let ns_bytes: [u8; 8] = fixed[ns_at..key_at].try_into().map_err(to_err)?;
        let chain_key: [u8; KEY_LEN] = fixed[key_at..].try_into().map_err(to_err)?;

        Ok(Self {
            session: SessionId::new(session),
            generation: Generation::from_committed_record(u64::from_be_bytes(gen_bytes)),
            // Not in the record: the store owns it. A caller that knows the
            // revision it loaded at must say so with `at_revision`, or the
            // first receipt after a restart would appear to advance from zero.
            revision: Revision::UNCOMMITTED,
            ratchet_public,
            previous_chain_length: u64::from_be_bytes(pn_bytes),
            chain_index: ChainIndex::from_committed_record(u64::from_be_bytes(ns_bytes)),
            chain_key: ChainKey::new(chain_key),
        })
    }
}

/// A message staged but not released: the advanced state exists, the header
/// does not leave until its commit is durable.
#[derive(Debug)]
pub struct StagedSend {
    token: StageToken,
    header: Header,
    next_state: SendState,
}

impl StagedSend {
    /// The stage this is, for minting a matching [`DurabilityReceipt`].
    #[must_use]
    pub fn token(&self) -> StageToken {
        self.token
    }

    /// The record that must be durable **before** anything is released.
    ///
    /// It carries the **advanced** sending index, not the index this message
    /// uses. That is the whole point: after a crash the session resumes past
    /// this message rather than on top of it.
    ///
    /// It also carries the root key and the receiving half **unchanged**,
    /// because doc 23 commits *"new state"* atomically and the platform store
    /// holds one sealed blob per session. A send must therefore write the
    /// receiving half through rather than omit it — omitting it would lose
    /// that half's retained skipped keys on the next restore. A test in
    /// [`crate::session`] asserts both directions of that.
    #[must_use]
    pub fn commit_record(
        &self,
        root_key: &crate::keys::RootKey,
        receive_unchanged: &crate::receive::ReceiveSession,
    ) -> Zeroizing<Vec<u8>> {
        crate::session::SessionRecord::serialise_parts(
            root_key,
            &self.next_state.serialise_for_commit(),
            &receive_unchanged.serialise(),
        )
    }

    /// Just the sending half of the commit record, for tests and for callers
    /// composing a record themselves.
    ///
    /// Prefer [`Self::commit_record`]: a record that is only the sending half
    /// cannot be committed atomically with the rest of the session.
    #[must_use]
    pub fn send_half_record(&self) -> Zeroizing<Vec<u8>> {
        self.next_state.serialise_for_commit()
    }

    /// The index this staged message will carry, for logging and tests. Does
    /// not release anything.
    #[must_use]
    pub fn staged_index(&self) -> ChainIndex {
        ChainIndex::from_header_field(self.header.n)
    }

    /// Release the frame, given proof that [`Self::commit_record`] is durable.
    ///
    /// Returns the header to put on the wire and the state the session must
    /// now hold.
    ///
    /// Two refusals, both required by SEND-A1:
    ///
    /// * [`LabError::StageMismatch`] — the receipt names a different
    ///   candidate. Because [`StageToken`] binds session, generation, index
    ///   and parent revision, this covers cross-session release, release
    ///   against a superseded or successor generation, and a receipt for
    ///   another index.
    /// * [`LabError::StaleReceipt`] — the receipt names this candidate but
    ///   does not advance the revision. A commit makes new state durable, so
    ///   it must move the revision forward; a receipt carrying the parent's
    ///   revision, or an older one, is stale or replayed.
    ///
    /// Consuming `self` is what makes a released candidate unreleasable a
    /// second time: there is no second `release` to call.
    pub fn release(self, receipt: DurabilityReceipt) -> LabResult<(Header, SendState)> {
        if receipt.token != self.token {
            return Err(LabError::StageMismatch);
        }
        if !receipt.revision.is_newer_than(self.token.parent_revision) {
            return Err(LabError::StaleReceipt);
        }
        let mut next = self.next_state;
        next.revision = receipt.revision;
        Ok((self.header, next))
    }
}

/// The platform adapter's assertion that a stage's commit record is durable.
///
/// Mint it **only** after the store returned a committed revision for
/// [`StagedSend::commit_record`]. This type binds the assertion to one stage;
/// it cannot verify the disk, and minting it early is the one way to defeat
/// the commit rule. That is a named review item for the adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurabilityReceipt {
    token: StageToken,
    revision: Revision,
}

impl DurabilityReceipt {
    /// Assert that `stage`'s commit record is durable at `revision`.
    ///
    /// `revision` is the store's own, and must be strictly newer than the
    /// revision the staging state was at, or [`StagedSend::release`] refuses
    /// it as stale.
    #[must_use]
    pub fn for_stage(stage: StageToken, revision: Revision) -> Self {
        Self {
            token: stage,
            revision,
        }
    }

    /// The store revision this receipt asserts.
    #[must_use]
    pub fn revision(&self) -> Revision {
        self.revision
    }

    /// The candidate this receipt is bound to.
    #[must_use]
    pub const fn token(&self) -> StageToken {
        self.token
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn public(seed: u8) -> [u8; HEADER_DH_LEN] {
        [seed; HEADER_DH_LEN]
    }

    fn sid(seed: u8) -> SessionId {
        SessionId::new([seed; crate::identity::SESSION_ID_LEN])
    }

    fn state() -> SendState {
        SendState::new_chain(sid(0xA1), public(0xD1), ChainKey::new([0x01; KEY_LEN]))
    }

    /// A receipt for `staged` at the first revision that advances past its
    /// parent, which is what a conforming store would report.
    fn receipt_for(staged: &StagedSend) -> DurabilityReceipt {
        let token = staged.token();
        DurabilityReceipt::for_stage(token, Revision::new(token.parent_revision().get() + 1))
    }

    /// Stand-in for the chain key a provider would derive. No cryptography.
    fn next_key(step: u8) -> ChainKey {
        ChainKey::new([step; KEY_LEN])
    }

    #[test]
    fn a_fresh_chain_starts_at_index_zero_with_no_previous_length() {
        let s = state();
        assert_eq!(s.chain_index(), ChainIndex::ZERO);
        assert_eq!(s.previous_chain_length(), 0);
        assert_eq!(s.ratchet_public(), &public(0xD1));
    }

    #[test]
    fn staging_advances_nothing() {
        let s = state();
        let staged = s.stage(next_key(2)).unwrap();
        assert_eq!(
            s.chain_index(),
            ChainIndex::ZERO,
            "staging moved the session's index"
        );
        assert_eq!(staged.staged_index(), ChainIndex::ZERO);
    }

    #[test]
    fn dropping_a_stage_releases_nothing_and_advances_nothing() {
        let s = state();
        {
            let staged = s.stage(next_key(2)).unwrap();
            assert_eq!(staged.staged_index(), ChainIndex::ZERO);
            // dropped here without release
        }
        // Re-staging yields the SAME index, which is safe precisely because
        // nothing was released: no ciphertext under index 0 exists.
        let restaged = s.stage(next_key(3)).unwrap();
        assert_eq!(restaged.staged_index(), ChainIndex::ZERO);
        assert_eq!(s.chain_index(), ChainIndex::ZERO);
    }

    #[test]
    fn the_commit_record_carries_the_advanced_index_not_the_staged_one() {
        // The single most important property of the rule: after a crash the
        // session resumes PAST this message, never on top of it.
        let s = state();
        let staged = s.stage(next_key(2)).unwrap();
        assert_eq!(staged.staged_index().get(), 0);

        let restored = SendState::restore_from_committed(&staged.send_half_record()).unwrap();
        assert_eq!(
            restored.chain_index().get(),
            1,
            "the durable record must name the index AFTER this message"
        );
    }

    #[test]
    fn release_requires_a_receipt_for_that_exact_stage() {
        let s = state();
        let first = s.stage(next_key(2)).unwrap();
        let first_token = first.token();

        // A receipt from a different stage must not release this one. Build a
        // second stage from the state the first would produce.
        let (_, after_first) = first
            .release(DurabilityReceipt::for_stage(first_token, Revision::new(1)))
            .unwrap();
        let second = after_first.stage(next_key(3)).unwrap();
        let second_token = second.token();
        assert_ne!(first_token, second_token);

        assert_eq!(
            second
                .release(DurabilityReceipt::for_stage(first_token, Revision::new(2)))
                .unwrap_err(),
            LabError::StageMismatch,
            "a receipt from an earlier stage released a later frame"
        );
    }

    #[test]
    fn releasing_yields_the_header_and_the_advanced_state() {
        let s = state();
        let staged = s.stage(next_key(2)).unwrap();
        let token = staged.token();
        let (header, next) = staged
            .release(DurabilityReceipt::for_stage(token, Revision::new(7)))
            .unwrap();

        assert_eq!(header.n, 0, "the released header carries the staged index");
        assert_eq!(header.pn, 0);
        assert_eq!(header.dh, public(0xD1));
        assert_eq!(
            next.chain_index().get(),
            1,
            "the session advanced on release"
        );
        assert_eq!(next.chain_key(), &next_key(2));
    }

    #[test]
    fn a_sequence_of_sends_issues_each_index_exactly_once() {
        let mut current = state();
        let mut issued = Vec::new();
        for step in 1..=50u8 {
            let staged = current.stage(next_key(step)).unwrap();
            let token = staged.token();
            // The adapter persists commit_record() here, then asserts it.
            let record = staged.send_half_record();
            assert_eq!(record.len(), SEND_RECORD_LEN);
            let (header, next) = staged
                .release(DurabilityReceipt::for_stage(
                    token,
                    Revision::new(u64::from(step) + 1),
                ))
                .unwrap();
            issued.push(header.n);
            current = next;
        }
        let mut sorted = issued.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), issued.len(), "an index was issued twice");
        assert_eq!(issued, (0..50).collect::<Vec<u64>>());
        assert_eq!(current.chain_index().get(), 50);
    }

    #[test]
    fn a_restart_after_commit_resumes_past_the_released_message() {
        // The crash-after-release case the rule exists for.
        let s = state();
        let staged = s.stage(next_key(2)).unwrap();
        let token = staged.token();
        let record = staged.send_half_record().to_vec();
        let (released, _lost_in_memory_state) = staged
            .release(DurabilityReceipt::for_stage(token, Revision::new(1)))
            .unwrap();
        assert_eq!(released.n, 0);

        // Process dies. Only `record` survived.
        let resumed = SendState::restore_from_committed(&record).unwrap();
        let next = resumed.stage(next_key(3)).unwrap();
        assert_eq!(
            next.staged_index().get(),
            1,
            "the restarted session re-issued an index that was already released"
        );
    }

    #[test]
    fn the_durable_record_round_trips_exactly() {
        let s = SendState::new_chain(sid(0xA1), public(0x5E), ChainKey::new([0x9A; KEY_LEN]));
        let advanced = s
            .stage(next_key(4))
            .unwrap()
            .release(DurabilityReceipt::for_stage(
                s.stage(next_key(4)).unwrap().token(),
                Revision::new(1),
            ))
            .unwrap()
            .1;
        let record = advanced.serialise_for_commit();
        let restored = SendState::restore_from_committed(&record).unwrap();

        // The record carries session, generation, chain position and chain
        // key — everything the session owns. It deliberately does **not**
        // carry the store revision, which is the store's bookkeeping, so a
        // restored state sits at `UNCOMMITTED` until the caller states the
        // revision it loaded at.
        assert_eq!(restored.revision(), Revision::UNCOMMITTED);
        assert_ne!(
            restored, advanced,
            "a restored state must not claim a revision the record never held"
        );
        assert_eq!(
            restored.at_revision(advanced.revision()),
            advanced,
            "with the loaded revision supplied, the round trip is exact"
        );
        // And `at_revision` changes nothing that is persisted. Re-restored
        // because `at_revision` consumes, which is itself the point: a state
        // is replaced rather than mutated in place.
        let again = SendState::restore_from_committed(&record).unwrap();
        assert_eq!(again.serialise_for_commit().to_vec(), record.to_vec());
        assert_eq!(
            SendState::restore_from_committed(&record)
                .unwrap()
                .at_revision(Revision::new(99))
                .serialise_for_commit()
                .to_vec(),
            record.to_vec()
        );
    }

    #[test]
    fn the_record_layout_is_versioned_and_fixed_width() {
        let s = SendState::new_chain(sid(0xA1), public(0xAB), ChainKey::new([0xCD; KEY_LEN]));
        let record = s.serialise_for_commit();
        // v2 layout (SEND-A1): ver 1 | session 16 | generation 8 | dh 32 |
        // pn 8 | ns 8 | chain_key 32 = 105. Every offset is spelled out so a
        // silent layout shift fails here rather than at a restore.
        assert_eq!(record.len(), SEND_RECORD_LEN);
        assert_eq!(record.len(), 105);
        assert_eq!(record[0], SEND_RECORD_VERSION);
        assert_eq!(record[0], 0x02, "the version must advance with the layout");
        assert_eq!(&record[1..17], sid(0xA1).as_bytes(), "session identity");
        assert_eq!(
            &record[17..25],
            &0u64.to_be_bytes(),
            "generation big-endian"
        );
        assert_eq!(&record[25..57], &public(0xAB));
        assert_eq!(&record[57..65], &0u64.to_be_bytes(), "pn big-endian");
        assert_eq!(&record[65..73], &0u64.to_be_bytes(), "ns big-endian");
        assert_eq!(&record[73..105], &[0xCD; KEY_LEN]);
    }

    #[test]
    fn restore_refuses_every_wrong_length_and_a_foreign_version() {
        let good = state().serialise_for_commit().to_vec();
        for len in 0..=(SEND_RECORD_LEN + 8) {
            let mut candidate = good.clone();
            candidate.resize(len, 0x00);
            let result = SendState::restore_from_committed(&candidate);
            if len == SEND_RECORD_LEN {
                assert!(result.is_ok(), "len {len} should restore");
            } else {
                assert_eq!(
                    result.unwrap_err(),
                    LabError::InvalidProviderOutput,
                    "len {len} should be refused"
                );
            }
        }
        for version in 0..=255u8 {
            if version == SEND_RECORD_VERSION {
                continue;
            }
            let mut candidate = good.clone();
            candidate[0] = version;
            assert_eq!(
                SendState::restore_from_committed(&candidate).unwrap_err(),
                LabError::InvalidProviderOutput,
                "version {version:#04x} should be refused"
            );
        }
    }

    #[test]
    fn a_dh_ratchet_step_records_the_previous_chain_length_and_restarts_at_zero() {
        let mut current = state();
        for step in 1..=3u8 {
            let staged = current.stage(next_key(step)).unwrap();
            let token = staged.token();
            current = staged
                .release(DurabilityReceipt::for_stage(
                    token,
                    Revision::new(u64::from(step) + 1),
                ))
                .unwrap()
                .1;
        }
        assert_eq!(current.chain_index().get(), 3);

        let stepped = current.begin_new_chain(public(0xE2), ChainKey::new([0x77; KEY_LEN]));
        assert_eq!(
            stepped.previous_chain_length(),
            3,
            "pn must be the index the closed chain reached"
        );
        assert_eq!(stepped.chain_index(), ChainIndex::ZERO);
        assert_eq!(stepped.ratchet_public(), &public(0xE2));

        let staged = stepped.stage(next_key(9)).unwrap();
        let receipt = receipt_for(&staged);
        let (header, _) = staged.release(receipt).unwrap();
        assert_eq!(header.pn, 3);
        assert_eq!(header.n, 0);
        assert_eq!(header.dh, public(0xE2));
    }

    #[test]
    fn an_exhausted_chain_refuses_to_stage_rather_than_wrapping() {
        // Restore a session one index below the ceiling, send once, then find
        // the chain closed. Doc 23: exhaustion requires a new session.
        let mut record = state().serialise_for_commit().to_vec();
        // `ns` sits at 65..73 in the v2 layout.
        record[65..73].copy_from_slice(&(u64::MAX - 1).to_be_bytes());
        let near_end = SendState::restore_from_committed(&record).unwrap();

        let staged = near_end.stage(next_key(1)).unwrap();
        let token = staged.token();
        let (header, exhausted) = staged
            .release(DurabilityReceipt::for_stage(token, Revision::new(1)))
            .unwrap();
        assert_eq!(header.n, u64::MAX - 1);
        assert_eq!(exhausted.chain_index(), ChainIndex::MAX);

        assert_eq!(
            exhausted.stage(next_key(2)).unwrap_err(),
            LabError::CounterExhausted,
            "an exhausted chain must refuse, not wrap to zero"
        );
    }

    #[test]
    fn the_record_zeroizes_and_the_state_redacts() {
        let s = state();
        let rendered = format!("{s:?}");
        assert!(
            !rendered.contains("01, 01"),
            "the chain key reached Debug: {rendered}"
        );
        assert!(rendered.contains("REDACTED"), "{rendered}");
        // Zeroizing<Vec<u8>> erases on drop; assert the wrapper is in play by
        // its deref behaviour rather than by observing freed memory.
        let record = s.serialise_for_commit();
        assert_eq!(record.len(), SEND_RECORD_LEN);
    }

    #[test]
    fn a_receipt_reports_the_revision_it_asserts() {
        let s = state();
        let staged = s.stage(next_key(2)).unwrap();
        let receipt = DurabilityReceipt::for_stage(staged.token(), Revision::new(42));
        assert_eq!(receipt.revision(), Revision::new(42));
        assert!(staged.release(receipt).is_ok());
    }
}
