//! Tentative receive: authenticate, plan, commit, then release plaintext.
//!
//! Doc 23: *"Receive works on tentative state; auth failure/limit violation
//! leaves all ratchet/replay state unchanged. Commit new state, replay
//! disposition, result and event atomically before releasing plaintext. Crash
//! after commit returns the stored result; crash before commit has no
//! effect."*
//!
//! ## The order, and how each step is forced
//!
//! 1. **Authenticate first.** [`ReceiveSession::accept`] requires an
//!    [`Authenticated`] witness, so no state is inspected before the MAC
//!    verified. Doc 23: *"verify MAC before CBC/padding"*.
//! 2. **Plan on a shared reference.** `accept` takes `&self`, so a refusal
//!    cannot leave state behind — *"leaves all ratchet/replay state
//!    unchanged"* is enforced by the signature, not by care.
//! 3. **Derive exactly the keys the plan names.**
//!    [`TentativeReceive::expected_skipped_ids`] lists them, with the
//!    **closing** chain's ids under the session's current ratchet key and the
//!    **opening** chain's under the header's. A key stored under the wrong
//!    chain is unreachable by every later header.
//! 4. **Commit the whole session.** [`TentativeReceive::commit_record`] takes
//!    the root key and the sending half too, because doc 23 commits *"new
//!    state"* atomically and the platform store holds one sealed blob per
//!    session.
//! 5. **Release last.** [`TentativeReceive::release`] is the only way to get
//!    the plaintext back; it requires a [`ReceiveReceipt`] and applies doc
//!    23's *"recheck plaintext limit after authenticated unpadding"* on the
//!    way out.
//!
//! Dropping a [`TentativeReceive`] commits nothing, releases nothing, changes
//! nothing.
//!
//! The receipt type is **deliberately separate from the sending side's**: a
//! `DurabilityReceipt` cannot release a receive and a [`ReceiveReceipt`]
//! cannot release a send, so the two halves cannot be crossed.
//!
//! ## Still no cryptography
//!
//! Nothing here verifies a MAC, decrypts, or derives a key. [`Authenticated`]
//! and [`ReceiveReceipt`] are assertions by the caller — as on the sending
//! side, minting either early is the way to defeat the ordering and is a
//! named review item for whichever adapter is written. The message keys handed
//! to [`TentativeReceive::retain_derived`] are opaque values a provider would
//! have produced. There is no provider.

use zeroize::Zeroizing;

use crate::counter::ChainIndex;
use crate::error::{LabError, LabResult};
use crate::header::Header;
use crate::identity::{Generation, Revision, SessionId};
use crate::keys::{ChainKey, MessageKey};
use crate::profile::{HEADER_DH_LEN, KEY_LEN, MAX_STORED_SKIPPED, TAG_LEN};
// Only the gated `unchecked_for_test` constructor enforces the caller-AD cap,
// so the constant is reachable only there. A default build has no constructor
// at all, which is the RECV-A1 position.
#[cfg(any(test, feature = "test-support"))]
use crate::profile::MAX_CALLER_AD_LEN;
use crate::skip::{plan_receive, Chain, ReceiveState, SkipPlan};
use crate::skipped::{SkippedKeyId, SkippedKeys};
use crate::wire::{recheck_plaintext_limit, Frame};

/// Fixed part of the receive half's record: the two presence-flagged keys and
/// the receiving index.
pub const RECEIVE_HALF_FIXED_LEN: usize = 1 + HEADER_DH_LEN + 1 + KEY_LEN + 8;

/// An **unchecked, synthetic** assertion that a frame's MAC verified.
///
/// # This crate cannot authenticate anything
///
/// No cryptographic provider is admitted here, so nothing in this build can
/// verify a MAC. This type is therefore not evidence of authentication: it is
/// a *placeholder* for the result an admitted provider would one day return,
/// and it is named and gated to say so. There is deliberately **no
/// default-build constructor** — the only one, `unchecked_for_test`, is
/// behind `test-support`, so it cannot be linked from here in a default
/// build — so a
/// default build cannot mint one at all, which is the only honest way to
/// "prohibit trusted use" while no provider exists (an explicitly synthetic,
/// unchecked assertion).
///
/// # What it binds, and why length was not enough
///
/// Until 2026-10-19 this held the header and the ciphertext **length**, and
/// its own documentation claimed that "one frame's witness cannot be used for
/// another". That claim was false. Two frames sharing a header and a
/// ciphertext length produced byte-identical witnesses however much their
/// ciphertext, tag or caller AD differed, so a witness for one frame was a
/// witness for all of them.
///
/// It now binds the **exact** frame and context:
///
/// * `session` — a witness from one session is not a witness in another.
/// * `header` — all 48 bytes, never normalised.
/// * `ciphertext` — the exact bytes, not a length.
/// * `tag` — all 32 bytes. This is what makes two distinct authenticated
///   frames necessarily distinct witnesses, *given a sound MAC*: the same tag
///   over different ciphertext would be a MAC collision, which is the
///   provider's problem and not something this type can detect.
/// * `caller_ad` — the exact caller-supplied associated data, since the same
///   ciphertext authenticated under different AD is a different claim.
///
/// Equality covers every one of those, so any change produces a witness that
/// is not equal to the original.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authenticated {
    session: SessionId,
    header: Header,
    ciphertext: Vec<u8>,
    tag: [u8; TAG_LEN],
    caller_ad: Vec<u8>,
}

impl Authenticated {
    /// Test-only (`test-support`): assert, **without checking anything**,
    /// that `frame`'s MAC verified for `session` under `caller_ad`.
    ///
    /// The name is the warning. A default build has no constructor at all,
    /// because there is no provider to produce a real one, and inventing a
    /// `for_frame` that authenticates nothing is how a synthetic assertion
    /// becomes mistaken for evidence.
    ///
    /// When a provider is admitted (`SC-PROVIDER-GATE`, unapproved), the
    /// production constructor will take that provider's verification result
    /// rather than a caller's word, and will live behind the same gate the
    /// provider does. It does not exist yet and must not be added to unblock
    /// work.
    ///
    /// Refuses a caller AD over [`MAX_CALLER_AD_LEN`], which doc 23 caps at
    /// 4096 bytes.
    #[cfg(any(test, feature = "test-support"))]
    pub fn unchecked_for_test(
        session: SessionId,
        frame: &Frame<'_>,
        caller_ad: &[u8],
    ) -> LabResult<Self> {
        if caller_ad.len() > MAX_CALLER_AD_LEN {
            return Err(LabError::LimitExceeded);
        }
        Ok(Self {
            session,
            header: frame.header,
            ciphertext: frame.ciphertext.to_vec(),
            tag: *frame.tag,
            caller_ad: caller_ad.to_vec(),
        })
    }

    /// The session this witness is for.
    #[must_use]
    pub const fn session(&self) -> SessionId {
        self.session
    }

    /// The header this witness covers.
    #[must_use]
    pub const fn header(&self) -> &Header {
        &self.header
    }

    /// The exact ciphertext this witness covers.
    #[must_use]
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// The tag this witness covers.
    #[must_use]
    pub const fn tag(&self) -> &[u8; TAG_LEN] {
        &self.tag
    }

    /// The caller-supplied associated data this witness covers.
    #[must_use]
    pub fn caller_ad(&self) -> &[u8] {
        &self.caller_ad
    }

    /// The ciphertext length this witness covers.
    #[must_use]
    pub fn ciphertext_len(&self) -> usize {
        self.ciphertext.len()
    }

    /// Whether this witness covers exactly `frame` for `session` under
    /// `caller_ad`.
    ///
    /// The check a downstream user performs before trusting a witness it did
    /// not mint itself: every bound component must match.
    #[must_use]
    pub fn covers(&self, session: SessionId, frame: &Frame<'_>, caller_ad: &[u8]) -> bool {
        self.session == session
            && self.header == frame.header
            && self.ciphertext == frame.ciphertext
            && self.tag == *frame.tag
            && self.caller_ad == caller_ad
    }
}

/// Identifies one receive completely, for binding a [`ReceiveReceipt`] to it.
///
/// RECV-A2 is why every component is here.
/// Until 2026-10-19 this was `ReceiveToken(u64)` carrying `header.n` alone,
/// so a receipt minted for session A's message at index 5 released session
/// B's message at index 5 — and `release` ignored the receipt's revision
/// entirely, so a receipt could be replayed.
///
/// * `session`, `generation` — which session, at which lineage point.
/// * `parent_revision` — the revision the receiving state was committed at,
///   so a receipt that does not advance past it is stale.
/// * `dh`, `pn`, `n` — the authenticated frame this receive is for. A
///   different header is a different receive even at the same index, which is
///   what "frame/context" binding means.
/// * `ciphertext_len` — the frame's own length, so two headers that agree but
///   carry different bodies are still distinct candidates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReceiveToken {
    session: SessionId,
    generation: Generation,
    parent_revision: Revision,
    dh: [u8; HEADER_DH_LEN],
    pn: u64,
    n: u64,
    ciphertext_len: usize,
    /// The frame's MAC tag. Carried so two frames that share a header and a
    /// ciphertext length are still distinct receives (RECV-A1): under a sound
    /// MAC the same tag over different ciphertext would be a collision. The
    /// full ciphertext cannot be carried here because a token must stay
    /// `Copy`, and the witness holds those exact bytes instead.
    tag: [u8; TAG_LEN],
}

impl ReceiveToken {
    /// Which session this receive belongs to.
    #[must_use]
    pub const fn session(&self) -> SessionId {
        self.session
    }

    /// Which lineage point of that session.
    #[must_use]
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// The revision the receiving state was committed at.
    #[must_use]
    pub const fn parent_revision(&self) -> Revision {
        self.parent_revision
    }
}

/// The platform adapter's assertion that a receive's commit record is durable.
///
/// Separate type from the sending side's `DurabilityReceipt` on purpose: the
/// two halves must not be crossable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiveReceipt {
    token: ReceiveToken,
    revision: Revision,
}

impl ReceiveReceipt {
    /// Assert that `receive`'s commit record is durable at `revision`.
    ///
    /// `revision` must be strictly newer than the receiving state's, or
    /// [`TentativeReceive::release`] refuses it as stale.
    #[must_use]
    pub fn for_receive(receive: ReceiveToken, revision: Revision) -> Self {
        Self {
            token: receive,
            revision,
        }
    }

    /// The store revision this receipt asserts.
    #[must_use]
    pub fn revision(&self) -> Revision {
        self.revision
    }

    /// The receive this receipt is bound to.
    #[must_use]
    pub const fn token(&self) -> ReceiveToken {
        self.token
    }
}

/// What a receive did about replay, committed alongside the state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayDisposition {
    /// A new message on a chain: the receiving index advances past it.
    Fresh,
    /// An out-of-order message answered from a retained skipped key, which is
    /// consumed and deleted. The receiving index does **not** move.
    FromRetainedKey,
}

/// The receiving half of a session.
#[derive(Debug, PartialEq, Eq)]
pub struct ReceiveSession {
    session: SessionId,
    generation: Generation,
    revision: Revision,
    ratchet_public: Option<[u8; HEADER_DH_LEN]>,
    chain_key: Option<ChainKey>,
    nr: ChainIndex,
    skipped: SkippedKeys,
}

impl ReceiveSession {
    /// A session that has received nothing and knows no remote ratchet key.
    #[must_use]
    pub fn new() -> Self {
        Self::for_session(SessionId::new([0u8; crate::identity::SESSION_ID_LEN]))
    }

    /// A session that has received nothing, with an explicit identity.
    ///
    /// [`Self::new`] uses an all-zero identity, which is fine for a session
    /// that is about to be replaced by a restore but is **not** a usable
    /// identity for receipt binding: two sessions built that way would share
    /// one. Supply a real identifier for anything that will commit.
    #[must_use]
    pub fn for_session(session: SessionId) -> Self {
        Self {
            session,
            generation: Generation::FIRST,
            revision: Revision::UNCOMMITTED,
            ratchet_public: None,
            chain_key: None,
            nr: ChainIndex::ZERO,
            skipped: SkippedKeys::new(),
        }
    }

    /// Which session this half belongs to.
    #[must_use]
    pub const fn session(&self) -> SessionId {
        self.session
    }

    /// Which lineage point this half occupies.
    #[must_use]
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// The store revision this half is committed at.
    #[must_use]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// Record the identity and revision a restored half was loaded with.
    ///
    /// Neither is in the receive-half record: the session identity lives in
    /// the sending half of the same atomic record, and the revision is the
    /// store's bookkeeping. A restored half therefore has to be told both,
    /// or its first receipt would bind an all-zero session at revision zero.
    #[must_use]
    pub fn with_identity(mut self, session: SessionId, revision: Revision) -> Self {
        self.session = session;
        self.revision = revision;
        self
    }

    /// A session initialised with the remote ratchet key and receiving chain
    /// key that a synthetic setup supplied.
    #[must_use]
    pub fn with_chain(ratchet_public: [u8; HEADER_DH_LEN], chain_key: ChainKey) -> Self {
        Self {
            ratchet_public: Some(ratchet_public),
            chain_key: Some(chain_key),
            ..Self::new()
        }
    }

    /// The remote ratchet key being received under, if any.
    #[must_use]
    pub fn ratchet_public(&self) -> Option<&[u8; HEADER_DH_LEN]> {
        self.ratchet_public.as_ref()
    }

    /// The receiving chain key, if a chain is open.
    #[must_use]
    pub fn chain_key(&self) -> Option<&ChainKey> {
        self.chain_key.as_ref()
    }

    /// The next index expected on the current receiving chain.
    #[must_use]
    pub fn nr(&self) -> ChainIndex {
        self.nr
    }

    /// The retained skipped keys.
    #[must_use]
    pub fn skipped(&self) -> &SkippedKeys {
        &self.skipped
    }

    /// Which chain a header belongs to.
    ///
    /// Compared **byte for byte on the original received bytes**: doc 23
    /// forbids normalising them, so an equivalent-but-different encoding is a
    /// new chain, not the same one.
    #[must_use]
    pub fn classify(&self, header: &Header) -> Chain {
        match self.ratchet_public {
            Some(current) if current == header.dh => Chain::Same,
            _ => Chain::New,
        }
    }

    /// The view the skip planner reasons about.
    ///
    /// The retained count comes from the store itself rather than a parallel
    /// counter, so the two cannot drift apart.
    #[must_use]
    pub fn planning_state(&self) -> ReceiveState {
        ReceiveState::from_session(self.nr(), self.skipped.len())
    }

    /// Begin a receive. Authenticates nothing; mutates nothing.
    pub fn accept(
        &self,
        authenticated: Authenticated,
        retained_key_available: bool,
    ) -> LabResult<TentativeReceive> {
        // RECV-A1: a witness carries the session it was minted for, and a
        // witness from elsewhere is refused here rather than being allowed
        // to reach a plan. Before the exact binding this check was not even
        // expressible, since the witness held no session.
        if authenticated.session != self.session {
            return Err(LabError::StageMismatch);
        }
        let header = authenticated.header;
        let chain = self.classify(&header);
        let plan = plan_receive(
            &self.planning_state(),
            chain,
            &header,
            retained_key_available,
        )?;
        let disposition = if plan.uses_retained_key() {
            ReplayDisposition::FromRetainedKey
        } else {
            ReplayDisposition::Fresh
        };
        let expected = self.skipped_ids_for(&plan, &header, chain);
        Ok(TentativeReceive {
            session: self.session,
            generation: self.generation,
            parent_revision: self.revision,
            authenticated,
            chain,
            plan,
            disposition,
            expected,
            derived: Vec::new(),
            frozen: None,
        })
    }

    /// The ids whose keys must be derived and retained for this receive.
    ///
    /// The split is the part worth getting right: skips on the chain being
    /// **closed** are indexed under the session's current ratchet key, and
    /// skips on the chain being **opened** under the header's.
    fn skipped_ids_for(&self, plan: &SkipPlan, header: &Header, chain: Chain) -> Vec<SkippedKeyId> {
        if plan.uses_retained_key() {
            return Vec::new();
        }
        let mut ids = Vec::new();
        match chain {
            Chain::Same => {
                for index in self.nr().get()..header.n {
                    ids.push(SkippedKeyId::new(header.dh, index));
                }
            }
            Chain::New => {
                if let Some(old) = self.ratchet_public {
                    let from = self.nr().get();
                    for index in from..(from + plan.old_chain_skips()) {
                        ids.push(SkippedKeyId::new(old, index));
                    }
                }
                for index in 0..plan.new_chain_skips() {
                    ids.push(SkippedKeyId::new(header.dh, index));
                }
            }
        }
        ids
    }

    /// Encode the receive half: presence-flagged keys, the index, the store.
    #[must_use]
    pub fn serialise(&self) -> Zeroizing<Vec<u8>> {
        encode_half(
            self.ratchet_public.as_ref(),
            self.chain_key.as_ref(),
            self.nr().get(),
            &self.skipped.serialise(),
        )
    }

    /// Parse the receive half, returning it and how many bytes it consumed.
    ///
    /// Strict: a presence flag other than 0 or 1 is refused, and an absent
    /// key's 32 bytes must be zero, so the encoding is canonical.
    pub fn parse(bytes: &[u8]) -> LabResult<(Self, usize)> {
        let fixed = bytes
            .get(..RECEIVE_HALF_FIXED_LEN)
            .ok_or(LabError::InvalidProviderOutput)?;
        let slice_err = |_| LabError::InvalidProviderOutput;

        let dh_at = 1;
        let ck_flag_at = dh_at + HEADER_DH_LEN;
        let ck_at = ck_flag_at + 1;
        let nr_at = ck_at + KEY_LEN;

        let dh_bytes: [u8; HEADER_DH_LEN] =
            fixed[dh_at..ck_flag_at].try_into().map_err(slice_err)?;
        let ck_bytes: [u8; KEY_LEN] = fixed[ck_at..nr_at].try_into().map_err(slice_err)?;
        let nr_bytes: [u8; 8] = fixed[nr_at..].try_into().map_err(slice_err)?;

        let ratchet_public = decode_optional(fixed[0], &dh_bytes)?.copied();
        let chain_key = decode_optional(fixed[ck_flag_at], &ck_bytes)?.map(|b| ChainKey::new(*b));

        let (skipped, consumed) = SkippedKeys::parse(&bytes[RECEIVE_HALF_FIXED_LEN..])?;
        Ok((
            Self {
                // Identity is not in this half: it lives in the sending half
                // of the same atomic record, and the revision is the store's.
                // `with_identity` is how a caller supplies both after a
                // restore; until then this half binds nothing usable.
                session: SessionId::new([0u8; crate::identity::SESSION_ID_LEN]),
                generation: Generation::FIRST,
                revision: Revision::UNCOMMITTED,
                ratchet_public,
                chain_key,
                nr: ChainIndex::from_committed_record(u64::from_be_bytes(nr_bytes)),
                skipped,
            },
            RECEIVE_HALF_FIXED_LEN + consumed,
        ))
    }
}

impl Default for ReceiveSession {
    fn default() -> Self {
        Self::new()
    }
}

/// `flag(1) || value(N)` where an absent value must be all zero.
fn decode_optional<const N: usize>(flag: u8, value: &[u8; N]) -> LabResult<Option<&[u8; N]>> {
    match flag {
        1 => Ok(Some(value)),
        // Absent means absent: the bytes must be zero, or the encoding is
        // not canonical and two records could mean the same state.
        0 if value.iter().all(|b| *b == 0) => Ok(None),
        _ => Err(LabError::InvalidProviderOutput),
    }
}

fn encode_half(
    ratchet_public: Option<&[u8; HEADER_DH_LEN]>,
    chain_key: Option<&ChainKey>,
    nr: u64,
    skipped_bytes: &[u8],
) -> Zeroizing<Vec<u8>> {
    let mut out = Vec::with_capacity(RECEIVE_HALF_FIXED_LEN + skipped_bytes.len());
    if let Some(dh) = ratchet_public {
        out.push(1);
        out.extend_from_slice(dh);
    } else {
        out.push(0);
        out.extend_from_slice(&[0u8; HEADER_DH_LEN]);
    }
    if let Some(ck) = chain_key {
        out.push(1);
        out.extend_from_slice(ck.expose());
    } else {
        out.push(0);
        out.extend_from_slice(&[0u8; KEY_LEN]);
    }
    out.extend_from_slice(&nr.to_be_bytes());
    out.extend_from_slice(skipped_bytes);
    Zeroizing::new(out)
}

/// A receive computed but not committed: no plaintext leaves until the new
/// session state is durable.
#[derive(Debug)]
pub struct TentativeReceive {
    /// Identity of the session this receive belongs to, captured at `accept`.
    session: SessionId,
    generation: Generation,
    parent_revision: Revision,
    authenticated: Authenticated,
    chain: Chain,
    plan: SkipPlan,
    disposition: ReplayDisposition,
    expected: Vec<SkippedKeyId>,
    derived: Vec<(SkippedKeyId, MessageKey)>,
    /// The complete, immutable candidate, once frozen. `None` until
    /// [`Self::freeze`] runs.
    frozen: Option<FrozenCandidate>,
}

/// One receive's complete post-state, fixed before anything is committed.
///
/// RECV-A3 is why this exists. `projected_receive_half`,
/// `commit_record` and `release` each used to take `current: &ReceiveSession`
/// and `new_chain_key` as **separate** parameters, so nothing tied them
/// together: a record could be committed for session state X under chain key
/// K and then released against state Y under K', releasing a state that was
/// never made durable. Freezing computes the post-state once, and release
/// reproduces precisely that — no fresh state or key inputs.
#[derive(Debug)]
struct FrozenCandidate {
    /// The receiving half exactly as it was committed.
    projected_half: Zeroizing<Vec<u8>>,
    /// The state the projection was computed against, serialised. Release
    /// requires the session it is handed to match this byte for byte.
    bound_state: Zeroizing<Vec<u8>>,
    /// The new chain key the projection used, if the receive opens a chain.
    new_chain_key: Option<ChainKey>,
    /// The retained key this receive consumes, if any.
    consumes: Option<SkippedKeyId>,
}

impl TentativeReceive {
    /// The plan this receive is working to.
    #[must_use]
    pub fn plan(&self) -> &SkipPlan {
        &self.plan
    }

    /// What this receive will record about replay.
    #[must_use]
    pub fn disposition(&self) -> ReplayDisposition {
        self.disposition
    }

    /// Which chain this receive is on.
    #[must_use]
    pub fn chain(&self) -> Chain {
        self.chain
    }

    /// The ids whose keys must be supplied before this receive can commit.
    #[must_use]
    pub fn expected_skipped_ids(&self) -> &[SkippedKeyId] {
        &self.expected
    }

    /// Whether every expected key has been supplied.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.derived.len() == self.expected.len()
    }

    /// The token a [`ReceiveReceipt`] for this receive must carry.
    #[must_use]
    pub fn token(&self) -> ReceiveToken {
        let header = self.authenticated.header;
        ReceiveToken {
            session: self.session,
            generation: self.generation,
            parent_revision: self.parent_revision,
            dh: header.dh,
            pn: header.pn,
            n: header.n,
            ciphertext_len: self.authenticated.ciphertext_len(),
            tag: *self.authenticated.tag(),
        }
    }

    /// Supply a derived skipped key.
    ///
    /// Refuses an id this receive did not ask for, or one already supplied:
    /// both mean the caller and the plan disagree, which must not be resolved
    /// silently.
    pub fn retain_derived(&mut self, id: SkippedKeyId, key: MessageKey) -> LabResult<()> {
        if !self.expected.contains(&id) || self.derived.iter().any(|(s, _)| *s == id) {
            return Err(LabError::InvalidProviderOutput);
        }
        self.derived.push((id, key));
        Ok(())
    }

    /// Fix this receive's complete post-state, once.
    ///
    /// Must be called before [`Self::commit_record`] or [`Self::release`].
    /// Afterwards the candidate is immutable: `release` reproduces exactly
    /// what was frozen, and the session it is handed must be the one frozen
    /// against. That is RECV-A3 — "retain one immutable complete candidate
    /// and release precisely that candidate without fresh state/key inputs".
    ///
    /// Freezing twice is [`LabError::StageMismatch`] rather than a silent
    /// re-projection: a second freeze would be a second candidate, and which
    /// one a later receipt refers to would be ambiguous.
    pub fn freeze(
        &mut self,
        current: &ReceiveSession,
        new_chain_key: Option<ChainKey>,
    ) -> LabResult<()> {
        if self.frozen.is_some() {
            return Err(LabError::StageMismatch);
        }
        if !self.is_ready() {
            return Err(LabError::InvalidProviderOutput);
        }
        if current.session != self.session || current.generation != self.generation {
            return Err(LabError::StageMismatch);
        }
        let (ratchet_public, chain_key, nr, remove) =
            self.projection(current, new_chain_key.as_ref())?;
        let skipped = current.skipped.serialise_projected(
            remove.as_ref(),
            if matches!(self.disposition, ReplayDisposition::Fresh) {
                &self.derived
            } else {
                &[]
            },
        )?;
        let projected_half = encode_half(ratchet_public.as_ref(), chain_key, nr, &skipped);
        self.frozen = Some(FrozenCandidate {
            projected_half,
            bound_state: current.serialise(),
            new_chain_key,
            consumes: remove,
        });
        Ok(())
    }

    /// Whether this receive has been frozen.
    #[must_use]
    pub fn is_frozen(&self) -> bool {
        self.frozen.is_some()
    }

    /// The receiving half exactly as it was frozen.
    ///
    /// The bytes here are the bytes committed and the bytes the released
    /// session serialises to; `release` asserts the last equality.
    pub fn frozen_receive_half(&self) -> LabResult<&[u8]> {
        self.frozen
            .as_ref()
            .map(|c| c.projected_half.as_slice())
            .ok_or(LabError::StageMismatch)
    }

    /// The parts of the projected receive half, shared by the projection and
    /// the applied transition so the two cannot diverge.
    #[allow(clippy::type_complexity)]
    fn projection<'a>(
        &self,
        current: &'a ReceiveSession,
        new_chain_key: Option<&'a ChainKey>,
    ) -> LabResult<(
        Option<[u8; HEADER_DH_LEN]>,
        Option<&'a ChainKey>,
        u64,
        Option<SkippedKeyId>,
    )> {
        let header = self.authenticated.header;
        match self.disposition {
            ReplayDisposition::FromRetainedKey => Ok((
                current.ratchet_public,
                current.chain_key.as_ref(),
                // Doc 23: no reset. The index does not move.
                current.nr().get(),
                Some(SkippedKeyId::new(header.dh, header.n)),
            )),
            ReplayDisposition::Fresh => {
                let nr = ChainIndex::from_header_field(header.n).next()?.get();
                match self.chain {
                    Chain::Same => {
                        Ok((current.ratchet_public, current.chain_key.as_ref(), nr, None))
                    }
                    Chain::New => Ok((
                        Some(header.dh),
                        Some(new_chain_key.ok_or(LabError::InvalidProviderOutput)?),
                        nr,
                        None,
                    )),
                }
            }
        }
    }

    /// The record that must be durable **before** [`Self::release`].
    ///
    /// Covers the **whole** session: the root key, the sending half written
    /// through unchanged, and the projected receiving half. Doc 23 commits
    /// *"new state"* atomically, and the platform store holds one sealed blob
    /// per session, so a receive must not write a record that omits the
    /// sending half — omitting it would roll the sending index back on the
    /// next restore and reuse a message key. A test in [`crate::session`]
    /// asserts both directions.
    /// Takes no session or chain-key parameter: it serialises the **frozen**
    /// candidate, so the record cannot describe a different post-state from
    /// the one `release` will produce (RECV-A3). Call [`Self::freeze`] first.
    pub fn commit_record(
        &self,
        root_key: &crate::keys::RootKey,
        send_unchanged: &crate::send::SendState,
    ) -> LabResult<Zeroizing<Vec<u8>>> {
        let frozen = self.frozen.as_ref().ok_or(LabError::StageMismatch)?;
        Ok(crate::session::SessionRecord::serialise_parts(
            root_key,
            &send_unchanged.serialise_for_commit(),
            &frozen.projected_half,
        ))
    }

    /// Commit the receive and release the plaintext.
    ///
    /// `session` is consumed so the retained-key store **moves** into the new
    /// state rather than being copied: a duplicated store would be a second
    /// place a consumed key could still be found.
    ///
    /// Applies doc 23's *"recheck plaintext limit after authenticated
    /// unpadding"* before returning anything, and refuses with
    /// [`LabError::StageMismatch`] if the receipt was minted for another
    /// receive.
    pub fn release(
        mut self,
        mut session: ReceiveSession,
        plaintext: Zeroizing<Vec<u8>>,
        receipt: ReceiveReceipt,
    ) -> LabResult<(Zeroizing<Vec<u8>>, ReceiveSession)> {
        // The token is computed before the candidate is taken, since taking
        // it empties `self.frozen`.
        let expected_token = self.token();
        // RECV-A3: no `new_chain_key` parameter. The key is whatever was
        // frozen, so the released state cannot be built from a key the
        // committed record never described. Taken by value because `ChainKey`
        // is deliberately not `Clone` -- a copied key would be a second place
        // it exists.
        let frozen = self.frozen.take().ok_or(LabError::StageMismatch)?;

        // RECV-A2: the receipt must name this exact candidate -- session,
        // generation, parent revision, and the authenticated frame.
        if receipt.token != expected_token {
            return Err(LabError::StageMismatch);
        }
        // ... and must advance the revision, or it is stale or replayed.
        if !receipt.revision.is_newer_than(self.parent_revision) {
            return Err(LabError::StaleReceipt);
        }
        // ... and the session handed in must be the one frozen against, byte
        // for byte. Without this, a record committed for state X could be
        // released against state Y.
        if session.serialise().as_slice() != frozen.bound_state.as_slice() {
            return Err(LabError::StageMismatch);
        }
        recheck_plaintext_limit(plaintext.len())?;

        let header = self.authenticated.header;
        match self.disposition {
            ReplayDisposition::FromRetainedKey => {
                // Consume and delete: doc 23's Retention row. The id comes
                // from the frozen candidate, not recomputed here, so commit
                // and release cannot disagree about which key is spent.
                let id = frozen.consumes.ok_or(LabError::InvalidProviderOutput)?;
                session.skipped.take(&id).ok_or(LabError::StaleCounter)?;
                // Nr unchanged: doc 23's "no reset".
            }
            ReplayDisposition::Fresh => {
                let projected = session.skipped.len() + self.derived.len();
                if projected > MAX_STORED_SKIPPED {
                    return Err(LabError::SkipBudgetExceeded);
                }
                for (id, key) in self.derived {
                    session.skipped.insert(id, key)?;
                }
                session.nr = ChainIndex::from_header_field(header.n).next()?;
                if self.chain == Chain::New {
                    session.chain_key = Some(
                        frozen
                            .new_chain_key
                            .ok_or(LabError::InvalidProviderOutput)?,
                    );
                    session.ratchet_public = Some(header.dh);
                }
            }
        }
        // The commit advanced the session: record where it now stands.
        session.generation = self.generation.next();
        session.revision = receipt.revision;

        // The released state must serialise to exactly what was committed.
        // Checked here rather than left to a separate test, because this is
        // the equality RECV-A3 names and a drift between the two would mean
        // the durable record describes a state the session is not in.
        //
        // The identity fields are excluded from the comparison by
        // construction: they are not in the receive half's encoding, which is
        // why `with_identity` exists.
        if session.serialise().as_slice() != frozen.projected_half.as_slice() {
            return Err(LabError::InvalidProviderOutput);
        }
        Ok((plaintext, session))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dh(seed: u8) -> [u8; HEADER_DH_LEN] {
        [seed; HEADER_DH_LEN]
    }
    fn ck(seed: u8) -> ChainKey {
        ChainKey::new([seed; KEY_LEN])
    }
    fn mk(seed: u8) -> MessageKey {
        MessageKey::new([seed; KEY_LEN])
    }
    fn header(dh_seed: u8, pn: u64, n: u64) -> Header {
        Header::new(dh(dh_seed), pn, n)
    }
    /// A synthetic witness for a header. Authenticates nothing: there is no
    /// provider. The ciphertext and tag are fixed stand-ins, so two witnesses
    /// for the same header are equal unless a test varies them deliberately.
    fn witness(h: Header) -> Authenticated {
        Authenticated {
            session: SessionId::new([0u8; crate::identity::SESSION_ID_LEN]),
            header: h,
            ciphertext: vec![0xC1; 16],
            tag: [0x7A; TAG_LEN],
            caller_ad: Vec::new(),
        }
    }
    /// Build a session; `SkippedKeys` is deliberately not `Clone`, so two
    /// identical sessions are built rather than copied.
    fn session_with(nr: u64, retained: &[(u8, u64, u8)]) -> ReceiveSession {
        let mut s = ReceiveSession::with_chain(dh(0xD0), ck(0xC0));
        s.nr = ChainIndex::at(nr);
        for (dh_seed, index, key_seed) in retained {
            s.skipped
                .insert(SkippedKeyId::new(dh(*dh_seed), *index), mk(*key_seed))
                .unwrap();
        }
        s
    }

    #[test]
    fn accepting_mutates_nothing_whether_it_succeeds_or_refuses() {
        let s = session_with(5, &[]);
        let before = s.serialise().to_vec();

        let ok = s.accept(witness(header(0xD0, 0, 7)), false);
        assert!(ok.is_ok());
        assert_eq!(
            s.serialise().to_vec(),
            before,
            "a success mutated the session"
        );

        let stale = s.accept(witness(header(0xD0, 0, 2)), false);
        assert_eq!(stale.unwrap_err(), LabError::StaleCounter);
        assert_eq!(
            s.serialise().to_vec(),
            before,
            "a refusal mutated the session"
        );
    }

    #[test]
    fn a_same_chain_gap_expects_ids_under_the_senders_own_key() {
        let s = session_with(5, &[]);
        let tentative = s.accept(witness(header(0xD0, 0, 9)), false).unwrap();
        assert_eq!(tentative.disposition(), ReplayDisposition::Fresh);
        assert_eq!(tentative.chain(), Chain::Same);
        assert_eq!(
            tentative
                .expected_skipped_ids()
                .iter()
                .map(|i| (i.dh[0], i.index))
                .collect::<Vec<_>>(),
            vec![(0xD0, 5), (0xD0, 6), (0xD0, 7), (0xD0, 8)],
            "a same-chain gap must retain indices nr..n under the sender's key"
        );
    }

    #[test]
    fn a_new_chain_splits_expected_ids_across_the_two_ratchet_keys() {
        // The bug-prone case: skips on the CLOSING chain belong under the
        // session's current key, skips on the OPENING chain under the
        // header's. A key stored under the wrong one is unreachable forever.
        let s = session_with(4, &[]);
        let tentative = s.accept(witness(header(0xE1, 7, 3)), false).unwrap();
        assert_eq!(tentative.chain(), Chain::New);
        assert_eq!(
            tentative.plan().old_chain_skips(),
            3,
            "7 - 4 on the closing chain"
        );
        assert_eq!(
            tentative.plan().new_chain_skips(),
            3,
            "0..3 on the opening chain"
        );

        let ids: Vec<(u8, u64)> = tentative
            .expected_skipped_ids()
            .iter()
            .map(|i| (i.dh[0], i.index))
            .collect();
        assert_eq!(
            ids,
            vec![
                (0xD0, 4),
                (0xD0, 5),
                (0xD0, 6),
                (0xE1, 0),
                (0xE1, 1),
                (0xE1, 2)
            ],
            "the closing/opening split is wrong"
        );
    }

    #[test]
    fn a_retained_key_receive_expects_no_derivations() {
        let s = session_with(10, &[(0xD0, 4, 0x44)]);
        let tentative = s.accept(witness(header(0xD0, 0, 4)), true).unwrap();
        assert_eq!(tentative.disposition(), ReplayDisposition::FromRetainedKey);
        assert_eq!(tentative.expected_skipped_ids().len(), 0);
        assert!(tentative.is_ready(), "nothing to derive, so already ready");
    }

    #[test]
    fn retaining_refuses_an_unexpected_id_and_a_duplicate() {
        let s = session_with(5, &[]);
        let mut tentative = s.accept(witness(header(0xD0, 0, 7)), false).unwrap();
        let expected = tentative.expected_skipped_ids()[0];

        assert_eq!(
            tentative
                .retain_derived(SkippedKeyId::new(dh(0xFF), 99), mk(1))
                .unwrap_err(),
            LabError::InvalidProviderOutput,
            "an id the plan never asked for was accepted"
        );
        tentative.retain_derived(expected, mk(1)).unwrap();
        assert_eq!(
            tentative.retain_derived(expected, mk(2)).unwrap_err(),
            LabError::InvalidProviderOutput,
            "the same id was supplied twice"
        );
    }

    #[test]
    fn nothing_commits_or_releases_until_every_expected_key_is_supplied() {
        let s = session_with(5, &[]);
        let mut tentative = s.accept(witness(header(0xD0, 0, 8)), false).unwrap();
        assert_eq!(tentative.expected_skipped_ids().len(), 3);
        assert!(!tentative.is_ready());
        assert_eq!(
            tentative.freeze(&s, None).unwrap_err(),
            LabError::InvalidProviderOutput
        );

        let ids: Vec<SkippedKeyId> = tentative.expected_skipped_ids().to_vec();
        for (offset, id) in ids.iter().enumerate() {
            tentative
                .retain_derived(*id, mk(u8::try_from(offset).unwrap_or(0)))
                .unwrap();
        }
        assert!(tentative.is_ready());
        assert!(tentative.freeze(&s, None).is_ok());
        // Freezing twice would be a second candidate, so it is refused.
        assert_eq!(
            tentative.freeze(&s, None).unwrap_err(),
            LabError::StageMismatch,
            "a candidate was re-frozen, which would make a later receipt \
             ambiguous"
        );
    }

    #[test]
    fn the_projection_equals_the_state_the_release_produces() {
        // The consistency property that makes commit-before-release
        // meaningful: what was persisted must be what the session becomes.
        for (nr, retained, head, retained_available, new_chain) in [
            (5u64, &[][..], header(0xD0, 0, 9), false, false),
            (4, &[][..], header(0xE1, 7, 3), false, true),
            (10, &[(0xD0, 4, 0x44)][..], header(0xD0, 0, 4), true, false),
            (0, &[][..], header(0xD0, 0, 0), false, false),
        ] {
            let planning = session_with(nr, retained);
            let applying = session_with(nr, retained);
            let new_key = if new_chain { Some(ck(0xA7)) } else { None };

            let mut tentative = planning
                .accept(witness(head), retained_available)
                .unwrap_or_else(|e| panic!("accept refused: {e}"));
            let ids: Vec<SkippedKeyId> = tentative.expected_skipped_ids().to_vec();
            for (offset, id) in ids.iter().enumerate() {
                tentative
                    .retain_derived(
                        *id,
                        mk(0x70_u8.wrapping_add(u8::try_from(offset).unwrap_or(0))),
                    )
                    .unwrap();
            }

            tentative.freeze(&planning, new_key).unwrap();
            let projected = tentative.frozen_receive_half().unwrap().to_vec();

            let token = tentative.token();
            let (_plaintext, released) = tentative
                .release(
                    applying,
                    Zeroizing::new(b"plaintext".to_vec()),
                    ReceiveReceipt::for_receive(token, Revision::new(1)),
                )
                .unwrap();

            assert_eq!(
                projected,
                released.serialise().to_vec(),
                "the committed record and the resulting state disagree for {head:?}"
            );
        }
    }

    #[test]
    fn release_requires_a_receipt_for_that_receive() {
        let s = session_with(5, &[]);
        let applying = session_with(5, &[]);
        let mut tentative = s.accept(witness(header(0xD0, 0, 6)), false).unwrap();
        let ids: Vec<SkippedKeyId> = tentative.expected_skipped_ids().to_vec();
        for id in &ids {
            tentative.retain_derived(*id, mk(1)).unwrap();
        }
        tentative.freeze(&session_with(5, &[]), None).unwrap();
        // A token for a different frame in the same session: the receipt is
        // well-formed and simply names another receive.
        let other = session_with(5, &[]);
        let other_tentative = other.accept(witness(header(0xD0, 0, 7)), false).unwrap();
        let wrong = ReceiveReceipt::for_receive(other_tentative.token(), Revision::new(1));
        assert_eq!(
            tentative
                .release(applying, Zeroizing::new(Vec::new()), wrong)
                .unwrap_err(),
            LabError::StageMismatch
        );
    }

    #[test]
    fn a_retained_key_is_consumed_once_and_the_index_never_resets() {
        let s = session_with(10, &[(0xD0, 4, 0x44)]);
        let head = header(0xD0, 0, 4);
        let mut tentative = s.accept(witness(head), true).unwrap();
        tentative.freeze(&s, None).unwrap();
        let token = tentative.token();
        let (_, after) = tentative
            .release(
                s,
                Zeroizing::new(b"out-of-order".to_vec()),
                ReceiveReceipt::for_receive(token, Revision::new(1)),
            )
            .unwrap();

        assert_eq!(after.nr().get(), 10, "the index moved backwards");
        assert_eq!(after.skipped().len(), 0, "the consumed key was not deleted");

        // The same message again: the key is gone, so it is now stale.
        assert_eq!(
            after.accept(witness(head), false).unwrap_err(),
            LabError::StaleCounter,
            "a consumed message was accepted a second time"
        );
    }

    #[test]
    fn a_fresh_receive_advances_the_index_past_the_message() {
        let s = session_with(5, &[]);
        let applying = session_with(5, &[]);
        let head = header(0xD0, 0, 7);
        let mut tentative = s.accept(witness(head), false).unwrap();
        let ids: Vec<SkippedKeyId> = tentative.expected_skipped_ids().to_vec();
        for id in &ids {
            tentative.retain_derived(*id, mk(1)).unwrap();
        }
        tentative.freeze(&s, None).unwrap();
        let token = tentative.token();
        let (_, after) = tentative
            .release(
                applying,
                Zeroizing::new(Vec::new()),
                ReceiveReceipt::for_receive(token, Revision::new(1)),
            )
            .unwrap();
        assert_eq!(after.nr().get(), 8, "Nr must be n + 1");
        assert_eq!(after.skipped().len(), 2, "indices 5 and 6 must be retained");
    }

    #[test]
    fn a_new_chain_without_a_chain_key_is_refused() {
        let s = session_with(4, &[]);
        let applying = session_with(4, &[]);
        let mut tentative = s.accept(witness(header(0xE1, 4, 0)), false).unwrap();
        assert_eq!(tentative.chain(), Chain::New);
        assert_eq!(
            tentative.freeze(&s, None).unwrap_err(),
            LabError::InvalidProviderOutput,
            "a new chain frozen without its chain key"
        );
        // Nothing was frozen, so there is no candidate to release. Since
        // RECV-A3 the key is no longer a release parameter, so this is the
        // only shape the failure can take -- and it is the right one: a
        // caller cannot supply the missing key at release time to paper over
        // a projection that never happened.
        assert!(!tentative.is_frozen());
        let token = tentative.token();
        assert_eq!(
            tentative
                .release(
                    applying,
                    Zeroizing::new(Vec::new()),
                    ReceiveReceipt::for_receive(token, Revision::new(1)),
                )
                .unwrap_err(),
            LabError::StageMismatch,
            "an unfrozen receive released"
        );
    }

    #[test]
    fn an_oversized_plaintext_is_refused_on_the_way_out() {
        // Doc 23: "recheck plaintext limit after authenticated unpadding".
        let s = session_with(0, &[]);
        let applying = session_with(0, &[]);
        let mut tentative = s.accept(witness(header(0xD0, 0, 0)), false).unwrap();
        tentative.freeze(&s, None).unwrap();
        let token = tentative.token();
        let oversized = Zeroizing::new(vec![0u8; crate::profile::MAX_PLAINTEXT_LEN + 1]);
        assert_eq!(
            tentative
                .release(
                    applying,
                    oversized,
                    ReceiveReceipt::for_receive(token, Revision::new(1)),
                )
                .unwrap_err(),
            LabError::LimitExceeded
        );
    }

    #[test]
    fn a_plaintext_at_the_limit_is_released() {
        let s = session_with(0, &[]);
        let applying = session_with(0, &[]);
        let mut tentative = s.accept(witness(header(0xD0, 0, 0)), false).unwrap();
        tentative.freeze(&s, None).unwrap();
        let token = tentative.token();
        let at_limit = Zeroizing::new(vec![0u8; crate::profile::MAX_PLAINTEXT_LEN]);
        let (released, _) = tentative
            .release(
                applying,
                at_limit,
                ReceiveReceipt::for_receive(token, Revision::new(1)),
            )
            .expect("the maximum plaintext must be accepted");
        assert_eq!(released.len(), crate::profile::MAX_PLAINTEXT_LEN);
    }

    #[test]
    fn dropping_a_tentative_receive_changes_nothing() {
        let s = session_with(5, &[]);
        let before = s.serialise().to_vec();
        {
            let tentative = s.accept(witness(header(0xD0, 0, 9)), false).unwrap();
            assert_eq!(tentative.expected_skipped_ids().len(), 4);
        }
        assert_eq!(s.serialise().to_vec(), before);
        // And the same message can be accepted again, because nothing was
        // released: no plaintext left and no state moved.
        assert!(s.accept(witness(header(0xD0, 0, 9)), false).is_ok());
    }

    #[test]
    fn equivalent_curve_encodings_are_different_chains() {
        let mut low = dh(3);
        low[31] &= 0x7f;
        let mut high = low;
        high[31] |= 0x80;
        let s = ReceiveSession::with_chain(low, ck(1));
        assert_eq!(s.classify(&Header::new(low, 0, 0)), Chain::Same);
        assert_eq!(
            s.classify(&Header::new(high, 0, 0)),
            Chain::New,
            "two encodings of one point were conflated into one chain"
        );
    }

    #[test]
    fn the_receive_half_round_trips_with_and_without_its_keys() {
        for session in [
            ReceiveSession::new(),
            ReceiveSession::with_chain(dh(1), ck(2)),
            session_with(42, &[(0xD0, 1, 0x11), (0xE1, 2, 0x22)]),
        ] {
            let bytes = session.serialise();
            let (restored, consumed) = ReceiveSession::parse(&bytes).unwrap();
            assert_eq!(consumed, bytes.len());
            assert_eq!(restored, session);
            assert_eq!(restored.serialise().to_vec(), bytes.to_vec());
        }
    }

    #[test]
    fn parse_refuses_a_non_canonical_presence_flag() {
        let bytes = ReceiveSession::new().serialise();
        for flag_at in [0usize, 1 + HEADER_DH_LEN] {
            for flag in 2..=255u8 {
                let mut candidate = bytes.to_vec();
                candidate[flag_at] = flag;
                assert_eq!(
                    ReceiveSession::parse(&candidate).unwrap_err(),
                    LabError::InvalidProviderOutput,
                    "flag {flag} at {flag_at} was accepted"
                );
            }
        }
    }

    #[test]
    fn parse_refuses_an_absent_key_whose_bytes_are_not_zero() {
        let mut bytes = ReceiveSession::new().serialise().to_vec();
        assert_eq!(bytes[0], 0, "the fixture should have no ratchet key");
        bytes[1] = 0x01;
        assert_eq!(
            ReceiveSession::parse(&bytes).unwrap_err(),
            LabError::InvalidProviderOutput,
            "an absent key carried non-zero bytes"
        );
    }

    #[test]
    fn parse_refuses_every_truncation() {
        let session = session_with(7, &[(0xD0, 1, 0x11)]);
        let full = session.serialise();
        for len in 0..full.len() {
            assert_eq!(
                ReceiveSession::parse(&full[..len]).unwrap_err(),
                LabError::InvalidProviderOutput,
                "a {len}-byte prefix parsed"
            );
        }
    }

    #[test]
    fn the_witness_carries_the_header_it_authenticated() {
        let head = header(0xD0, 1, 2);
        let w = witness(head);
        assert_eq!(w.header(), &head);
        assert_eq!(w.ciphertext_len(), 16);
    }
}
