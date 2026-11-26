//! Error classes for the laboratory component.
//!
//! These are **not** `oqulta_secure_core::Error`. The core crate's enum is the
//! shipping API's single error type and it is
//! `#[non_exhaustive]`, so a lab component cannot add classes to it and should
//! not try. DR-LAB1's classes are local, named after the doc-23 rule that
//! demands each one, and a future integration decides the mapping outward.
//!
//! ## The disclosure split, ruled 2026-10-17
//!
//! Doc 23's decryption row collapses MAC, CBC and padding failure into *"one
//! `AuthenticationFailed` outward class"*, and this module honours that with
//! [`LabError::AuthenticationFailed`]. The *structural* checks in the same row
//! — nonempty, block-aligned ciphertext and a 32-byte tag — are reported as
//! [`LabError::InvalidFraming`] instead, because a frame's length is already
//! public to anyone on the wire, so distinguishing it reveals nothing a
//! passive observer does not already have. **It was decided on 2026-10-17
//! to keep that split.**
//!
//! A ruling in favour is also the moment the reasoning stops being prose and
//! becomes an obligation, because the way this split goes wrong later is
//! obvious: someone extends `InvalidFraming` to cover something that is
//! *not* derivable from the public length — a tag that looks wrong, padding
//! that fails — and the distinct class becomes an oracle. So every class now
//! carries a [`Disclosure`], [`LabError::disclosure_in`] matches exhaustively on class and
//! context so
//! a new class cannot compile until it is classified, and
//! [`crate::wire`]'s tests assert that structural decoding is decidable from
//! length alone: two inputs of the same length are classified identically
//! whatever their contents.

use core::fmt;

/// Result alias for this crate.
pub type LabResult<T> = Result<T, LabError>;

/// What a DR-LAB1 operation refused, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LabError {
    /// The header was not the frozen shape: wrong length, trailing bytes, or
    /// a field that cannot be interpreted at its fixed width and order.
    ///
    /// Doc 23, Header row: *"exactly 48 bytes; reject trailing or
    /// noncanonical structure"*. Note that *"header canonicality here means
    /// field widths/order only"* — the DH bytes are **not** normalised, so a
    /// non-canonical curve encoding is not a header error.
    InvalidHeader,

    /// The header was well-formed but inconsistent with the receiving state.
    ///
    /// Doc 23: *"On a new DH key, pn below current Nr is `InvalidHeader`"*. Kept
    /// separate from [`Self::InvalidHeader`] so a test can tell a malformed
    /// header from a well-formed but impossible one.
    InconsistentHeader,

    /// The wire message was not `header48 || ciphertext || tag32` with a
    /// nonempty block-aligned ciphertext.
    ///
    /// Doc 23, Decryption row: *"Require nonempty block-aligned ciphertext
    /// and 32-byte tag"*. See the module note on why this is not folded into
    /// [`Self::AuthenticationFailed`].
    InvalidFraming,

    /// A frozen size limit was exceeded: the caller AD cap, the plaintext
    /// cap, or the wire window.
    ///
    /// Doc 23: caller AD *"maximum 4096 bytes"*; *"plaintext <= 65536
    /// bytes"*; *"wire 96..65632 bytes"*; Retention row: *"limit failures
    /// explicit"*.
    LimitExceeded,

    /// A same-chain counter was already consumed and no skipped key was
    /// retained for it.
    ///
    /// Doc 23: *"Reject stale same-chain counters when no retained skipped
    /// key exists, before any subtraction; no reset."*
    StaleCounter,

    /// The receive would need more skipped derivations than the combined
    /// budget allows, or more stored skipped keys than the session ceiling.
    ///
    /// Doc 23, Skips row: *"`MAX_SKIP`=1000 combined old/new-chain skipped
    /// derivations per receive; at most 2000 stored skipped keys per session;
    /// cap checked before derivation/allocation; reject without mutation
    /// rather than silently evict."*
    SkipBudgetExceeded,

    /// A chain counter reached `u64::MAX` and cannot advance.
    ///
    /// Doc 23, Counter policy: *"u64 monotonic checked arithmetic; exhaustion
    /// requires new session, no wrap."*
    CounterExhausted,

    /// Too many live sessions for one remote device, or too many remote
    /// devices for one account.
    ///
    /// Doc 23, Session cap: *"max 8 live/candidate sessions per remote
    /// device; max 16 remote devices per account; failures never auto-reset
    /// pinned state."*
    SessionCapExceeded,

    /// A provider rejected its input, or produced something the profile
    /// forbids — notably an all-zero X25519 shared secret.
    ///
    /// Doc 23, DH row: *"reject all-zero shared secret"*.
    InvalidProviderOutput,

    /// The single outward class for every decryption failure that could act
    /// as an oracle: MAC mismatch, CBC failure, bad padding.
    ///
    /// Doc 23: *"verify MAC before CBC/padding; one `AuthenticationFailed`
    /// outward class, no plaintext on any error"*.
    AuthenticationFailed,

    /// A [`crate::send::DurabilityReceipt`] was minted for a different stage
    /// than the one being released.
    ///
    /// The reviewer's send-side ruling of 2026-10-17
    /// (`docs/restart-and-key-reuse.md` question 1): a frame is
    /// released only against the commit of its **own** staged state. This is
    /// the refusal that stops a reserve-ahead implementation releasing one
    /// message against another's commit, which was the named hazard in the
    /// option the ruling declined.
    StageMismatch,

    /// A [`crate::skip::SkipPlan`] was applied to a state or header other
    /// than the one it was planned against.
    ///
    /// The receive-side analogue of [`Self::StageMismatch`], and the refusal
    /// that closes the reviewer's DR-A2: `ReceiveState::after` used to
    /// accept any plan with any header, so a plan validated for `Nr=11` and
    /// `n=11` could be applied with `n=0` and return `Nr=1`. A plan now
    /// carries the state and header it was planned for, and applying it
    /// anywhere else is this error rather than a silent rewind.
    ///
    /// Kept distinct from [`Self::StageMismatch`] so a test can tell a
    /// send-side stage mismatch from a receive-side plan mismatch; both are
    /// the same principle on opposite halves.
    PlanMismatch,

    /// A commit receipt did not advance the store revision it was presented
    /// against.
    ///
    /// The reviewer's SEND-A1/RECV-A2 require a receipt to be
    /// bound to the state revision. A commit makes new state durable, so it
    /// must advance the revision; a receipt carrying the revision the state
    /// was already at, or an older one, is either stale or replayed and is
    /// refused rather than treated as fresh proof.
    ///
    /// Distinct from [`Self::StageMismatch`] and [`Self::PlanMismatch`]: those
    /// mean the receipt belongs to a different candidate, while this means it
    /// belongs to this candidate but proves nothing new.
    StaleReceipt,

    /// No cryptographic provider is wired into this build, so the operation
    /// cannot be performed at all.
    ///
    /// This is what every cryptographic path in this crate returns today, and
    /// it is the gate, not a stub: R0 (provider selection, independent byte
    /// vectors) and R1 (build admission) are open per
    /// design record 97.
    NoProviderAdmitted,
}

/// Where in a receive an error class was produced.
///
/// DISC-A1 is why this type exists. Disclosure used to
/// be a property of the class alone — "a class is one or the other; there is
/// no third option" — and she reproduced two counterexamples showing that
/// the same class discloses different things depending on where it arises:
///
/// * `LimitExceeded` from the framing decoder is a statement about the
///   frame's length, which a passive observer already has. The *same* class
///   from the plaintext recheck after authenticated unpadding is a statement
///   about the **unpadded plaintext length**, which padding exists to hide.
/// * `StaleCounter` is reached by comparing a header counter against the
///   session's own `Nr`. That is a statement about **receiving state**: the
///   same public frame presented to two sessions yields it from one and not
///   the other.
///
/// So disclosure is a function of class *and* context, and
/// [`LabError::disclosure_in`] takes both. The context-free accessor was
/// removed rather than kept as a default, because a default would silently
/// answer for the framing case while being called after authentication —
/// which is the defect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Context {
    /// Before anything is authenticated: parsing and framing of bytes a
    /// passive observer already holds. Nothing here has consulted session
    /// state, a key, or a plaintext.
    Framing,
    /// After a MAC verified: session state and recovered plaintext are both
    /// in play, so an outcome may depend on either.
    PostAuthentication,
}

/// What an error class reveals, in a given [`Context`].
///
/// [`LabError::disclosure_in`] matches exhaustively on both, so adding a
/// class is a compile error until someone decides what it reveals on each
/// side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Disclosure {
    /// Reveals only what a passive observer already has: the frame's length,
    /// the header's public field values, and limit decisions over them. Safe
    /// to report as a distinct class.
    PublicOnly,
    /// Depends on key material, plaintext or session state, so it must be
    /// indistinguishable outward from every other such failure — reported as
    /// [`LabError::OUTWARD_AFTER_AUTHENTICATION`] rather than as itself.
    MustCollapse,
    /// Cannot arise in this context at all.
    ///
    /// Distinct from both of the above on purpose: "unreachable here" is a
    /// different statement from "safe to report here", and collapsing the two
    /// is how an unreachable class acquires an accidental classification that
    /// becomes wrong the moment it *is* reachable.
    Unreachable,
}

impl LabError {
    /// The single class every post-authentication failure reports outward.
    ///
    /// Doc 23: *"one `AuthenticationFailed` outward class, no plaintext on any
    /// error"*. Anything classified [`Disclosure::MustCollapse`] is reported
    /// as this and never as itself.
    pub const OUTWARD_AFTER_AUTHENTICATION: Self = Self::AuthenticationFailed;

    /// What this class reveals when produced in `context`.
    ///
    /// Exhaustive on both axes: a new class will not compile until someone
    /// decides what it reveals on each side, and that decision is the whole
    /// content of the 2026-10-17 ruling as corrected by DISC-A1.
    #[must_use]
    pub const fn disclosure_in(self, context: Context) -> Disclosure {
        match context {
            // Pre-authentication. Only the structural decoder and the frozen
            // size window run here, and both decide on the frame's length and
            // the header's public fields. This is the "genuine length-only
            // framing split" the ruling preserves.
            Context::Framing => match self {
                Self::InvalidHeader
                | Self::InconsistentHeader
                | Self::InvalidFraming
                | Self::LimitExceeded => Disclosure::PublicOnly,
                // Nothing else can be produced before authentication: these
                // need session state, a provider, a receipt or a key.
                Self::StaleCounter
                | Self::SkipBudgetExceeded
                | Self::CounterExhausted
                | Self::SessionCapExceeded
                | Self::InvalidProviderOutput
                | Self::StageMismatch
                | Self::PlanMismatch
                | Self::StaleReceipt
                | Self::NoProviderAdmitted
                | Self::AuthenticationFailed => Disclosure::Unreachable,
            },
            // Post-authentication. Session state and recovered plaintext are
            // both in play, so anything that consulted either must collapse.
            Context::PostAuthentication => match self {
                // The collapsed class itself.
                Self::AuthenticationFailed
                // Depends on the unpadded plaintext length, which padding
                // exists to hide. The same class is PublicOnly in framing,
                // where it is a statement about the wire length. This pair is
                // DISC-A1's second counterexample.
                | Self::LimitExceeded
                // Depends on the receiving index: the same public frame is
                // stale for one session and fresh for another. DISC-A1's
                // first counterexample.
                | Self::StaleCounter
                // Depends on retained-key accounting, which is state.
                | Self::SkipBudgetExceeded
                // Depends on how far the chain has advanced.
                | Self::CounterExhausted
                // Depends on how many sessions or devices exist.
                | Self::SessionCapExceeded
                // Depend on which candidate, state or revision is current.
                | Self::StageMismatch
                | Self::PlanMismatch
                | Self::StaleReceipt
                // DISC-A1, first witness. `pn` below
                // the local `Nr` on a new DH key is `InconsistentHeader`, and
                // `plan_receive` decides it from `state.nr()` — after the
                // `Authenticated` witness is in hand (`receive.rs` takes the
                // witness, then plans). The same synthetic authenticated
                // frame (new `dh`, `pn` 0, `n` 0) is accepted by a session at
                // `Nr` 0 and refused by one at `Nr` 42, so the class is a
                // statement about the receiving index, not about the frame.
                // It was `Unreachable` here, and that was false.
                | Self::InconsistentHeader
                // DISC-A1, second witness. The name says "provider", but
                // `receive.rs` returns this class for candidate *readiness*:
                // a freeze with no supplied skipped derivation
                // (`frozen.consumes`), a missing new chain key, a duplicate
                // skipped id. The same same-chain frame `n` 1 is accepted by
                // sessions at `Nr` 0 and `Nr` 1, yet freezing without
                // supplied derivations fails for the first and succeeds for
                // the second. That is receiving state, not a build fact, so
                // `PublicOnly` was wrong.
                | Self::InvalidProviderOutput => Disclosure::MustCollapse,
                // The one surviving build fact: whether a provider was wired
                // in at all is the same for every session and every
                // plaintext, and collapsing it would hide a build defect
                // behind an authentication failure.
                Self::NoProviderAdmitted => Disclosure::PublicOnly,
                // Structural classes do not arise after authentication: the
                // frame was already parsed to get here. `InconsistentHeader`
                // was listed here and is not, per the witness above.
                Self::InvalidHeader | Self::InvalidFraming => Disclosure::Unreachable,
            },
        }
    }

    /// The class to report outward for a failure produced in `context`.
    ///
    /// The collapse made executable rather than left to each call site:
    /// anything [`Disclosure::MustCollapse`] becomes
    /// [`Self::OUTWARD_AFTER_AUTHENTICATION`], and everything else is
    /// reported as itself.
    #[must_use]
    pub const fn outward_in(self, context: Context) -> Self {
        match (context, self.disclosure_in(context)) {
            (_, Disclosure::MustCollapse) => Self::OUTWARD_AFTER_AUTHENTICATION,
            // DISC-A1: do not forward an unexpectedly reachable `Unreachable`
            // case outward as a safe public class. `InconsistentHeader` was
            // `Unreachable` after authentication *and* reachable there, and
            // this projection handed it outward unchanged — so the outward
            // view still exposed the distinction the collapse exists to
            // remove. After authentication the fail-closed answer is the
            // collapsed class: a future misjudgement then costs a hidden
            // diagnostic rather than a state oracle.
            (Context::PostAuthentication, Disclosure::Unreachable) => {
                Self::OUTWARD_AFTER_AUTHENTICATION
            }
            // Reported as itself. Before authentication there is no state or
            // plaintext to protect and no collapsed class to report — every
            // framing outcome is decided from bytes a passive observer
            // already holds — so a framing class judged unreachable is
            // reported as itself, exactly as a `PublicOnly` class is in
            // either context.
            (Context::Framing, Disclosure::Unreachable) | (_, Disclosure::PublicOnly) => self,
        }
    }

    /// Whether this class must leave all ratchet and replay state unchanged.
    ///
    /// Doc 23: *"Receive works on tentative state; auth failure/limit
    /// violation leaves all ratchet/replay state unchanged."* Every class here
    /// is a refusal before commit, so this is `true` for all of them — stated
    /// as code so that adding a class which *does* mutate has to say so.
    #[must_use]
    pub const fn leaves_state_unchanged(self) -> bool {
        true
    }
}

impl fmt::Display for LabError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidHeader => "header is not the frozen 48-byte shape",
            Self::InconsistentHeader => "header contradicts the receiving state",
            Self::InvalidFraming => "wire message framing is invalid",
            Self::LimitExceeded => "a frozen size limit was exceeded",
            Self::StaleCounter => "chain counter already consumed, no skipped key retained",
            Self::SkipBudgetExceeded => "skip budget or stored-skipped ceiling exceeded",
            Self::CounterExhausted => "chain counter exhausted; a new session is required",
            Self::SessionCapExceeded => "session or remote-device cap exceeded",
            Self::InvalidProviderOutput => "provider input or output rejected by the profile",
            Self::StageMismatch => "durability receipt does not match the staged message",
            Self::PlanMismatch => "skip plan does not match the state or header it was planned for",
            Self::StaleReceipt => "commit receipt does not advance the store revision",
            Self::AuthenticationFailed => "authentication failed",
            Self::NoProviderAdmitted => "no cryptographic provider is admitted in this build",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// Every class this crate can return, for exhaustive tests.
    const ALL: &[LabError] = &[
        LabError::InvalidHeader,
        LabError::InconsistentHeader,
        LabError::InvalidFraming,
        LabError::LimitExceeded,
        LabError::StaleCounter,
        LabError::SkipBudgetExceeded,
        LabError::CounterExhausted,
        LabError::SessionCapExceeded,
        LabError::InvalidProviderOutput,
        LabError::StageMismatch,
        LabError::PlanMismatch,
        LabError::StaleReceipt,
        LabError::AuthenticationFailed,
        LabError::NoProviderAdmitted,
    ];

    #[test]
    fn every_class_has_a_distinct_message_and_none_leaks_detail() {
        let messages: HashSet<String> = ALL.iter().map(ToString::to_string).collect();
        assert_eq!(messages.len(), ALL.len(), "two classes share a message");
        for class in ALL {
            let text = class.to_string();
            assert_ne!(text.len(), 0, "{class:?}: empty message");
            assert!(
                text.is_ascii() && !text.contains("0x"),
                "{class:?}: message looks like it carries data"
            );
        }
    }

    #[test]
    fn authentication_failure_is_one_class_and_says_nothing_more() {
        // Doc 23 requires a single outward class with no distinguishing
        // detail; the Display text must not hint at which stage failed.
        let text = LabError::AuthenticationFailed.to_string();
        assert_eq!(text, "authentication failed");
        for leak in ["mac", "padding", "cbc", "pkcs"] {
            assert!(
                !text.to_lowercase().contains(leak),
                "the outward class names the failing stage: {leak}"
            );
        }
    }

    #[test]
    fn the_framing_context_reveals_only_public_facts() {
        // The "genuine length-only framing split" the ruling preserves and
        // DISC-A1 required kept. Before authentication only the structural
        // decoder and the frozen window run, and both decide on the frame's
        // length and the header's public fields.
        let public: Vec<LabError> = ALL
            .iter()
            .copied()
            .filter(|c| c.disclosure_in(Context::Framing) == Disclosure::PublicOnly)
            .collect();
        assert_eq!(
            public,
            vec![
                LabError::InvalidHeader,
                LabError::InconsistentHeader,
                LabError::InvalidFraming,
                LabError::LimitExceeded,
            ],
            "the set of classes a pre-authentication failure may report \
             distinctly changed. Each must be decidable from the frame's \
             length and public header fields alone."
        );
        // Everything else cannot arise before authentication, and
        // `Unreachable` says that rather than pretending it is safe.
        let unreachable = ALL
            .iter()
            .filter(|c| c.disclosure_in(Context::Framing) == Disclosure::Unreachable)
            .count();
        assert_eq!(
            unreachable + public.len(),
            ALL.len(),
            "framing is not total"
        );
        assert_eq!(
            ALL.iter()
                .filter(|c| c.disclosure_in(Context::Framing) == Disclosure::MustCollapse)
                .count(),
            0,
            "nothing should need collapsing before authentication, because \
             nothing before authentication has consulted state or plaintext"
        );
    }

    #[test]
    fn the_two_disc_a1_counterexamples_now_collapse() {
        // The reviewer's reproduced counterexamples, asserted as the regression they
        // are. Both classes were PublicOnly unconditionally.
        //
        // `LimitExceeded` after authenticated unpadding is a statement about
        // the UNPADDED plaintext length, which padding exists to hide, even
        // though the same class in framing is a statement about the wire
        // length a passive observer already has.
        assert_eq!(
            LabError::LimitExceeded.disclosure_in(Context::Framing),
            Disclosure::PublicOnly
        );
        assert_eq!(
            LabError::LimitExceeded.disclosure_in(Context::PostAuthentication),
            Disclosure::MustCollapse,
            "the plaintext-length distinction is exposed again"
        );

        // `StaleCounter` compares a header counter against the session's own
        // Nr, so the same public frame is stale for one session and fresh for
        // another: a statement about receiving state.
        assert_eq!(
            LabError::StaleCounter.disclosure_in(Context::PostAuthentication),
            Disclosure::MustCollapse,
            "the receiving-state distinction is exposed again"
        );

        // And the collapse is what a caller actually reports.
        for class in [LabError::LimitExceeded, LabError::StaleCounter] {
            assert_eq!(
                class.outward_in(Context::PostAuthentication),
                LabError::OUTWARD_AFTER_AUTHENTICATION,
                "{class:?} is still reported as itself after authentication"
            );
        }
        // While framing keeps its own identity.
        assert_eq!(
            LabError::LimitExceeded.outward_in(Context::Framing),
            LabError::LimitExceeded
        );
    }

    #[test]
    fn every_state_or_plaintext_dependent_class_collapses_after_authentication() {
        // The reviewed enumeration, one side per class, recorded here because
        // each is a human judgement about what the class consulted.
        let collapsed: Vec<LabError> = ALL
            .iter()
            .copied()
            .filter(|c| c.disclosure_in(Context::PostAuthentication) == Disclosure::MustCollapse)
            .collect();
        assert_eq!(
            collapsed,
            vec![
                // DISC-A1: joined this list, with its originating path named
                // in `disclosure_in` and its witness in
                // `tests/disclosure_boundary.rs`.
                LabError::InconsistentHeader,
                LabError::LimitExceeded,
                LabError::StaleCounter,
                LabError::SkipBudgetExceeded,
                LabError::CounterExhausted,
                LabError::SessionCapExceeded,
                // DISC-A1: joined this list too — a readiness class, not a
                // build fact.
                LabError::InvalidProviderOutput,
                LabError::StageMismatch,
                LabError::PlanMismatch,
                LabError::StaleReceipt,
                LabError::AuthenticationFailed,
            ],
            "the set of classes that must collapse after authentication \
             changed. A class leaving this list must be shown to consult \
             neither session state nor plaintext; one joining it needs no \
             justification beyond that it does."
        );
        // Everything collapses to one class, so none of them is a
        // distinguisher from any other.
        let outward: std::collections::HashSet<LabError> = collapsed
            .iter()
            .map(|c| c.outward_in(Context::PostAuthentication))
            .collect();
        assert_eq!(
            outward.len(),
            1,
            "the collapsed classes report more than one outward class, which \
             is a distinguisher between failures that all depend on state or \
             plaintext"
        );
    }

    #[test]
    fn only_build_facts_stay_distinct_after_authentication() {
        // The one exception, and why: whether a provider is wired in at all
        // is the same for every session and every plaintext, so reporting it
        // distinctly discloses nothing, and collapsing it would hide a build
        // defect behind an authentication failure.
        //
        // `InvalidProviderOutput` used to be the second entry. DISC-A1
        // removed it: `receive.rs` returns that class for candidate
        // readiness, which differs between two sessions holding the same
        // frame, so it was never a build fact.
        let public: Vec<LabError> = ALL
            .iter()
            .copied()
            .filter(|c| c.disclosure_in(Context::PostAuthentication) == Disclosure::PublicOnly)
            .collect();
        assert_eq!(
            public,
            vec![LabError::NoProviderAdmitted],
            "the set of classes that stay distinct after authentication \
             changed; anything here must be a build fact, not a state fact"
        );
    }

    #[test]
    fn both_contexts_classify_every_class() {
        // Totality per context, so a class can never be silently unplaced on
        // one side while placed on the other.
        for context in [Context::Framing, Context::PostAuthentication] {
            let mut counts = (0usize, 0usize, 0usize);
            for class in ALL {
                match class.disclosure_in(context) {
                    Disclosure::PublicOnly => counts.0 += 1,
                    Disclosure::MustCollapse => counts.1 += 1,
                    Disclosure::Unreachable => counts.2 += 1,
                }
            }
            assert_eq!(
                counts.0 + counts.1 + counts.2,
                ALL.len(),
                "{context:?} does not classify every class"
            );
        }
    }

    #[test]
    fn the_framing_split_survives_the_correction() {
        // The specific decision the ruling made and DISC-A1 did not disturb:
        // keep `InvalidFraming` distinct from `AuthenticationFailed` in the
        // framing context, rather than folding the structural checks into the
        // collapsed class.
        assert_eq!(
            LabError::InvalidFraming.disclosure_in(Context::Framing),
            Disclosure::PublicOnly
        );
        assert_eq!(
            LabError::AuthenticationFailed.disclosure_in(Context::PostAuthentication),
            Disclosure::MustCollapse
        );
        assert_ne!(
            LabError::InvalidFraming,
            LabError::AuthenticationFailed,
            "the ruled split collapsed"
        );
        // And a framing failure is reported as itself, not collapsed.
        assert_eq!(
            LabError::InvalidFraming.outward_in(Context::Framing),
            LabError::InvalidFraming
        );
    }

    #[test]
    fn every_refusal_leaves_state_unchanged() {
        for class in ALL {
            assert!(class.leaves_state_unchanged(), "{class:?}");
        }
    }
}
