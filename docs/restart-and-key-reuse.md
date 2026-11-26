# DR-LAB1: restart, chain indices and message-key reuse — two questions for ruling

Date: 2026-10-17, updated the same day. Legacy scaffold design note (DR-LAB1 is not shipped).

**Status: BOTH questions are RULED and implemented.** Both were decided
on 2026-10-17: question 1 commit-before-release as recommended (§3a), and
question 2 keep the `InvalidFraming` split (§5a). Nothing in this note is
outstanding.

Written for the profile owner and an independent reviewer.

## 1. Why this profile's restart hazard is not a nonce question

For an AEAD like ChaCha20-Poly1305 the restart hazard is a nonce counter, and
the core crate answers it with `primitives::aead::MessageCounter` — monotonic,
no wrap, deliberately not `Clone`, and with **no `resume` constructor**.

DR-LAB1 is a different shape. Doc 23's encryption row derives the CBC IV from
the message key:

> Encryption KDF: HKDF-SHA256, salt=32 zero bytes, IKM=message key,
> info=ASCII `oQulta-DR-LAB1-aead`, L=80
> Encryption: first32 AES-256-CBC key, next32 HMAC-SHA256 key, last16 IV

So the IV is a deterministic function of the message key. There is no nonce to
manage, and IV uniqueness is not an independent property: it follows from
message-key uniqueness, which follows from `(chain key, chain index)`
uniqueness. **The restart hazard is therefore index reuse, and its consequence
is worse than an IV collision alone:** re-issuing an index reproduces the same
cipher key, the same HMAC key and the same IV, so two different plaintexts are
encrypted under one key and one IV, and authenticated under one MAC key.

That is why `ChainIndex` in the lab crate has no public constructor for an
arbitrary value, and why received header counters go through a separately
named `from_header_field` — a value off the wire must never be mistakable for
committed state.

## 2. The receive side is already specified

Doc 23 covers it:

> Receive works on tentative state; auth failure/limit violation leaves all
> ratchet/replay state unchanged. Commit new state, replay disposition, result
> and event atomically before releasing plaintext. Crash after commit returns
> the stored result; crash before commit has no effect.

Combined with the core store contract's persist-before-release and its
core-wide request ledger, a crash on receive either committed or did not, and
re-presenting the request recovers the answer. `skip::ReceiveState::after` is
written as an explicit post-state for exactly this reason: the commit is a
separate step that can be made atomic, not an accumulated side effect.

**No ruling needed here.** It is recorded only so the asymmetry with the send
side is visible.

## 3. Question 1 — what must the send side commit, and when?

Doc 23 does not state the sending rule with the same precision. The hazard:
derive `MK` for index `n`, emit the frame, crash before the advanced state is
durable; on restart the session re-issues `n`.

Three options, with what each costs:

**A. Commit before release, symmetric with receive.** Persist the advanced
sending index *and* the new sending chain key inside the same atomic commit
the store contract already defines, before the frame leaves the core. A crash
before the commit loses a message; it can never reuse a key. Cost: one durable
write per sent message.

**B. Reserve ahead.** Commit `n + k` once, then issue `n … n+k` from memory.
Cost: a crash loses up to `k` indices, which is harmless. The hazard is in the
restore path, not the issue path: it is only safe if the *reservation* is what
was persisted and the restore trusts the reservation rather than the last
index actually used. That is easy to state and easy to implement wrongly.

**C. Recover the index from the request ledger.** Persist no sending index;
reconstruct it from the store's core-wide ledger on restart. Attractive
because the ledger exists and is already durable, but it makes key safety a
function of ledger retention, which doc 23 bounds only as a floor
("recommended: 7 days or 10 000 entries"). A pruned ledger would silently
become an index reset.

**Maker recommendation: A.** It is the only option whose failure mode is
losing a message rather than reusing a key, it reuses the atomicity the store
contract already provides, and it needs no new retention assumption. B is a
defensible optimisation *after* A is correct and measured; C couples a
cryptographic invariant to a retention policy and should be refused.

## 3a. Ruling and implementation (2026-10-17)

**Option A was ruled.** `crates/oqulta-dr-lab1/src/send.rs` implements it, and
the rule is made unavoidable in the API rather than documented:

* `SendState::stage` takes `&self` and **advances nothing**. It returns a
  `StagedSend` that holds the advanced state but will not give up the header.
* The only way to obtain the header and the new `SendState` is
  `StagedSend::release`, which consumes a `DurabilityReceipt`.
* A receipt is **bound to the stage it was minted for** via an opaque
  `StageToken`, so one message's frame can never be released against
  another's commit. That closes the specific hazard named in option B above,
  which is why the token exists even though option B was not chosen.
* Dropping a `StagedSend` releases nothing and advances nothing.

**A refinement the implementation forced, worth recording.** The hazard is
narrower than "re-issuing an index", and the distinction is what makes the
rule cheap. Deriving a message key for index `n`, encrypting, and then
crashing *without releasing* is safe — no ciphertext under that key exists
anywhere, so re-deriving `n` is fine. The catastrophe is releasing and then
crashing before the advance is durable. So the invariant is exactly **a frame
must not be released until the advanced state is durable**, and a dropped
stage legitimately leaves the session able to re-issue the same index. A test
asserts that, with the reason, so it is not mistaken for a defect.

**The durable record**, per the ruling that the chain key must be persisted
alongside the index:
`version(1) || ratchet_public(32) || pn:u64BE(8) || ns:u64BE(8) || chain_key(32)`,
81 bytes, fixed width, versioned, and refused on any other length or version.
`ns` is the **advanced** index — the index after the staged message — which a
test asserts directly, because it is the single property the whole rule exists
to produce. The record is returned as zeroizing bytes; the platform seals it
through its key-wrapping boundary before it reaches a disk, and this crate
never writes it anywhere.

`ChainIndex::from_committed_record` is crate-private, so parsing a versioned
record is the **only** public route to a positioned index. That claim is now
itself asserted against the source, after a probe campaign showed that making
the constructor public broke nothing.

**What the types still cannot do**, stated plainly because it is the residual
risk: they cannot verify that the platform really wrote to disk.
`DurabilityReceipt::for_stage` is an *assertion* by the platform adapter, to
be called only after its store returned a committed revision. Minting it early
is the one remaining way to defeat the rule, and it is a named review item for
whichever adapter is written — not something this crate can detect.

**What is needed from the ruling:** which option, and whether the persisted
sending state must carry the chain key as well as the index. The maker's
reading is that it must — the chain key is not recomputable from the index
without the whole root chain, so persisting the index alone would not let a
restarted session send at all, let alone safely.

Until this is ruled, the lab crate stays unable to express any of it: there is
no public way to position a `ChainIndex`, and `ChainIndex::at` is test-only.

## 4. A note on skipped keys, which is already dispositioned

Retention across restart needs no new ruling; doc 23 states the policy and its
cost:

> no timer-based skipped-key purge in this baseline … Indefinite retention of
> unconsumed skipped keys is a lab-only policy; those messages remain exposed
> to a later state compromise. It is not complete past-message erasure.

Recorded here so that the lab's indefinite retention is read as the stated
lab-only policy and not as an implementation oversight. The ceilings
(`MAX_SKIP = 1000` per receive, `MAX_STORED_SKIPPED = 2000` per session) are
implemented and tested, including acceptance exactly at both limits.

## 5. Question 2 — one outward class, or two?

Smaller, and purely about error taxonomy. Doc 23's decryption row says:

> Require nonempty block-aligned ciphertext and32-byte tag; verify MAC before
> CBC/padding; one AuthenticationFailed outward class, no plaintext on any
> error

The lab crate honours the single class for MAC, CBC and padding failures
(`LabError::AuthenticationFailed`). It reports the *structural* checks in the
same sentence — nonempty, block-aligned, 32-byte tag — as a distinct
`LabError::InvalidFraming`.

**Maker reasoning:** a frame's length is already public to anyone on the wire,
so distinguishing a length or alignment refusal reveals nothing a passive
observer does not already have, and a distinct class makes the framing tests
meaningful.

## 5a. Ruling and the obligation it creates (2026-10-17)

**Keep the split.** Decided on 2026-10-17, ahead of the profile owner's review.

A ruling in favour is also the moment the reasoning stops being prose and
becomes an obligation, because the way this split goes wrong later is
predictable: someone extends `InvalidFraming` to cover something that is
*not* derivable from the public length — a tag that looks wrong, padding that
fails — and the distinct class quietly becomes an oracle. Three things now
enforce the reasoning rather than restate it:

* **Every class carries a `Disclosure`**, either `PublicOnly` (reveals only
  the frame's length, a header's public fields, or a limit decision over them)
  or `PostAuthentication` (depends on key material or plaintext, so it must be
  indistinguishable from every other such failure). `LabError::disclosure`
  matches **exhaustively**, so a newly added class will not compile until
  someone decides what it reveals. The decision is the whole content of the
  ruling, so it must not be defaultable.
* **Exactly one class is `PostAuthentication`**, and a test asserts that set
  by value. A second one would be a distinguisher between two failures that
  both depend on key material.
* **Structural decoding is decidable from length alone**, asserted as a
  property: `wire::decode` classifies two inputs of the same length
  identically over four content patterns across the whole sweep range. Making
  any structural check content-dependent fails that test, which is exactly how
  the split would become an oracle. A companion test asserts that structural
  decoding never returns the collapsed class at all, and pins its error set to
  `{LimitExceeded, InvalidFraming}`.

One incidental finding while writing those: `InvalidHeader` is **unreachable**
from `wire::decode`, because the size window guarantees the header slice is
exactly 48 bytes before `Header::decode` is called. The check stays as defence
in depth, and a test records that it is currently unreachable so its absence
from the pinned error set is not later read as a gap.

## 6. What this does not ask for

No protocol change, no provider selection, no new dependency, and no
authorisation to implement a ratchet. R0 and R1 remain open; this note is prep
for R2, and the lab crate contains no cryptography pending the acceptance design
record 23 requires: two reviewers other than the author accept these
parameters.

Both decisions here were taken ahead of the profile owner's review. Neither
changes a doc-23 parameter: question 1 fills a gap doc 23 left on the sending
side, and question 2 resolves how one of its sentences is read. The profile
owner may still overrule either, and each is a small, localised change if so —
which is recorded here so the decision is visible rather than buried in a
commit message.
