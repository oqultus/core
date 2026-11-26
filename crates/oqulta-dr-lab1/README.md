# `oqulta-dr-lab1` — DR-LAB1 laboratory component, structural prep

**Non-shipping. Implements no cryptography. Not accepted.**

> **Legacy.** This laboratory crate is not part of the shipped library: `securecore-ffi` does not depend on it.
> The numbered design records it cites (for example design record 23) are internal and not
> included; review-finding labels such as DR-A1 or SEND-A1 name the finding a test guards against.

Design record 23 (not published) freezes an exact parameter
table for a classical Double Ratchet laboratory component, DR-LAB1. This crate
implements the parts of that table that are **pure structure**, and nothing
else.

## What is implemented

| module | what it covers | doc 23 row |
|---|---|---|
| `profile` | every frozen constant, with the derived relations asserted | the whole table |
| `error` | the lab's error classes, each tied to the rule that demands it | several |
| `keys` | opaque 32-byte key material: zeroizing, redacting, provider-produced | Initial SK / RK / CK / message key; DH all-zero rejection |
| `header` | the exactly-48-byte header and its canonicality rule | Header |
| `ad` | `u32BE len(caller AD) \|\| caller AD \|\| header`, cap 4096 | AD |
| `wire` | `header48 \|\| ciphertext \|\| tag32`, window 96..65632 | Output, Decryption |
| `counter` | u64 monotonic checked chain indices; exhaustion, never wrap | Counter policy |
| `skip` | combined skip budget and the stored-skipped ceiling, as a planner | Skips |
| `send` | commit-before-release sequencing and the 81-byte durable sending record | Counter policy; the 2026-10-17 ruling |
| `error` + `wire` | the `Disclosure` split and its length-decidability property | Decryption; the 2026-10-17 ruling |
| `skipped` | the bounded retained-skipped-key store, keyed on **raw** DH bytes | Skips; Retention |
| `receive` | tentative receive: authenticate, plan, commit, release plaintext | Receive/commit prose |
| `session` | the one sealed record a store commits: root key plus both halves | "Commit new state … atomically" |
| `kdf` | the KDF chain structure: exact inputs, call order, output splits | KDF_RK; KDF_CK; encryption KDF |
| `provider` | the cryptographic obligations, as traits with **no implementation** | DH, KDF_RK, KDF_CK, Encryption, Decryption |

Five of those are worth singling out.

**`profile` asserts the table against itself.** The 96-byte wire floor and the
65632-byte ceiling both follow from the header, block, tag and plaintext
limits plus PKCS#7's rule that a block-aligned plaintext gains a *whole* extra
block. The tests derive both numbers rather than restating them, so a
transcription slip in either direction fails.

**`send` makes the commit rule unavoidable, not documented.** The reviewer ruled the
send-side rule on 2026-10-17: commit before release, with the chain key
persisted alongside the index. `SendState::stage` takes `&self` and advances
nothing; the header and the new state can only be obtained from
`StagedSend::release`, which consumes a `DurabilityReceipt` bound by an opaque
token to the stage whose record was persisted. Dropping a stage releases
nothing and advances nothing. The commit record carries the **advanced** index,
which is the single property the rule exists to produce, and a test asserts it
directly. What the types cannot do is verify the disk:
`DurabilityReceipt::for_stage` is an assertion by the platform adapter and
minting it early is the one remaining way to defeat the rule — a named review
item for the adapter.

**`kdf` pins the invocation contract, which is the half that can be settled
without a provider.** The derivations are provider calls and no provider
exists, but *what the provider is asked for* is this crate's decision, and two
of the three steps have a catastrophic failure mode that has nothing to do
with HKDF's or HMAC's strength. `KDF_CK`'s two calls differ only in one input
byte — swap `0x01` and `0x02` and every message key becomes the chain key that
follows it. Both wide outputs are split by offset, so a wrong split silently
reuses bytes across roles. `tests/chain_structure.rs` drives the chain with a
**recording stub** that logs every call and returns a function of position
alone, and asserts the arguments and the order; a test asserts the stub is
inert, so the file cannot be read as validating a KDF. Each split also refuses
a provider output whose halves came out equal, which is what a provider
ignoring its length or its info string would return.

**`receive` forces the order, and `session` fixes a gap the send side had.**
A receive cannot inspect state before its MAC verified (`accept` requires an
`Authenticated` witness), cannot mutate on refusal (`accept` takes `&self`),
and cannot hand back plaintext except through `release`, which requires a
`ReceiveReceipt` and applies doc 23's post-unpadding plaintext recheck on the
way out. The receipt type is deliberately distinct from the sending side's, so
the two halves cannot be crossed.

Implementing it surfaced a real defect in the send side as first shipped: its
commit record covered only the sending half, which no atomic commit of the
whole session could be built from. `session::SessionRecord` is now the one
sealed blob a store commits — root key plus both halves — and each side's
commit path writes the *other* half through unchanged. Tests assert both
directions, and a further test asserts that the record a receive projects is
byte-identical to the state its release produces.

**`skip` is a planner, not an accumulator.** Doc 23's skip rules are about
order of operations — *"cap checked before derivation/allocation"*, *"reject
without mutation rather than silently evict"*, *"before any subtraction"*. So
`plan_receive` takes `&ReceiveState` and returns a plan or an error: it
*cannot* mutate or allocate, and that is enforced by the signature rather than
by review. Committing is a separate explicit step.

## What is deliberately absent

No key agreement, no KDF, no cipher, no MAC, no ratchet step. Every
cryptographic operation is a trait in `provider` with no implementation
anywhere in the crate, and `tests/no_provider_is_admitted.rs` enforces that
structurally: it scans `src/` for any `impl …Provider for`, scans the manifest
for any cryptographic dependency, and fails if either appears.

That is the gate, not a stub:

* design record 97 (not published) records **R0 open** — the AES/CBC/padding
  providers are unselected and the independent byte vectors are `PENDING` —
  and **R1 open** with it.
* Doc 23: *"No new AES/CBC implementation or dependency is authorized before
  provenance review."*
* Doc 23: *"An alternative AEAD requires a separate reviewed profile, not a
  local shortcut to fit available scaffold primitives."* The core crate's
  ChaCha20-Poly1305 is admitted and sits next door; it is **not** wired in
  here, because doing so would be exactly that shortcut.
* Doc 97: *"A transitive HMAC lock entry is not a direct approved API
  dependency."* So `hmac` is not promoted to a direct dependency either. The
  only dependency is `zeroize`.

## Status and isolation

**Prep, not R2.** Design record 23 permits a Rust implementation only in a separate
nonshipping harness after two reviewers other than the author accept these parameters. That has not happened — the profile's author
is recused from approving it — so this crate contains only what is
safe to write before the ruling, and it is offered for review rather than
presented as accepted.

Isolation, per doc 23's *"Do not expose it through Core::execute or mobile
bindings"*:

* `publish = false`;
* not referenced by `oqulta-secure-core`, by any binding, or by the
  application;
* no path from `oqulta_secure_core::core::Core` reaches it.

## Questions: both ruled

`docs/restart-and-key-reuse.md` carries both.

1. **What must the send side commit, and when? — RULED 2026-10-17 and
   implemented.** Commit before release, with the chain key persisted
   alongside the index. For this profile the CBC IV is derived from the
   message key, so IV uniqueness is not independent: it follows from
   chain-index uniqueness, and re-issuing an index after a restart reproduces
   the cipher key, the MAC key *and* the IV. See `send` above and §3a of the
   design note.
2. **One outward error class, or two? — RULED 2026-10-17: keep the split.**
   MAC/CBC/padding failure is a single `AuthenticationFailed`; the structural
   framing checks are a distinct `InvalidFraming`, because a frame's length is
   already public to any passive observer.

   The ruling turned the reasoning into an obligation, since the way this
   goes wrong later is predictable — someone extends `InvalidFraming` to
   something not derivable from the length and the class becomes an oracle.
   So every class carries a `Disclosure` (`PublicOnly` or
   `PostAuthentication`) and `LabError::disclosure` matches **exhaustively**,
   so a new class cannot compile until it is classified; exactly one class is
   `PostAuthentication`, asserted by value; and `wire::decode` is tested to
   classify two inputs of the same length identically across four content
   patterns, so a content-dependent structural check fails the build's tests.

Three constructors, three purposes, so a wire value can never be mistaken for
committed state: `ChainIndex::from_header_field` for untrusted header
counters; `ChainIndex::from_committed_record` for a parsed durable record,
**crate-private** so the only public route is
`SendState::restore_from_committed`; and `ChainIndex::at`, test-only.

## Running it

```sh
cd secure-core
cargo test -p oqulta-dr-lab1
```

It is a member of the `secure-core` workspace, so the scaffold's gates — fmt,
clippy `-D warnings`, `cargo doc -D warnings`, `cargo deny`, the wasm check —
cover it without a separate invocation.
