# Threat-model crosswalk (legacy scaffold)

> **Legacy.** This crosswalk covers the early `oqulta-secure-core` scaffold crate, which is not part of the shipped
> core (`securecore-ffi` does not depend on it). The threat model for the core as it ships is
> [`THREAT-MODEL.md`](THREAT-MODEL.md). "Gap" entries below name where the open item sits.

Each invariant stated for Secure Core in the project's security reviews, mapped
to what enforces it in this crate **today**, or to "not yet" with the owner.
This is the honest inventory a reviewer can diff against the code; it makes no
claim beyond the named test or type. The source design records are not
published.

Status key: **enforced** = a type or test in this crate fails if violated ·
**partial** = enforced for what exists, the rest has no producer yet ·
**not yet** = nothing in this crate enforces it; owner named.

## Confidentiality and authenticity

| invariant | status | enforcement today | gap / owner |
|---|---|---|---|
| Only standardised primitives through widely deployed implementations | enforced | `deny.toml` bans libsignal/C-crypto crates, crates.io only; `docs/dependency-inventory.md` lists every crate with license and role | none |
| AEAD failures are indistinguishable (no padding/tag oracle) | enforced | `primitives::aead::open` returns only `AuthenticationFailed`; tests `tamper_detected`, `wrong_aad_detected`, `wrong_nonce_detected`, `short_ciphertext_is_decryption_failure`, RFC 8439 KATs | none |
| Signature verification is strict (non-canonical S, small-order R rejected) | enforced | `IdentityPublicKey::verify` uses `verify_strict`; RFC 8032 KATs + bit-flip test | none |
| Small-order / identity DH inputs rejected | enforced | `DhKeyPair::agree` → `InvalidPublicKey` on non-contributory result; `dh_rejects_small_order_point` | none |
| Key derivation is domain-separated; label/context boundaries unambiguous | enforced | `kdf::derive` prefixes `DOMAIN`, NUL separators, NUL forbidden; `labels_separate_keys`, `label_boundary_is_unambiguous`, `nul_in_label_or_context_is_rejected`; RFC 5869 KATs | none |
| Nonce discipline: counter-derived, never random on a long-lived key | partial | `Nonce::from_counter(prefix, counter)` is the only ergonomic constructor; AEAD layer never generates nonces | the ratchet that owns the counter does not exist yet — future protocol work |
| Forward secrecy / post-compromise security | not yet | — | protocol selection — open design item |
| Hybrid PQ key agreement (X25519 + ML-KEM-768) | not yet, by rule | no combiner exists; suite id is opaque | reviewed combiner spec — open design item; FIPS 203 KAT fixture — future work |

## Secrets in memory and logs

| invariant | status | enforcement today | gap / owner |
|---|---|---|---|
| Secret material zeroizes on drop | enforced | `SecretBytes<N>` (`ZeroizeOnDrop`), `SealedState(Zeroizing<Vec<u8>>)`, `Zeroizing` seeds in `keys` | none |
| Secrets never printed by `Debug` | enforced | `SecretBytes`, `IdentityKeyPair`, `DhKeyPair` print `[REDACTED]`; `Command`, `Outcome`, `Commit`, `Record`, `Outbound` print lengths only; `debug_is_redacted`, `debug_redacts_secrets`, `debug_redacts_payloads`, `tests/scaffold_regressions.rs` R1 | none |
| No public raw private-key getters | enforced | `seed()` / `to_bytes()` are `pub(crate)`; export only via `KeyWrap` (`export`/`import`, kind-checked) | none |
| Constant-time comparison of secrets | enforced | `SecretBytes::eq` and `SealedState::eq` via `subtle::ConstantTimeEq` | timing of non-secret paths not measured (`dudect`) — future work |
| Error text never carries secret or payload | enforced | `Error` is a unit/scalar enum; `display_is_stable_and_free_of_secrets` | none |

## Input handling and the façade

| invariant | status | enforcement today | gap / owner |
|---|---|---|---|
| Unknown version / kind / status refused (fail closed) | enforced | `ProtocolVersion::from_byte`, `CommandKind::from_byte`, `Outcome::decode`; exhaustive 0..=255 sweeps in `tests/envelope_sweep.rs` | none |
| Bounded input before allocation | enforced | `MAX_COMMAND_LEN` / `MAX_OUTCOME_LEN` = 1 MiB checked first; cap−1/cap/cap+1 on decode, encode, and every `execute` route (`scaffold_regressions.rs` R2) | per-operation payload limits (e.g. 64 KiB app plaintext) come with each operation — future work |
| `execute` has no panic path in this crate | enforced (scoped) | 256×256 (version, kind) sweep + 2048 random inputs over panicking provider fakes; see `core` module docs for exactly what is and is not covered | provider panics caught at FFI — binding crate |
| Unratified capabilities never touch the platform | enforced | `RefusingStore` / `RefusingWrap` / `Untouchable` fakes panic if reached | none |
| No mock ciphertext | enforced | every `*Api` method returns `UnsupportedCapability`; `every_capability_is_refused_honestly`; golden transcript asserts all outcomes are errors | none |
| Raw media keys never cross the façade | enforced (type level) | `MediaApi::media_context_install -> MediaContextId`; still unsupported | native context, per-frame API — after a media design decision |
| Suite / protocol semantics not presumed | enforced | `SuiteId(u16)` opaque; version `0xE0` experimental, `0x00`/`0x01` never assigned | real discriminator — design record 08, open design item |

## Persistence and replay

| invariant | status | enforcement today | gap / owner |
|---|---|---|---|
| Single writer, monotonic revision, CAS | enforced (contract + test provider) | `SessionStore::commit(expected)`; `stale_write_is_refused_and_changes_nothing` | real provider — platform adapter crate |
| One durable transaction per commit (state + outbox + events) | enforced (contract + test provider) | `Commit { state, request, args, outbound, events }`; `outbound_and_events_are_committed_atomically_with_state` | crash-boundary tests on a real provider — adapter crate |
| Lost-ack recovery by request id, exact result, never by re-encrypting | enforced (contract + test provider) | core-wide ledger stores `result`; `Replayed { revision, result }`; `same_request_same_binding_replays_stored_result_without_writing`, `acknowledged_output_is_recoverable_from_replayed_result`, `unknown_durability_is_recovered_by_re_presenting_the_request` | retention floor is documented; real-provider crash tests — adapter crate |
| Reused request id with different scope, operation or arguments refused | enforced | `RequestConflict`; `same_request_different_args_operation_or_scope_is_a_conflict` | none |
| Receive events durable, queryable, acknowledgeable; acks retry-safe | enforced (contract + test provider) | `pending_events` / `ack_events`; future watermark refused without mutation; `events_are_sequenced_and_ack_is_idempotent`, `future_watermark_ack_is_refused_without_mutation`, `repeated_valid_ack_with_intervening_event_keeps_the_new_event`, `ack_on_absent_scope_accepts_only_zero`, `high_water_mark_survives_a_full_drain` | real provider — adapter crate |
| Deleted ids never reincarnate at revision 1 | enforced | tombstones; `delete_tombstones_and_id_is_never_reusable` | restore/import path — migration ADR |
| Persist-before-release | not yet | documented as necessary-not-sufficient in `store` docs | the protocol code that must call `commit` before returning — future protocol work |
| Replay / skipped-key bounds (≤500, TTL) | not yet | `Replay` error variant exists | ratchet — future protocol work |
| Whole-database rollback (backup restore) | not yet | documented as out of this layer's reach | design record 08 / threat model — open design item |

## Identity and trust

| invariant | status | enforcement today | gap / owner |
|---|---|---|---|
| Canonical, non-malleable encoding of identity/credential structures | not yet | — | encoding spec — open design item; strict parser + malleability tests — future work |
| User identity key cross-signs device credentials | not yet | `IdentityKeyPair::sign` / `verify` exist as primitives only | credential design — open design item |
| Safety-number / fingerprint | not yet | — | encoding ruling — open design item |
| Revocation semantics | not yet | — | design record 05 — open design item |

## Build and provenance

| invariant | status | enforcement today | gap / owner |
|---|---|---|---|
| Permissive licences, with the named MPL-2.0 exceptions in `deny.toml`; no git/vendored deps | enforced | `cargo deny check advisories licenses bans sources` in CI | accepted advisories time-boxed in `deny.toml` |
| No `unsafe` in the core | enforced | `#![forbid(unsafe_code)]` | the FFI crate sets `unsafe_code = "deny"`; no external audit |
| Reproducible toolchain | enforced | `rust-toolchain.toml` 1.99.0; CI pins the same | none |
| `no_std + alloc` | partial | the crate is written for `no_std + alloc` | not checked in CI; targets without `getrandom` refuse to build (documented) |
| Dependency audit status | stated honestly | `dependency-inventory.md` claims no audit coverage; this crate is unaudited | no audit claim is made |
| Clean room (no libsignal source read) | asserted, not machine-checked | commit messages and README state it; `deny.toml` bans the crates | AST similarity scan — not done |
| External audit | not done | this crate is unaudited and says so in `lib.rs` | project maintainers |
