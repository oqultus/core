# SecureCore MLS protocol profile `oqulta-mls-profile/0.2`

**Status:** profile for core v0.2.x, 23 Oct 2026. The shipping core (0.3.0-rc.9) implements profile 0.3.3,
which extends this one: see [securecore-mls-profile-0.3.md](securecore-mls-profile-0.3.md). Every 0.2 row
below still applies unless 0.3 changes it. It replaced profile 0.1 (core v0.1.x, not included in this repository).
Both profiles use the ciphersuite 0x004E. **0.1 and 0.2 devices are still not guaranteed to interoperate**, because their delivery rules differ (envelopes, M2, inbox).

Changes from 0.1:
- **Ciphersuite unchanged: 0x004E** (post-quantum protection is included, on the suite proven Android ↔ iPhone). 0x004F was evaluated and measured on devices (`evidence/suite-comparison/`) and is neither offered nor accepted.
- **Transactional store.** Each state-changing core call is one SQLite transaction (the crash-guard counter and the TTL purge are small autocommit writes outside it); a Rejected or Held delivery leaves no MLS or message state
  change; envelope items are isolated by savepoints.
- **`start_conversation`.** Welcome plus first message in one envelope, with a deterministic tie-break when both
  sides start.
- **Relay-sender binding (M2)** checked inside the core transaction.
- **Bounded held invitations and early messages.
- Source of truth: `crates/securecore-core/src/profile.rs` and `lib.rs`.
- Every SecureCore build (Android and iOS) reports the profile from the same Rust core:
  `profile_version()` and `profile_descriptor()` over UniFFI.
- Two devices interoperate only on the same profile version.
- Any change that affects the wire format or validation bumps the version.

No part of this profile is new cryptography. It is a configuration and a set of acceptance rules over
RFC 9420 as implemented by OpenMLS.

| item | value |
|---|---|
| Protocol | MLS 1.0, RFC 9420, via `openmls =0.9.2` (feature `draft-ietf-mls-pq-ciphersuites`) |
| Crypto provider | `openmls_rust_crypto =0.6.0` (RustCrypto; HPKE via `hpke-rs` 0.7, MPL-2.0, allowed by a crate-scoped licence exception) |
| Storage | `openmls_sqlite_storage =0.3.0`, a single connection with `BEGIN IMMEDIATE` per call, in the app's no-backup directory (Android `noBackupFilesDir`). **Sealed at rest with SQLCipher 4.6.1** (page-level, the whole file and WAL) under a 32-byte random key wrapped by a non-exportable Android Keystore AES-256-GCM key; `at_rest_sealed()` reports it. SQLCipher's cipher provider is vendored OpenSSL 3.6.3, admitted for this use only (`deny.toml` wrappers; CI `openssl-scope-guard.sh`); MLS never uses it |
| Ciphersuite | **0x004E** `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519` (draft-ietf-mls-pq-ciphersuites, hybrid X-Wing KEM, Ed25519 signatures). Provisional code point. No other suite is offered, accepted or negotiated, and there is no classical fallback. A provider without this suite fails at start-up |
| Leaf capabilities | versions: MLS 1.0; ciphersuites: [0x004E]; extensions: [`last_resort`]; credentials: [basic] |
| Credential | `BasicCredential` whose identity bytes **equal** the leaf's Ed25519 signature public key (32 bytes), called "self-bound". The same key is the device's relay identity |
| KeyPackages | lifetime 30 days (OpenMLS back-dates `not_before` by 1 h). A peer's KeyPackage is rejected if `not_after - not_before` > 30 d + 2 h (RFC 9420 §10). There is one real last-resort KeyPackage (RFC 9420 `last_resort` extension) |
| Peer KeyPackage acceptance | OpenMLS `validate`; suite = 0x004E; lifetime range; self-bound credential; signature key == the device key the user asked for. Otherwise `IdentityMismatch` / `InvalidKeyPackage` / `WrongCiphersuite` |
| Wire format | pure ciphertext: application messages and handshakes are `PrivateMessage`s; every incoming `PublicMessage` is refused |
| External joins | refused. No GroupInfo is ever published, and external commits (always `PublicMessage`s) are refused |
| Ratchet tree | carried in the Welcome (`ratchet_tree` extension) |
| Group creation | exactly two members: the creator and one peer. Group id: 32 random bytes |
| Welcome acceptance | the roster must be exactly this device plus **one expected peer**. The app marks a peer expected when the user adds it after comparing its fingerprint out of band (`expect_peer`). A creator marks its peer expected after a successful creation. Every credential must be self-bound. Otherwise the result is `NotExpected` / `IdentityMismatch`, and no group is stored |
| Commits from peers | refused before any merge: no membership or key change after creation in profile 0.2 |
| Conversation start | `start_conversation(peer KeyPackage, peer key, first plaintext)` creates the group and encrypts the first message in one transaction. Both go to the relay in one wire-v3 envelope `{v:3,k:"w",b:[welcome, message]}`; later messages are `{v:3,k:"m",b:[message]}`. The relay sees no `from` in the payload |
| Simultaneous starts | when both devices start a conversation with each other, `conversation_for(peer)` picks the same group on both sides: the one created by the lower device key, then the lowest group id. The other group stays readable |
| Envelope processing | `process_envelope(id, items, relay_sender)` runs all items of one relay envelope in one transaction, with a savepoint per item. Each item gets one outcome: Processed / PendingInvitation / PendingMessage / Rejected / Held. The app acks the envelope unless an outcome is Held; a Held item rolls back and stays on the relay |
| Relay-sender binding (M2) | when the relay reports the envelope's sender key, an item whose MLS-authenticated sender differs is Rejected and rolled back. A Welcome whose inviter is not the relay sender is Rejected, not held. A held early message records the relay sender and is refused at release (under a savepoint, consuming nothing) if its MLS sender differs |
| Held state | invitations from a device not yet expected, and messages for a group not yet joined, are kept locally and released by `expect_peer`. Bounds: 20 invitations (3 per KeyPackage) and 200 messages (50 per group), with a 7-day TTL. They are never evicted: at capacity a new item is Held (left on the relay). An item interrupted mid-processing 3 times is Rejected (poison-pill guard) |
| Inbox | every processed application message is written to the store's inbox in the same savepoint that consumes its MLS secret, with its relay envelope id. The app persists it and then confirms (`inbox_done`); until then it survives crashes and app storage failures, and is offered again (the app persists idempotently by envelope id) |
| Application messages | accepted only from current members (`Sender::Member`); own echoes and standalone proposals are refused |
| Padding | `PrivateMessage` content padded to a multiple of 256 bytes |
| Out-of-order / past epochs | out-of-order tolerance 32, maximum forward distance 1000, `max_past_epochs` 3 |
| Size bounds | 64 KiB per MLS message (before decoding); 16 KiB per plaintext |
| Errors | fail closed. Every rejection is a typed error (logged by the app as its class; not shown in the UI yet). There is no plaintext fallback and no silent re-key |
| Relay authentication | Ed25519 signature with the device key over `"oqulta-ds-auth-v1\0" ‖ nonce`. The nonce is exactly 32 bytes. The label cannot parse as an MLS `SignContent` |
| Identity verification values | **fingerprint** = SHA-256(device key), first 16 bytes as 8 groups of 4 hex digits. **Safety number** = two SHA-256 blocks over the label `oqulta-mls-profile/0.1 safety-number` (label unchanged in 0.2, so safety numbers stay stable), a block index and both keys (sorted, each 4-byte length-prefixed), shown as 12 groups of 5 digits, identical on both devices. **Epoch authenticator** (RFC 9420 §8.7) of the group's current epoch |

## Not in profile 0.2 (later versions)

Groups larger than two, adds and removes, Update/rotation commits, multi-device and device linking,
safety-number change notices, Commit ordering at the relay, and migration to the
final IANA code point for the PQ suite (via ReInit).

## Conformance tests (run unchanged on every platform target)

`crates/securecore-ffi/tests/adversarial.rs` runs against the UniFFI surface itself:

```bash
cargo test -p securecore-ffi --test adversarial
```

Add `--target <android/ios target>` with a runner to run it for another platform. The cases:

- profile report and suite;
- verification values agree on both sides;
- substituted KeyPackage, forged credential, and Welcome with a substituted member;
- bit flips and truncation;
- replay, including after a restart, and a replayed Welcome;
- a non-member cannot read or inject;
- unsolicited Welcome;
- a Welcome with an extra member;
- a peer add-Commit;
- an excessive KeyPackage lifetime;
- the last resort serving two Welcomes;
- the nonce length.

Profile 0.2 adds `crates/securecore-ffi/tests/delivery.rs` (envelopes, per-item rollback,
simultaneous starts, M2 sender binding, held bounds) and `crates/securecore-store/tests/atomicity.rs`
(a rejected delivery leaves the database byte-identical; a process killed before COMMIT loses nothing).
