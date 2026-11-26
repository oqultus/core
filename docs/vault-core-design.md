# SecureCore Vault core — design v0.2.1

**Status:** design record, v0.2.1, kept for reference. The Vault crate (`crates/securecore-vault`) is **not** in the shipped FFI graph: `securecore-ffi` does not depend on it, and no Vault feature ships in this core release. Base: profile 0.3.3 / 0xF0A4. The product plan, normative spec, spike and review notes this design was reconciled against are not published. Short tags such as "M2" or "D1" are local labels within this design.

Scope: everything the Vault needs from Rust. App code (screens, native passphrase field, Keystore/SE calls, lock
order) is app work; relay code is separate relay work.

## 1. Decisions taken from the design spike

| # | Decision | Why |
|---|---|---|
| D1 | **No split of `securecore_store::Device`.** Each Vault conversation is its own `Device` file (identity = that conversation's chat-leaf key). | Spike (a): a second sealed `Device` runs beside the main one; rule M2 (MLS sender = relay sender) stays intact if the inbox translates the relay sender to the bound chat-leaf key. |
| D2 | **`VaultInbox`** (new, in `vault.db`) owns the relay transport identity, the outer-seal HPKE key, the pairing bindings and the ciphertext queue. | Locked conversations stay closed. |
| D3 | **Outer seal required**: HPKE (RFC 9180) base mode, KEM X-Wing (the 0x004E KEM, already in the lockfile via `hpke-rs 0.7` / `x-wing 0.1.1`), KDF HKDF-SHA384, AEAD AES-256-GCM (the 0x004E suite's KDF/AEAD), `info = "oqulta/vault-outer/v1"`, `aad = 0x01 ‖ sender_inbox_pub ‖ recipient_inbox_pub`. | Spike (c): the relay parses group id, epoch and content type of every message. No new crypto dependency. |
| D4 | **`pair_v1` = today's 1:1 rule + Vault checks + single committer.** | `check_direct_commit` already accepts only a path-only self-update with no proposals. Sealed messages bypass the relay epoch gate, so concurrent commits must be impossible by construction. |
| D5 | **Envelope v2** with the hardware chain behind a callback; `k` and all public parameters bound into HKDF info and AEAD AAD. | Spike (b); host tests already pass (`envelope` module of the spike). |

## 2. Files and stores (per phone)

```
<app files>/vault/                      (excluded from OS backup, F12)
  vault.env          envelope v2 for vault_key (Vault passphrase)        — atomic write + fsync + rename
  vault.rec          OUTSIDE vault.db: recovery_pub, the envelope-v2 wrap of recovery_priv under the RK,
                     seal_v (HPKE seal of r_v) and the recovery wrap of vault_key under r_v + HW_rec_v
  vault.jrnl         Vault-level operation journal, no secrets (step ids, generations, alias ids), write + fsync +
                     rename; used for steps that re-key vault.db itself
  vault.db           SQLCipher(vault_key): settings, index, VaultInbox, bindings, queue, per-conversation journal,
                     per-conversation seals
  chats/<cid>/
    chat.env         envelope v2 for chat_key (conversation passphrase) + recovery wrap of chat_key (if recoverable)
    store.db         SQLCipher(chat_key): a securecore_store::Device (MLS state, chat-leaf key, messages, media keys, call log)
  intake/            iOS share-in files sealed to the intake public key
```
`cid` is a random 16-byte id, never the MLS group id (file names reveal nothing). `cipher_memory_security = ON` on every
store.

## 3. Envelope v2 (Rust)

Prototyped and host-tested in an earlier spike (not published).

```
a      = Argon2id(pw, salt16, m ≥ 65536 KiB, t ≥ 3, p = 1, out 32)
h_0    = a ;  h_i = HW(alias, h_{i-1} ‖ be32(i))   for i = 1..k
bind   = "oqulta/vault-kek/v2" ‖ version ‖ lp(context) ‖ lp(salt) ‖ lp(alias_id) ‖ be32(m) ‖ be32(t) ‖ be32(p) ‖ be32(k)
KEK    = HKDF-SHA256(ikm = a ‖ h_k, info = bind)
wrap   = ChaCha20-Poly1305(KEK, nonce12, pt = key32, aad = bind)
```
- `context` = `"vault"` or `"chat:" ‖ cid` or `"rk"` / `"rec:" ‖ cid` (recovery paths, §6).
- **One error** for every unwrap failure (`UnwrapFailed`): wrong passphrase, wrong hardware, tampered field. A
  **missing hardware alias** is reported separately as `AliasMissing` (the app shows Blocked: a rollback or a deleted
  path, never "wrong passphrase").
- **Hard caps checked before any work**: `65_536 ≤ m ≤ 262_144` KiB, `3 ≤ t ≤ 10`, `p = 1`, the per-level
  `k` floor (below) `≤ k ≤` the per-level ceiling (StrongBox 256, TEE 2,048, Secure Enclave 2,048; absolute bound
  4,096), `version ∈ {2}`; anything else → `Malformed` without deriving (no panic, OOM or hang on a tampered envelope; the
  spike's `expect` calls do not ship). Argon2's working memory is reserved with `try_reserve_exact` and zeroized on
  every exit. Honest limit: with Android/Linux overcommit the
  reservation rarely fails, so a real memory shortage still ends in the OS out-of-memory killer; the `m` cap is the
  actual control. `k` ceilings per level may only be raised in later versions.
- **Security level bound**: the envelope records the hardware key's security level
  (`strongbox | tee | secure_enclave`) inside `bind`. A rotation that cannot get the same level (e.g. StrongBox
  unavailable → TEE) recalibrates `k` for the new level and only ever raises it; a level downgrade never keeps the old,
  smaller `k`.
- `HW` is **not** a UniFFI callback: Android uses a hand-written JNI shim, iOS a C-ABI pair, both
  described in the hardware-chain bullet below. Android: Keystore HMAC-SHA256 (StrongBox preferred). iOS: Secure Enclave P-256
  ECDH on `P_i = H2C(h_{i-1} ‖ i)` (RFC 9380 `P256_XMD:SHA-256_SSWU_RO_`, DST `"oqulta/vault-se-h2c/v1"`), then
  `h_i = HKDF(shared_x, "oqulta/vault-se-h/v1")` computed **in Rust** from the shared secret bytes. H2C runs in Rust
  (`p256 0.13.2` `hash2curve`).
- **Calibration** (`calibrate(hw, target_ms, runs) -> k`): three runs of ≥ 4 concurrent chains for ~2 s each;
  `k = max(level_floor, ceil(target × max(saturated_ops over the runs)))`. Per-level floors: TEE 60, StrongBox 8,
  Secure Enclave 60. Recalibration may only raise `k`. (Spike measurements: low-end Android ≈ 73, mid-range Android ≈ 70, Pixel TEE ≈ 145 / StrongBox ≈ 12,
  iPhone 13 ≈ 85; older iPhones not yet measured.)
- **Hardware-chain outputs never sit in managed memory**. Any leaked `h_j` lets an attacker test
  passphrases at Argon2id speed off the phone, so:
  - **Inputs matter as much as outputs**: the step-1 input (`a ‖ 1` on Android, `P_1 = H2C(a ‖ 1)` on iOS)
    is a pure function of the passphrase; a copy recovered from memory allows off-phone guessing at Argon2id speed.
  - Android: a small hand-written JNI shim passes **Rust-owned direct `ByteBuffer`s** for input and output. Kotlin feeds
    the input with `Mac.update(ByteBuffer)` (never from a `byte[]`) and writes the result with
    `Mac.doFinal(out, 0)` into a `byte[]` that is immediately copied into the direct output buffer and
    `Arrays.fill`-zeroed in `finally`. Residual: Keystore/Conscrypt internal copies, the `keystore2` daemon and Binder
    transaction buffers (the platform-buffer residual below).
  - iOS: Rust hands Swift the point `P_i` through a C-ABI pointer; Swift must build
    `P256.KeyAgreement.PublicKey(x963Representation:)` from it, which copies `P_i` into a `Data` (unavoidable with
    CryptoKit; zeroed after use where the API allows); the shared secret goes back via `SharedSecret.withUnsafeBytes`
    straight into the Rust HKDF, never into a `Data`. Residual: the `P_i` copy and CryptoKit internals (the platform-buffer residual below).
  - Every `h_i`, every Android step input and every `P_i` (not only `a`, `h_k`, KEKs) is recorded in the heap-dump
    heap-dump test vectors.
  - The HKDF-SHA256 intermediate key (PRK) of the KEK derivation and of `se_finish` lives in the `hkdf` crate's HMAC
    state, which cannot be zeroized from outside; it is the platform-buffer residual below and its bytes are in the heap-dump test
    vectors.
  - argon2 0.5.3 keeps passphrase-derived 1 KiB blocks in stack buffers (`fill_blocks` initialisation and the
    compression temporaries) that are not wiped; a recovered block allows guessing at BLAKE2b speed without memory
    hardness. Platform-buffer residual, in the heap-dump test vectors; an implementation may run `argon()` on a short-lived thread with a
    small stack to shorten the exposure.
  - **Platform-buffer residual, proposed disclosure:** "During an unlock, values from each hardware step pass briefly through Android's or iOS's own
    crypto services (including the system key-store process), which may keep copies oQulta cannot erase. Someone who
    recovers one of them from the phone's memory could try passphrases faster than the phone allows."
- **Rotation at unlock**: new alias → re-wrap → atomic envelope write naming both generations → delete
  old alias; resumable on start. May run after the conversation opens, journaled.
- **Reuse check**: `trial_unwrap(env, pw) -> bool` derives and immediately zeroizes; it never returns,
  caches or rotates the other key. Run on every passphrase set/change in every profile.
- **Recovery and journal encodings**: every aad and journal record uses fixed-width fields
  (`cid` 16 B, `envelope_version` u8, `recovery_key_id` 16 B, `generation` u64 BE). Journal steps are idempotent and
  each step is re-decided from what is on disk (alias exists? file present? generation in envelope?), never from an
  in-memory flag; steps that span `vault.db` and a chat folder are ordered so that a crash leaves either the old or the
  new state openable.

## 4. VaultInbox

State in `vault.db`:
- `inbox_identity` — Ed25519 relay transport key (same `DeviceIdentity` type, used ONLY for relay auth);
- `outer_kem` — X-Wing key pair for the outer seal (public part travels in the binding);
- `bindings(cid UNIQUE, binding_hash UNIQUE, group_id UNIQUE NULL, own_kp_ref, peer_inbox_pub, peer_outer_pub,
  peer_chat_leaf_pub, own_chat_leaf_pub, policy, state ∈ {awaiting_welcome, active, blocked, ended})`;
- `queue(seq, cid, relay_envelope_id, relay_sender, items BLOB /* all items of one envelope, in order */, received_at)`;
- `journal(...)` for multi-step operations (§6, §7).
- Optional: store `HMAC(vault_key, group_id)` instead of the raw id; decided in implementation,
  either is acceptable under the product privacy rules.

API (Rust, exported through UniFFI as `SecureCoreVaultInbox`):
```rust
fn public_key(&self) -> Vec<u8>;                       // relay identity
fn sign_relay_challenge(&self, nonce: &[u8]) -> Result<Vec<u8>>;
fn seal(&self, cid: &CidRef, inner_wire: &[u8]) -> Result<Vec<u8>>;          // → bytes for wire kind "s"
fn accept_delivery(&self, envelope_id: &str, relay_sender: &[u8], sealed: &[u8]) -> Delivery;
fn queued_for(&self, cid: &CidRef) -> Result<Vec<QueuedItem>>;               // still MLS ciphertext
fn queued_done(&self, seqs: &[i64]) -> Result<()>;
```
`accept_delivery`:
1. open the outer seal with `outer_kem`, `info = "oqulta/vault-outer/v1"`, `aad = 0x01 ‖ relay_sender ‖
   own_inbox_pub` (version byte first); failure → Rejected (ack);
2. parse the inner wire: `m` = one PrivateMessage, `w` = `[Welcome, PrivateMessage]`; anything else → Rejected;
3. **route**:
   - `m`: take the group id from the PrivateMessage header (`message_group_id`); require an **active** binding with
     that group id **and** `peer_inbox_pub == relay_sender`;
   - `w`: the Welcome has no group id for the invitee, so match on **(relay_sender, the Welcome's `new_member`
     KeyPackage ref)** against a binding in state `awaiting_welcome` whose `own_kp_ref` is that ref (the invitee sent
     that one KeyPackage in-band for this conversation only). The second item must be a PrivateMessage; its group id is
     checked after the join (step 5);
   - a `blocked` or `ended` binding refuses everything (Rejected, ack); no match → Rejected (ack);
4. store `(cid, items, relay_sender)` as **one** queue row in one transaction → Processed (ack). Storage error → Held
   (no ack).
5. **Join (on that conversation's unlock):** the conversation `Device` processes the whole row as one `items` slice
   (`process_envelope`, so the Welcome and its first message commit together). After the join the core checks that the
   group's `0xF0B2` `binding_hash` equals the binding row's hash and that every item of the row belongs to the joined
   group, and the inbox records the group id (unique) and moves the binding to `active`. Because this spans two stores,
   it is journaled: `group_id` is written to `vault.db` only after the conversation store committed the join, and a
   restart re-derives it from the conversation store.
6. `queued_done(seqs)` only for rows whose processing ended Processed or Rejected, never Held.

**As built:**
- The inner plaintext is a strict binary list `version ‖ kind ('m'|'w') ‖ count ‖ (be32 len ‖ item)*`, not wireV3 JSON
  (no JSON parser on this path; fuzzed by `vault_inbox_accept`).
- Accepting a Welcome records the group id of its first PrivateMessage as the binding's unique `pending_group_id`;
  `m` items for that group queue behind the Welcome while the conversation is still locked, and an `m` item from an
  awaited peer before any Welcome is `Held` (the relay keeps it). Exactly one Welcome per binding (one secret only);
  a copy for the same group is deduplicated, any other refused. `record_join` accepts only the pending group and is
  idempotent; `pending_join` drives the restart path. `Ended` is terminal and purges the queue. Queue cap per
  conversation 2,000 rows (beyond it: Held); envelope id ≤ 128 bytes.

On conversation unlock the app opens that conversation's `Device` and makes **one** call per queue row, in order:
`device.process_envelope(envelope_id, row.items, Some(peer_chat_leaf_pub))` with all of that row's items —
M2 and every existing check (held messages, wedge detection, savepoints) apply unchanged. Then `queued_done`.
**Before the join commits**: the `binding_hash` check and the duplicate-`group_id` check run inside the
envelope's savepoint in the conversation `Device`, so a mismatch rolls the join back. A `group_id` already used by
another binding (a cross-store collision) blocks this binding and erases this conversation's `Device` (aliases, then
files). **Leaf 1 after an unlock** processes its whole queue before it sends anything.

Sending: `device.encrypt(...)` (or the Welcome path) → inner wire bytes → `inbox.seal(cid, inner)` → relay `send` with
`{"v":3,"k":"s","b":[sealed]}` to `peer_inbox_pub`. `seal` refuses a `blocked`/`ended` binding.

**Client sealing contract** (relay limit `@max_sealed_item`): inner wire item ≤ 49_134 bytes; sealed = `0x01 ‖ enc
(1_120) ‖ HPKE ciphertext (padded + 16)` ≤ 50_484 bytes. **Padding**: the HPKE plaintext is
`be32(len(inner)) ‖ inner ‖ zeros` up to the next bucket of **4 KiB, 16 KiB or 48 KiB** (49,152 bytes; inner ≤ 49,134
bytes, so the largest sealed item is 1 + 1,120 + 49,152 + 16 = 50,289 bytes ≤ 50,484). The receiver rejects a length
that overflows the bucket or a non-zero pad byte. Short messages, acks, call signals and commits then all look like
4 KiB; pairing (Welcome, ~16 KiB) is seen once per pair; long texts and media references fall in 16/48 KiB.
**Proposed disclosure wording:** "… which Vault inboxes exchange messages, when, and roughly how large (in a few fixed sizes)."
**Storage note**: a sealed 4 KiB envelope is ≈ 5.2 KB on the relay (base64 + row overhead), so
the plan's 1–3 KB per envelope becomes ≈ 5.2 KB: 10,000 users × 200 undelivered ≈ 10 GB at worst, still within the
relay disk. KAT vector for the seal at a fixed ephemeral key in the test suite.

**Outer-key lifetime**: the outer key is static per Vault in v1. **Proposed disclosure:** "If your phone's
Vault keys are ever compromised, someone who also kept oQulta's server logs could learn which past Vault messages
belonged to the same conversation." Rotation (a signed new outer key sent inside each conversation, the old one kept
until the queue drains) is Later.

**Vault media**: attachments use `/blob/v2` with the blob token obtained on the **inbox** socket (the relay
key that uploads is the inbox key); the per-file keys live only in that conversation's `store.db`; transfers run only
while the conversation is unlocked (F13), resume state only in `store.db`.

**Errors across the FFI**: Vault functions return fixed error codes only (`UnwrapFailed`,
`Blocked(AliasMissing)`, `Rejected(<code>)`, `Held`, …); no group id, `cid`, key or size in any error string.

## 5. `pair_v1` policy (core)

New GroupContext extension **`VAULT_EXTENSION_TYPE = 0xF0B2`** = `{ policy_version: u16 = 1, binding_hash: [u8; 32] }`
, set at group creation, immutable.

Rules (in addition to everything `create_group_with_peer` / `join_checked` / `check_direct_commit` do today):
1. Creation: exactly the two chat-leaf keys named in the binding; the Vault extension present; **no** `0xF0B1`; the
   required-capabilities list contains `0xF0B2` (below).
2. Welcome acceptance only on a Vault conversation `Device` (opened with `DeviceRole::Vault`), only if the Vault
   extension is present with a supported version, the leaves match the binding, and `0xF0B1` is absent. A main-domain
   `Device` refuses any group carrying `0xF0B2`; a Vault `Device` refuses any group without it.
3. Commits: today's direct rule (no other proposals, path-only, self-bound leaf, Vault leaf shape) **plus single
   committer**: only the creator (leaf 0) commits. (The group-chat C-prime code does not fit.) Leaf 1 keeps
   **one** outstanding Update proposal (by reference) at a time, valid until leaf 0's next commit, **no timers**; leaf 0
   commits it at its next commit; the updated leaf keeps leaf 1's identity key and the Vault leaf shape. The group-chat
   member-commit fallback is **disabled** for Vault groups (it would reintroduce concurrent commits). GroupContextExtensions,
   Add, any Remove (of either member, as a proposal or inside a commit), ExternalInit, PSK, ReInit: refused.
   **Epoch safety without the relay gate**: leaf 0 commits only after it has drained
   its queue for this conversation **and** has received a message from leaf 1 in the current epoch; leaf 1 sends an
   automatic, content-free `epoch_ack` application message after merging each commit. So leaf 1 is never more than one
   epoch behind on anything leaf 0 sends, and nothing is lost to `MAX_PAST_EPOCHS`. Test: one side locked for many
   epochs' worth of traffic loses nothing. **Any** authenticated message from leaf 1 in the current epoch
   (text, its Update proposal, a call signal) counts as the ack; a standalone `epoch_ack` is sent only if leaf 1 has
   nothing else to send, after a random delay (30 s–5 min, while the conversation is open; otherwise at its next
   unlock), so an immediate ack does not mark commits for the relay. Honest status: while leaf 1 stays locked, leaf 0
   cannot rotate; the app shows "security update waiting" for that conversation instead of implying post-compromise
   security that has not happened yet.
   **Profile coupling**: Vault groups use their **own** group config and their commit check is keyed on
   the Vault policy version (`0xF0B2` `policy_version`), not on the main profile's parameter-set code. A future main
   profile bump therefore does not stop Vault rotations; test: a Vault group created under the current main profile
   still rotates after the main profile code changes.
4. Ending the pair: a Vault-level "pair ended" application message, then local delete on both sides (the fallback
   path); no MLS Remove in v1. Keeps the commit set minimal. **No self-Remove**: the product plan was
   updated to match. The leaving device sets the
   binding to Ended and keeps that record after the local delete, so later items from the peer are rejected on arrival.
5. GroupInfo is never exported (no `export_group_info` call path for Vault devices; test).
6. During a Vault call both sides suppress commits; a commit that arrives anyway ends the call.

**Capability / profile**: **no global profile bump.** Main devices stay on profile 0.3.3 / `0xF0A4`
unchanged (no new parameter-set code, no change to the frozen descriptor or to `KNOWN_LEAF_EXTENSION_TYPES` for main
devices, so 0.3.3 interop is untouched). Vault conversation devices add a **Vault leaf profile** on top: their
KeyPackages and leaves list `0xF0B2` in capabilities, the Vault group's `required_capabilities` includes `0xF0B2`, and the
Vault leaf-shape check (used only by Vault devices) accepts `0xF0B2`. The Vault profile gets its own frozen descriptor
(`oqulta-vault-pair/1`) and hash test. Main devices never accept a group requiring `0xF0B2` (rule 2), so they need no
change. The code table in `group.rs` gets the `0xF0B2` row. Re-pin follows the normal release-candidate process.

## 6. Recovery

Decision (27 Oct 2026): the recovery requirements win over steps 3–4; old paths revoked at option (b)

- New Recovery Kit option (a): stage every recoverable conversation and the Vault seal in journaled batches;
  completion requires deleting the old `HW_rk`, `HW_rec_v`, and every old `HW_rec_c`.
- Option (b), including a compromised old kit (decided 28 Oct 2026): runs only while the Vault is
  unlocked. Before revoking, the list call returns conversations recoverable today but not yet re-enrolled under the
  new kit: typed opaque cids in a success result only (no strings; errors carry no cid, §4), plus an opaque list token
  = hash of the sorted cid set + recovery journal generation. The app shows the list and asks for explicit confirmation.
  The confirm call takes the token and re-checks it under the journal lock; mismatch → `ListChanged`, no revocation,
  app re-shows the list. Under the same lock, persist the confirmed set in the recovery journal before any revocation.
  Once confirmed and the new kit and Vault path are durable, revoke the old paths immediately; after a crash, resume
  revocation from the journal without asking again. Conversations created after the new kit is durable enrol only
  under the new kit. Declining confirmation discards the new kit and keeps the old paths live.
  `NotRecoverableUntilUnlock` is derived from disk state: no recovery wrap under the current kit. The app shows
  "Not recoverable until you unlock it once"; completed re-enrolment on the next passphrase unlock clears the status.
- Interrupted option (a) remains unfinished, with old paths live; continue by re-entering the old kit or explicitly
  finish without it using option (b). Never persist the entered kit. Core reports status enums only.
- Erase my Vault requires neither passphrase nor kit. Inventory aliases from nonsecret envelopes, staging records,
  journals and the durable alias ledger, revoke them before files, and resume after interruption.
  Gate (decided 28 Oct 2026; app-enforced, not a Vault credential): the app first asks for the OS
  device credential (system prompt accepting device PIN, pattern or password; biometric allowed, never biometric-only)
  and then a typed confirmation (RESET). RESET-only is allowed only when the OS reports no secure screen lock;
  never after prompt cancel, error or lockout. The app then warns that the Vault is not protected against someone
  holding the unlocked phone. Erase is reachable only from Vault Settings in
  the foreground: never from deep links, notifications, intents, share sheets, widgets or the lock screen. A forgotten
  Vault passphrase still never traps the user.

- `recovery_kp`: random X-Wing HPKE key pair; `recovery_priv` wrapped under `KEK_rk = envelope-v2(RK, context "rk",
  alias HW_rk)`. RK = 128-bit random, displayed as 12 words + checksum by Rust into a bitmap (no strings in Java/Swift).
- **Vault-level path**: a forgotten **Vault** passphrase must also be recoverable, so `recovery_pub`, the
  `recovery_priv` wrap, `seal_v = HPKE-Seal(recovery_pub, r_v, info "oqulta/vault-recovery-seal/v1", aad fixed-width)`
  and the recovery wrap of `vault_key` under envelope-v2(`r_v`, context `"rec:vault"`, alias `HW_rec_v`) live in
  **`vault.rec`, outside `vault.db`**. Kit + phone → `recovery_priv` → `r_v` → `vault_key` → open `vault.db` → the
  per-conversation seals. `vault.rec` is written atomically (write + fsync + rename) and excluded from OS backup. Vault-level operations that re-key `vault.db` keep their journal in `vault.jrnl` (no secrets) and decide
  every step from what is on disk; kill-at-each-step tests cover the Vault-level re-key. Turning Vault recovery off deletes `HW_rec_v` and re-keys `vault.db` (`sqlcipher_export`),
  exactly like a conversation. The recovery tests gain the Vault-level case (forgotten Vault passphrase, recovery off, kit
  rotation, rollback of `vault.rec`).
- Per recoverable conversation: `r_c` random 32 B; `seal_c = HPKE-Seal(recovery_pub, r_c, info "oqulta/vault-recovery-seal/v1",
  aad = cid ‖ envelope_version ‖ recovery_key_id ‖ generation)` stored in `vault.db`; recovery wrap of `chat_key` under
  envelope-v2(`r_c`, context `"rec:" ‖ cid`, alias `HW_rec_c`) stored in `chat.env`.
- Operations, each a journaled crash-safe sequence: turn recovery on/off (off = re-prompt, new `chat_key`,
  `sqlcipher_export` re-key, atomic swap, delete `HW_c`/`HW_rec_c`/`seal_c`, secure-delete old file), use recovery
  (re-key + new aliases), new kit (batched re-enrolment), erase (delete aliases first).
- Status is reported only after the journal step that deletes aliases/seals is persisted.
- Using or rotating the kit first locks every other open conversation.
- **Recovery Kit encoding** (decided 27 Oct 2026): 12 words = 11 data words + 1 checksum word from a curated
  4,096-word common-English list (MIT, to be pinned by sha256 + KAT; 4–8 letters, unique 4-letter prefixes,
  no homophones, no offensive words, **no word from the BIP-39 English list** so a kit is never mistaken for a crypto
  wallet seed phrase). 11 × 12 = 132 data bits ≥ the 128-bit RK (values ≥ 2^128 refused). English in every locale for
  2.1; translated lists are a later question.
- **`recovery_key_id`** (16 B, identifies the recovery key pair in every seal aad and journal record; not secret):
  `recovery_key_id = SHA-256("oqulta/vault-recovery-key-id/v1" ‖ 0x00 ‖ len16(recovery_pub) ‖ recovery_pub)[0..16]`,
  where `recovery_pub` is the X-Wing public key in the exact byte encoding the HPKE seal uses (as the outer-seal code
  publishes it) and `len16` is its length as u16 big-endian. A new kit means a new key pair and therefore a new id.
  Pinned by a KAT (fixed public key → fixed id). Added 27 Oct 2026 (the derivation was found undefined during
  implementation).

## 7. Call accept binding

Application objects inside the conversation's MLS group: `call_request { request_nonce[32], expires_at, kind }`,
`call_accept { request_nonce, accept_nonce[32], kind }` and `call_confirm { request_nonce, accept_nonce }`.
The caller's core keeps the open request in memory only; `accept_call_request(accept)` returns `Ok` exactly once per
nonce, before expiry and with the same `kind`, else `Refused` (replay, other nonce, other kind, late). The caller then
sends `call_confirm`; the callee's core accepts a confirm only for its own outstanding accept. **The caller starts
ICE/TURN after its `Ok`, the callee only after a valid confirm**. A sealed invite is delivered as an
ordinary message (relay behaviour), so the client drops any `call_request` whose `expires_at` has passed by its own clock (no
late ring). Locked-call hang-up/mute go over the WebRTC DTLS
data channel (rev 6.3); the core is not involved after accept.

## 8. Zeroization and memory

`Zeroizing` for every secret buffer (`a`, `h_i`, KEKs, `vault_key`, `chat_key`s, `r_c`, `recovery_priv`, RK);
`Drop` of `VaultInbox` / Vault `Device` zeroizes key material it holds. **Correction:** the hardware-step
inputs/outputs do cross into Kotlin/Swift; v0.2 routes them through a Rust-owned direct buffer (Android) and a C-ABI
call with no `Data` copy (iOS), §3; the residual is the platform-buffer one in §3. A test-only feature `vault-heapdump-vectors` records test-vector secrets for the heap-dump tests and must be
compiled out of release builds, like `lab-api`.

## 9. Tests, KATs, fuzzing (planned, in the core)

| Area | Tests |
|---|---|
| Envelope v2 | KAT vectors (fixed salt/params/k with the software HW stand-ins `SoftHmac`/`SoftSe`); single-error property; field binding (k, m, t, p, alias, context, version); no-oracle; SE step not from `PK_SE` (§2.4 test 5); RFC 9380 J.1.1 vectors + our DST vector; rotation kill-at-each-step (`fault-injection`) |
| Outer seal | KAT with RFC 9180-style fixed ephemeral (test-only deterministic RNG); wrong aad (swapped sender, missing `0x01`) fails; truncated/expanded ciphertext fails; padding: non-zero pad and overflowing length refused; size = 1 + 1,120 + bucket (4/16/48 KiB) + 16 |
| VaultInbox | binding mismatch (right group, wrong relay sender) rejected; unknown group rejected; queue order kept; storage failure → Held; locked conversation never opened |
| pair_v1 | adversarial: Add, Remove (self or other, proposal or in a commit), GCE, ExternalInit, PSK, ReInit, commit by leaf 1, Welcome with `0xF0B1`, Welcome to a main device, non-Vault group to a Vault device, leaf ≠ binding |
| Recovery | recovery cases at core level, rollback with `fault-injection` at every journal step |
| Call binding | replay / other nonce / expired accept refused |
| Fuzz targets | `vault_outer_open` (arbitrary sealed bytes), `vault_envelope_parse`, `vault_binding_parse`, `vault_inbox_accept` (arbitrary relay sender + bytes) — added to the campaign list |
| Profile | main profile 0.3.3 descriptor hash unchanged; Vault leaf profile `oqulta-vault-pair/1` frozen hash; main device refuses a group requiring 0xF0B2; normal chats between new and old builds unaffected |
| Welcome via inbox (H1) | `w` routed by (relay sender, KeyPackage ref); wrong ref / wrong sender / second item from another group / binding_hash mismatch / duplicate group id refused; crash between the two stores during join recovers |
| Epoch lag (M4) | one side locked across many leaf-0 commits loses no message; leaf 0 never commits without leaf 1's epoch_ack |
| Recovery (H2) | forgotten Vault passphrase recovered with the kit; `vault.rec` rollback; Vault-level recovery off re-keys `vault.db` |
| Recovery option (b) | option (b) requires unlocked Vault; list success returns typed opaque cids + token (sorted cid set hash + journal generation), errors carry no cid; stale token → `ListChanged`, re-show list, no revocation; confirmation journals the set under lock before revoking; decline discards new kit, old paths live; kill points after journal write and mid-revocation resume without asking again; new conversations after kit durability enrol only under new kit; disk-derived `NotRecoverableUntilUnlock` clears after completed passphrase-unlock re-enrolment, including after restart |
| Erase gate (app-level) | Erase needs a system prompt accepting device credential (never biometric-only) plus typed RESET; RESET-only + warning only when OS reports no secure screen lock; prompt cancel, error or lockout never permits RESET-only; instrumented test that no deep link, notification action, intent or share target reaches Erase |
| Envelope caps | oversized m/t/k, unknown version, missing alias → defined errors, no panic, bounded time |
| Fuzz additions | Vault `Device` inner-MLS target, recovery file + journal parsers, journal property test (random crash points), recovery seal KAT |
| Release check | the `vault-heapdump-vectors` feature absent from release artifacts (symbol scan), like `lab-api` |

## 10. Licences

No new crates for crypto: `argon2` (RustCrypto, MIT/Apache-2.0) is the one addition; `p256` (MIT/Apache-2.0), `hkdf`,
`chacha20poly1305`, `hpke-rs` (MPL-2.0, already allowed with notices), `x-wing` are already in the lockfile. cargo-deny
config unchanged except the `argon2` entry.

## 11. Settled design questions

1. Leaf-1 rotation keeps the simple one-outstanding-Update form plus the epoch ack; there is no deterministic
   tie-break.
2. The recipient inbox key stays in the outer-seal aad, with a version byte.
3. The `cid`-to-`group_id` mapping is acceptable under the product privacy rules; `HMAC(vault_key, group_id)` is optional.
4. The 48 KiB top padding bucket is kept; the bottom bucket is 4 KiB. Leaf 0's post-compromise security waits for
   leaf 1's next unlock, and the epoch ack prevents message loss in the meantime.
