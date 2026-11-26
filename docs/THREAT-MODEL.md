# oQultus core threat model (core 0.3.0-rc.9, profile `oqulta-mls-profile/0.3.3`)

This document describes what the code in this repository protects and what it does not. It covers the shipped
crates only: `securecore-core`, `securecore-store` and `securecore-ffi` (and `securecore-testkit` for tests).
`oqulta-secure-core`, `oqulta-dr-lab1` and `securecore-vault` are not in the `securecore-ffi` dependency graph
and are not covered (see their READMEs).

Every claim below points at code or at a document in `docs/security/`. Claims marked **[unverified here]**
depend on code outside this repository (the apps, the relay, the AI gateway) and cannot be checked from this tree.

Security testing includes automated analysis and AI-assisted code review. oQultus has not undergone an independent external security audit.

The OpenMLS library itself had a third-party audit of an earlier revision; that audit does not cover the crypto
provider, the storage layer, the post-quantum ciphersuites or this integration
([openmls-selection.md](security/openmls-selection.md) §3).

## 1. What the core is

A Rust library, called by the Android and iOS apps over UniFFI, that:
- runs MLS 1.0 (RFC 9420) through `openmls =0.9.2` with the RustCrypto provider (`openmls_rust_crypto =0.6.0`);
- uses exactly one ciphersuite, **0x004E** `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519` (X-Wing hybrid KEM,
  AES-256-GCM, SHA-384, Ed25519). No other suite is offered or accepted and there is no classical fallback: a
  provider without the suite fails at start-up (`profile.rs`, `check_provider`);
- applies the profile's acceptance rules ([profile 0.3](security/securecore-mls-profile-0.3.md), which extends
  [profile 0.2](security/securecore-mls-profile-0.2.md)) for 1:1 chats and groups of up to 50 members
  ([groups design](security/securecore-groups-design.md));
- stores MLS state, held items and the inbox in SQLite, optionally sealed with SQLCipher (`securecore-store`);
- encrypts attachment files in the `OQA1` format ([attachments design](security/securecore-attachments-design.md),
  `attachment.rs`);
- computes identity verification values: fingerprint, safety number, epoch authenticator (`verify.rs`);
- signs relay and AI-gateway authentication challenges under separate domain labels (`lib.rs`).

The core does no networking. The relay, push, calls (TURN), the AI gateway and the user interface are outside it.

## 2. Assets

| asset | where it lives |
|---|---|
| Message content (plaintext) | only in the app process and in the core's inbox until the app confirms it (`inbox_done`) |
| MLS group secrets, epoch secrets, HPKE private keys | the store (SQLite / SQLCipher), via `openmls_sqlite_storage` |
| Device signature key (Ed25519) | the store; it is the MLS credential and the relay identity (self-bound `BasicCredential`) |
| Attachment file keys | generated fresh per file, carried only inside an MLS application message |
| Store sealing key (32 random bytes) | held by the app, wrapped by Android Keystore / iOS Keychain **[unverified here]**; passed to `Device::open_sealed`, then zeroized in the core |
| Group membership and admin list | MLS group context (admin list as a group-context extension, capability 0xF0A1) |

Across the FFI cross opaque byte strings (MLS messages, group ids, public keys, decrypted content) and one device
handle. No long-term private key (device signature key, HPKE or epoch secrets) is exported to the app. Two kinds of
secret key do cross the boundary:
- **inbound**: the 32-byte store sealing key, passed by the app to `open_sealed` and zeroized in the core after use;
- **both directions**: per-attachment file keys. Sealing an attachment returns its file key to the app
  (`SealedAttachment.file_key`), and opening one takes the file key from the app. The app puts the key only into
  the MLS message that carries the attachment descriptor (`securecore-ffi/src/lib.rs`, `attachment.rs`).

## 3. Adversaries

### 3.1 Malicious or compromised relay / server

The relay stores and forwards ciphertext and orders Commits (two-phase own Commits are merged only after the
relay's epoch gate accepts them). Against it the core gives:
- **Confidentiality and integrity of content.** Every application message and handshake is an MLS
  `PrivateMessage`; incoming `PublicMessage`s are refused. Content is padded to a multiple of 256 bytes.
- **Sender authentication.** Messages are accepted only from current members; when the relay reports a sender
  key, an item whose MLS-authenticated sender differs is rejected and rolled back (relay-sender binding, M2).
- **No server-driven membership.** External joins, GroupInfo publication, PSK, ReInit and ExternalInit are
  refused. Adds and removes are accepted only from effective admins (`group.rs`, `tests/group_policy.rs`).
- **Bounded resource use** from hostile input: per-message (128 KiB) and per-Welcome (192 KiB) size limits,
  leaf size limits, held-item caps, out-of-order and forward-distance limits (profile 0.3).

What a malicious relay **can** still do ([groups design](security/securecore-groups-design.md), "What a
malicious relay can do"):
- drop, delay, reorder or withhold any message, Welcome or Commit (denial of service);
- withhold a removal Commit from a member so that member keeps writing at the old epoch, readable by the removed
  member; nobody detects this;
- fork a group by accepting two Commits for one epoch (visible as undecryptable messages, a wedged group and
  different epoch authenticators);
- wedge a group, or falsely attribute a wedge to an innocent member (`GroupDetails.wedged_authenticated` is true
  only when the attribution rests on a verified MLS signature);
- delay a member's key rotation; the member falls back to its own rotation after 48 h.

It cannot read or forge messages, or make the core attribute a message to a member who did not send it. A removed
member cannot decrypt messages encrypted by senders whose devices **have applied** the removal Commit, provided the
senders' and remaining members' devices are uncompromised and their keys were verified (3.6). It **can** keep a
removed member able to read new messages from senders it has not yet given the removal Commit to (the
withheld-Commit case above); the core cannot detect this.

### 3.2 Network attacker

Sees whatever the transport leaks; the core adds MLS confidentiality and integrity on top of the transport.
Replayed or injected MLS messages fail MLS processing or the profile's epoch rules. Relay and gateway
authentication sign a 32-byte nonce under distinct labels (`"oqulta-ds-auth-v1\0"` and the gateway label bound to
one gateway host), so a signature for one cannot be replayed as the other or parsed as MLS `SignContent`.
Transport security (TLS, certificate handling) is the app's job **[unverified here]**.

### 3.3 Post-quantum "harvest now, decrypt later"

Suite 0x004E uses the X-Wing hybrid KEM (ML-KEM-768 + X25519) for the HPKE operations that carry group secrets
(Welcomes and path secrets in Commits), and AES-256-GCM with SHA-384 for message encryption and key derivation. The
intent is quantum-resistant confidentiality of recorded traffic: an attacker who records ciphertext today and later
has a quantum computer should still not read it. That holds only under these conditions:
- at least one X-Wing component (ML-KEM-768 or X25519) remains secure, and the X-Wing combiner, AES-256-GCM and
  SHA-384 meet their security assumptions;
- the implementations are correct (the post-quantum code paths in OpenMLS, `hpke-rs`, `x-wing` and `ml-kem` are
  pre-1.0 and not covered by any published audit, see [openmls-selection.md](security/openmls-selection.md));
- no endpoint, private key or stored state that covers the recorded epochs is compromised (3.4).

It is not full post-quantum security. Limits:
- **Authentication is classical** (Ed25519). A future quantum attacker could forge signatures in a live session;
  that does not decrypt recorded traffic.
- The suite comes from an IETF **draft** (draft-ietf-mls-pq-ciphersuites) with a provisional code point;
  migration to the final code point (ReInit) is not in profile 0.3.
- The safety number and fingerprint use SHA-256 over public keys (`verify.rs`); they do not depend on the KEM.

### 3.4 Compromised device

- **Device at rest, attacker without the platform key.** With `Device::open_sealed`, the whole database file and
  its WAL are encrypted by SQLCipher 4.6.1 (page-level) under the 32-byte key; `at_rest_sealed()` reports it.
  The apps place the store in their no-backup directory **[unverified here]**. Whether the key is actually non-exportable depends on the
  app's Keystore/Keychain wrapping **[unverified here]**. `Device::open` (unsealed) exists for tests and lab
  builds only; a build that used it would store state in clear.
- **Database paths are the caller's responsibility.** The core does not confine paths: `open_sealed` / `open`
  open whatever path the native layer passes. The native caller must pass only app-controlled paths in the app's
  private store, and keep the sibling `-wal` / `-shm` files there too. No route leads from network input to a
  path, and the core has no database import or restore.
- **Bundled SQLite.** The store is built on SQLCipher 4.6.1 / SQLite 3.46.1 (`libsqlite3-sys` 0.35.0), which lacks
  later SQLite CVE fixes (RUSTSEC tracks one of them, RUSTSEC-2026-0459; see `deny.toml`). None is reachable in
  how the core uses SQLite: there is no attacker-supplied SQL or schema (dynamic SQL uses fixed identifiers,
  values are bound parameters); no ATTACH, `load_extension`, authorizer, session/changeset, zipfile or database
  import; FTS3/FTS5 and R-Tree are compiled into the amalgamation but unused. The remaining CVEs need an
  attacker-written database (or `-wal`) that the store accepts, and under `open_sealed` every page is encrypted
  and HMAC-checked with the at-rest key, so that also needs the key. The store moves to the fixed bundle once the
  OpenMLS storage provider accepts `rusqlite` 0.42 or later.
- **Live compromise of the app process or OS.** Not protected: an attacker who runs code on the unlocked device
  reads plaintext, keys and the inbox like the app does. This is out of scope for any messaging core.
- **Recovery after a past compromise (PCS).** Each device rotates its own leaf after 7 days (plus 0–24 h
  per-device, per-group jitter) or 1000 messages; in groups via Update proposals (`pcs.rs`). This heals HPKE and
  encryption secrets once the attacker loses access. It does **not** heal a stolen Ed25519 signature key: the
  credential is the identity, so a stolen signature key lets the attacker impersonate the device until the user
  re-verifies a new key. In 1:1 chats rotation is off until the app enables it (`set_direct_rotation`).
- **Forward secrecy** follows MLS, with three limits on what a compromise of the device's stored state reveals:
  - **Retained epoch secrets.** `max_past_epochs` = 3 (`profile.rs`) is the number of past epochs whose message
    secrets OpenMLS keeps to tolerate reordering. It bounds the logical retention of message secrets only; it is
    not a bound on everything a compromise can reveal.
  - **Last-resort KeyPackage.** The device's last-resort KeyPackage (`new_last_resort_key_package`, store
    `lib.rs`) keeps its private init and encryption keys after a Welcome uses it, so that it stays usable when
    one-time KeyPackages run out. An attacker who obtains those keys can decrypt every recorded Welcome sent to
    that KeyPackage and so recover the joining epoch's secrets of those groups, however old. Creating a new
    last-resort KeyPackage (`new_last_resort_key_package_with_ref`) replaces nothing by itself. Once the app has
    published it and the relay confirmed the publish, the app calls `mark_last_resort_published` with its
    reference, in the order the relay confirmed the publishes: the latest confirmed one is the current one,
    whatever order they were created in (the store keeps the order of confirmations, not of timestamps, so equal
    or jumping clock times cannot reorder them), and every other confirmed one counts as replaced from that
    moment. One created but never confirmed never replaces anything and is never replaced by a confirmation (its
    publish may still be confirmed later); at most `MAX_UNCONFIRMED_LAST_RESORT_KEY_PACKAGES` = 3 are kept
    unconfirmed, and creating one more retires the oldest unconfirmed one at once (never a confirmed one), so the
    app should publish the same bytes again after a failed publish (`last_resort_key_package` /
    `pending_last_resort_key_packages` return them, also after a restart) instead of creating new ones. A late
    confirmation of a replaced one is refused. A replaced one becomes eligible for retirement `LAST_RESORT_GRACE_SECONDS` = 7 days after
    the confirmation and is deleted at the next sweep after that (open, any call that expires held items, or
    `sweep_last_resort_key_packages`): its private bundle through the OpenMLS storage API (`delete_key_package`,
    a real `DELETE`, checked afterwards), the invitations held for it, then its tracking row, all in one
    transaction, so a crash leaves nothing half done and the next sweep redoes it once. A retirement that runs by
    itself (on open and with other calls) and fails is rolled back, so the keys are kept and still due; the open or
    call still succeeds, the error is reported by `last_resort_retirement_error`, and the retirement is retried
    with the next call, sweep and open; the explicit `sweep_last_resort_key_packages` and
    `retire_superseded_last_resort_key_packages` return the error.
    `retire_superseded_last_resort_key_packages` deletes every replaced one at once, ignoring the grace period.
    Only replaced KeyPackages are ever retired: the current one, and newer ones not yet confirmed, are kept even
    past their 30-day lifetime, so a forward clock jump can never delete the one peers fetch. A time recorded in
    the future (the clock was set back since) is moved to now, so a backward jump only lengthens the grace
    period; a forward jump can shorten the grace of KeyPackages already replaced. On the first open of a store
    whose last-resort KeyPackages were created before this tracking (or whose tracking table has an earlier
    shape: it is recreated in one transaction), all of them are kept and count as confirmed, none as replaced,
    since any of them may be the one peers fetch; they are all replaced when a newer one is confirmed.
    All of this is in the FFI. What this still exposes: the **current** last-resort KeyPackage's keys for as long
    as it stays current (until a newer one is confirmed; rotating it before its lifetime ends is the app's job)
    plus the grace period; a **replaced** one's for at least 7 days after the confirmation, until the next
    sweep, so a store read in that window still decrypts Welcomes sent to it; **until the app calls
    `mark_last_resort_published`, nothing is retired at all**, so in an app that does not call it this gap is
    as open as without retirement; a Welcome that a peer sent to a replaced KeyPackage and that waits at the
    relay longer than the grace period can no longer be joined; whether the relay stops serving a replaced one is
    **[unverified here]**; a joined group's copy of the leaf encryption key stays in that group's state until the
    next update (PCS), independent of this. One-time KeyPackages are deleted when a Welcome consumes them
    (OpenMLS); the store writes one back only while the Welcome is refused or held, and a held invitation expires
    after 7 days.
  - **Storage remnants.** The store sets `PRAGMA secure_delete = ON`, so SQLite overwrites deleted content in
    the database pages with zeros. After every committed transaction whose retirement deleted keys, the store runs
    `PRAGMA wal_checkpoint(TRUNCATE)`, which copies the committed (zeroed) pages into the database file and
    truncates the `-wal` file, so the WAL no longer holds copies of the deleted keys while the store stays open.
    The duty is recorded in the store (a flag written in the retirement's own transaction with a fresh random
    token, and deleted only after a successful truncation and only while it still holds the token read before
    that truncation), so it survives a crash between the commit and the truncation, and a retirement another
    connection commits during a truncation keeps its own duty. It is best effort:
    while another connection holds a read transaction SQLite cannot truncate; after a crash, or while a reader
    blocks it, the flag stays and the store retries it after its next transaction and on the next open; until
    then the WAL can still hold them. This is not a guarantee of secure erasure: copies can also survive in pages freed
    before a store used this setting, and in filesystem journals, backups, snapshots or flash wear-levelling below
    SQLite. With `open_sealed` these remnants are encrypted under the sealing key, so they matter to an attacker
    who also has that key (or a live process).
  - Whatever plaintext the app itself kept is outside the core.

### 3.5 Malicious group member

A member reads what the group reads (by design). The profile limits what a non-admin can do: non-admin adds,
removes and group-context changes are refused; a removed member cannot inject into later epochs; substituted or
mismatched KeyPackages are refused (`tests/group_policy.rs`). A member can send a Commit that is invalid for some
or all others (a "wedge", RFC 9420 cannot prevent partial wedges); the core detects it, records it as a durable
group event and supports admin repair ([groups design](security/securecore-groups-design.md) §3.11).

### 3.6 Impersonation at first contact

There is no PKI: credentials are `BasicCredential`s bound to the device's Ed25519 key. A KeyPackage is accepted
only if its signature key equals the key the user asked for, and a Welcome only from a peer the app marked
expected. Whether the user is talking to the intended person therefore rests on comparing the fingerprint or
safety number out of band, or the epoch authenticator (`verify.rs`). A user who never compares is exposed to a
key substitution by whoever told the app the peer's key (for example the relay's directory).

## 4. Outside the core

- **Metadata.** The relay sees device keys (no names), group ids, rosters, epochs, the admin, who committed,
  recipient lists, sizes in 256-byte buckets, and timing. There is no sealed sender. For attachments the blob
  service and its storage provider see padded sizes (Padmé, about 12%), upload/download times and IP addresses
  ([attachments design](security/securecore-attachments-design.md) §10). The relay's own retention rules are
  described in the groups design **[unverified here]**: the relay code is not in this repository.
- **AI features.** The AI member is not an MLS member and has no leaf (`ai.rs`). When a group enables it, a human
  member's app sends content to an AI service, which is **not covered by end-to-end encryption**. The core only
  records the group's agreement on the gateway's reply-signing key (capability 0xF0B1) and signs gateway
  authentication; what the AI service does with content is outside the core.
- **Push, calls, TURN, user interface, backups.** Handled by the apps and services, not here. The apps are meant
  to exclude the store from backups **[unverified here]**.
- **Multi-device, invite links, groups over 50, sealed sender.** Not in profile 0.3.

## 5. Hardening present in the code

- `verify_guard.rs` (ProfileCrypto) refuses any signature scheme other than Ed25519 and any HPKE configuration
  other than X-Wing before OpenMLS verifies, so a crafted message cannot steer verification onto another
  algorithm.
- Each state-changing call is one `BEGIN IMMEDIATE` SQLite transaction; a rejected or held delivery leaves no MLS
  or message state change; envelope items are isolated by savepoints; a crash-loop guard rejects an item that
  interrupted processing three times.
- Errors fail closed with typed errors; there is no plaintext fallback and no silent re-key.
- Licence, ban and source policy is enforced by `cargo deny check licenses bans sources` (`deny.toml`) in CI;
  vendored OpenSSL is admitted only as SQLCipher's cipher provider and is never used by MLS
  (`scripts/openssl-scope-guard.sh`, also run in CI). RustSec advisories (`cargo deny check advisories`) are a CI
  gate, with the time-boxed exceptions recorded in `deny.toml` (README.md, "Supply-chain checks").

## 6. Known gaps (to review before any wider release)

1. No independent external audit of this integration (see the statement at the top).
2. Post-quantum suite is a draft with a provisional code point; authentication is classical; post-quantum
   confidentiality rests on the conditions in 3.3.
3. A malicious relay can silently withhold a removal Commit (3.1).
4. A stolen signature key is not healed by PCS (3.4).
5. The current last-resort KeyPackage's private keys are kept for as long as it stays current, and a replaced one's for at least 7 days after the app confirmed the newer one published (deleted at the next sweep after that); a store read in that time can decrypt Welcomes sent to them. Up to 3 unconfirmed ones are kept until confirmed or pushed out by newer ones. Nothing is retired until the app confirms a publish with `mark_last_resort_published` (in the order the relay confirmed them), and rotating the current one before its lifetime ends is up to the app; an expired current one is kept, and its lifetime end is not reported to the app. A retirement that keeps failing keeps the keys (reported by `last_resort_retirement_error`) (3.4).
6. No guaranteed secure erasure of deleted state: `secure_delete` zeroes deleted content in the database pages and the store truncates the WAL after each retirement (retried after a crash or a busy reader), but the WAL (until that retry succeeds), pages freed earlier and storage below SQLite can retain earlier key material (3.4).
7. Store sealing depends on app-side key wrapping not present in this repository.
8. Metadata exposure to the relay and storage provider (section 4).
