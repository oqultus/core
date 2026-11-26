# SecureCore MLS protocol profile `oqulta-mls-profile/0.3.x`

**Status:** profile for core 0.3.x (group chats), 25 Oct 2026, with the 0.3.1–0.3.3 amendments below. The
shipping core (0.3.0-rc.9) reports `oqulta-mls-profile/0.3.3`. It extends
[profile 0.2](securecore-mls-profile-0.2.md). Every 0.2 row is unchanged unless it is listed here.
Design and rationale: [securecore-groups-design.md](securecore-groups-design.md).
Source of truth: `crates/securecore-core/src/{profile.rs,group.rs,lib.rs}` and
`crates/securecore-store/src/lib.rs`.

No part of this profile is new cryptography. Group chats are RFC 9420 groups made by OpenMLS 0.9.2. The
only additions are application policy (which member may commit what) and Delivery Service ordering, both of
which RFC 9420 leaves to the application.

**0.3.1** changes only the group-chat parameters — 50 members, 128 KiB per
message, 192 KiB per Welcome, 12 adds per Commit — and makes them visible on the wire: private-use capability
**`0xF0A2`** ("0.3.1 parameter set") is in every leaf's capabilities and in every group chat's
`required_capabilities` (next to `0xF0A1`). A device from any build before 0.3.1 (tags rc3 and rc4 run 16 members /
64 KiB; untagged commits between rc4 and 0.3.1 already ran 50 members but without `0xF0A2`) cannot be added (its KeyPackage lacks `0xF0A2`) and cannot join a 0.3.1 group (OpenMLS refuses a Welcome whose
required capabilities it does not support); an admin cannot drop the requirement. Mismatched devices are therefore
refused at invite/join time instead of wedging a group. The label `oqulta-mls-profile/0.3` (rc3, rc4) never means
the 0.3.1 parameters. Groups created by a pre-0.3.1 build take no Commit from a 0.3.1 build (refused with "group
created by a build before profile 0.3.1: re-create it"); these lab groups are discarded and re-created.

**0.3.2** adds post-compromise security, which changes what a device
accepts: scheduled path-only self-updates (in a 1:1 the peer may commit only those), and option C' in group chats
(a member sends an Update proposal of its own leaf, only an effective admin commits Updates; see the Post-compromise
security row). It has its own parameter-set capability **`0xF0A3`**, which replaces `0xF0A2` in every leaf and in
every new group's `required_capabilities`: a core rc5 (0.3.1) device and a 0.3.2 device refuse each other with
DIFFERENT_PROFILE (KeyPackage at add / 1:1 start; Welcome direct and held), and a group made by a 0.3.1 build is
read-only on a 0.3.2 build, exactly as described below for 0.3.1 against older builds. `0xF0A2`'s pinned hash stays
frozen (rc5); `0xF0A3`'s is pinned in `PARAMETER_SETS` and may be re-pinned only until it is first tagged.

**Enforcement, for 1:1 conversations AND group chats** (the current code is `0xF0A3`
since 0.3.2; `0xF0A2` below reads "the current parameter-set code"): every group this build
creates requires `0xF0A2` (`required_capabilities`); a peer KeyPackage without `0xF0A2` is refused before any
1:1 start or add; a Welcome to a group whose context does not require `0xF0A2` is refused before anything is
stored or held. All with the typed error `Refused("peer runs a different SecureCore profile")`
(`securecore_core::DIFFERENT_PROFILE`), also used for Commits in a pre-0.3.1 group chat (lab groups are
re-created). Existing 1:1 conversations made under an earlier profile keep reading and sending (no parameter-dependent operation), but take no rotation in either direction: this build neither self-updates in them nor accepts a peer's self-update (DIFFERENT_PROFILE), since the peer may still run a profile that refuses every peer Commit.
**Checked rule:** `PARAMETER_SETS` pins (code → SHA-256 of `descriptor()`); a test fails if any descriptor
parameter changes while the code stays the same, and if a code or hash is reused — a parameter change therefore
needs a new private-use code (never `0xF0A2` again).

Also from 0.3.1: a group-chat member's leaf — in a KeyPackage or an UpdatePath — must have exactly the
profile capabilities and no leaf extensions, and its KeyPackage no extension but `last_resort`; KeyPackages over
16 KiB are refused before decoding. This keeps every leaf at its ~2.7 KB size, so Welcomes stay within their bound.

| item | 0.3 value (changes from 0.2 only) |
|---|---|
| Leaf capabilities | extensions: [`last_resort`, `0xF0A1` *oqulta-group-admins*]. A KeyPackage without `0xF0A1` (a 0.2 build) cannot be added to a group chat |
| Kinds of group | **conversation**: no admin extension, exactly 2 members, all 0.2 rules. **Group chat**: GroupContext carries `0xF0A1` and a `required_capabilities` extension listing it; 2–50 members (created with 3–50). The admin extension can never be removed, so one kind never becomes the other. `conversation_for(peer)` returns conversations only |
| Admin extension | `0xF0A1` data = concatenated 32-byte Ed25519 device keys, strictly ascending, 1–50 entries; anything else is malformed. **Effective admins** = admins ∩ current members, or, when that is empty, the member with the lowest leaf index |
| Group chat creation | creator = the only admin; one Add Commit for every invited member (epoch 0→1), merged locally; one Welcome for all; group id 32 random bytes. Members must be distinct, not the creator, and each KeyPackage validated against the device key the user chose (0.2 rules) |
| Commit policy (every member, before merge; own Commits too) | Add: committer is an effective admin; added credential self-bound, suite 0x004E, capability `0xF0A1`, key not already a member. Remove: committer is an effective admin, or the removed leaf proposed its own removal (by reference). GroupContextExtensions: committer is an effective admin; admin extension kept and canonical. Path-only Commits and Commits covering leave proposals: any member. Update-by-reference (option C'): committer is an effective admin, and each Update's new leaf keeps its proposer's signature key under a self-bound credential. PreSharedKey, ReInit, ExternalInit, SelfRemove, custom, and by-value proposals from anyone but the committer: refused. Size after the Commit ≤ 50; at most 12 members added by one Commit (enforced by every member on receive). The UpdatePath leaf keeps the committer's signature key under a self-bound credential (no identity rotation). Admins named by a GroupContextExtensions change are members afterwards. Added KeyPackages obey the 0.2 lifetime-range rule. A violation is Rejected with no state change |
| Standalone proposals | group chats: a Remove of the sender's own leaf (a leave), or an Update of the sender's own leaf whose new leaf keeps the sender's signature key under a self-bound credential (option C'), is accepted and stored as pending; anything else is Rejected and nothing is stored. Conversations: still refused |
| Conversations: peer Commits (0.3.2) | the **only** Commit a conversation accepts from the peer is a path-only self-update: no proposals of any kind, an UpdatePath present, and the new leaf keeping the peer's signature key under a self-bound credential (the identity rule of the group-chat Commit policy). Anything else is Rejected before any merge. It is merged like any Commit and produces no inbox event (nothing the user sees). Relay: a conversation is registered for the Commit epoch gate on its first Commit (`gcreate kind:"direct"`) |
| Post-compromise security (0.3.2) | each device rotates its own leaf (a path-only self-update through the two-phase own-Commit path) when it is **7 days old** (plus a fixed per-device, per-group jitter of 0–24 h, so two peers do not race) **or after 1,000 own application messages** (`pcs.rs`: `pcs_max_age_s=604800; pcs_max_messages=1000`, also in the descriptor). A joined leaf (from a KeyPackage up to 30 days old) is due about a day after joining. Never while an own Commit is pending, and no new attempt within 1 h of the last one (a refusing relay cannot hold every send). State per group, reset when an own Commit with an UpdatePath is accepted. `self_update_if_due` is called after start-up/connect and after a send. **1:1 rotation is off until enabled** (`set_direct_rotation`), which the app does only once its relay epoch-gates 1:1 Commits: without the gate, two peers rotating in one epoch would split the conversation. **Group chats (option C'):** an effective admin commits its own path-only rotation. A member that is not an admin sends an **Update proposal** for its own leaf instead (relay kind `gu`), which the relay accepts only while an effective admin of the group is connected (live socket presence, never stored); every member stores it as pending, and an online admin commits pending proposals at once (`group_commit_pending`). When the Commit merges, the proposer's PCS state resets (the Commit names it in `rotated`). Freeze bound: a pending proposal blocks sending (like a leave; OpenMLS refuses to encrypt while any proposal is pending), so members **park** an Update proposal **120 s** after receiving it (`expire_stale_updates`, also before every send to that group): it leaves the proposal store but is kept until the next merged Commit, and if a Commit that references it still arrives (the admin committed in time but the Commit reached this device late, or was re-sent), the parked proposals are put back and the Commit is processed once more (kept only if it merges). An admin that took a proposal and vanished therefore freezes the group for at most 2 min, and a late Commit never strands a member. Before any own Commit (OpenMLS builds it over the whole proposal store), an effective admin covers **every** Update it holds (pending, or parked by its own 120 s expiry: it puts the newest parked one of each member back; only the newest of each member, one Update per leaf), because the relay turns the epoch's `gu` rows into ordinary rows and resets their senders' clocks when it accepts the Commit; members that parked one put it back for that Commit. Any other member parks all of them, so its own Commit is never refused for covering one. A refused `gu` (no admin online, or rate-limited) is parked like an expired one, so sending works at once; it is not dropped, because a refusal does not prove nobody saw it, and an admin's Commit of it must still merge. It is retried after the 1 h backoff. **48 h after the first Update attempt not followed by a rotation of its leaf** (relayed or refused: an admin that stays online and never commits does not reset it) the member commits a path-only rotation itself (only while its latest proposal is under 90 min old; otherwise it proposes once more first, because the relay accepts the fallback only from a member still asking); the relay accepts that from a non-admin only in this fallback (its first `gu` ≥ 48 h ago, its latest within 2 h, roster unchanged), at most once per member per 48 h, and accepts at most 2 `gu` per member per hour (else `g_err rate_limited`). The leaf key of an own Update no Commit applied is deleted when the epoch ends (also when this device is removed). Only a Commit for the current epoch triggers the restore-and-retry (a storage error there leaves the delivery Held, never Rejected); at most the newest 3 parked Updates of each other member and 48 of this device's own are kept (dropped own ones lose their leaf key); a stored proposal that no longer decodes counts as missing; a clock that moved back never holds the schedule. **Limits:** PCS heals a compromised leaf (HPKE/encryption) secret, NOT a compromised signature key — whoever holds a device's signature key can sign that device's self-update; key-loss recovery (Start over) is the remedy for that. A 1:1 conversation has no hold for messages from a future epoch: if the peer's rotation Commit is refused transiently, its later messages are rejected until the Commit is processed |
| Welcome acceptance (group chat) | `required_capabilities` lists `0xF0A1`; at least 2 members; every member self-bound; this device appears once; ≤ 50 members; the Welcome's sender (the leaf that signed the GroupInfo) is an effective admin of the new group, is the relay-authenticated sender (M2), and is an expected peer. If not expected, the Welcome is held as an invitation (0.2 bounds) and joined when the user accepts the inviter |
| Epochs | Commits and proposals are accepted only for the current epoch. A group-chat message up to 4 epochs ahead is held locally when its relay sender is a current member (0.2 early-message bounds plus 25 per relay sender; at capacity, from a non-member, or without a relay sender: Rejected, never Held) and retried after every merged Commit; further ahead is Rejected. An application message for a past epoch (within `max_past_epochs = 3`) is accepted only if its sender is still a member now. A Commit for the current epoch that the relay delivered but this device refuses marks the group **wedged** (suspected offender = relay sender; one durable `wedged` group event) |
| Own Commits | two-phase: the Commit is kept pending (OpenMLS) with an outgoing record in the same transaction; it is merged only after the relay's epoch gate accepts it, and dropped on a conflict. While it is pending, the core refuses to encrypt for the group (also while a member's leave request or Update proposal is pending; an Update proposal is parked after 120 s, see Post-compromise security). After a crash the record is re-sent with the same envelope id. A Commit by another member that wins the epoch drops the own pending one |
| Leave | the leaver sends its Remove proposal and stops sending and showing at once; the proposal is renewed for each new epoch and re-sent until a merged Commit removes the leaver; any remaining member's Commit removes it |
| Re-adding | a Welcome for a group this device was removed from (or left) replaces the inactive local group only if it is for a LATER epoch than the one it left; an active one stays refused |
| Removal | the removed member receives the Commit, learns it was removed, and its group becomes inactive; with the path update it holds no key for the next epoch |
| Inbox | group-chat events (joined, Commit merged, leave requested) are written by the core to the durable inbox (`kind = "group"`) in the same transaction as the state change, as JSON with hex keys; application messages keep `kind = "app"` |
| Relay ops (wire v3 kinds) | `gw` [Welcome], `gc` [Commit], `gp` [leave proposal], `gu` [member Update proposal, option C': accepted only while an effective admin is connected, else `g_err reason:"no_admin_online"`; at most 2 per member per hour, else `g_err reason:"rate_limited"`], `m` [application]. See the relay DS design (§4) |
| Size bounds | **128 KiB per MLS message**, **192 KiB per Welcome** (chosen by the wire-format field, before decoding); 16 KiB plaintext; at most 12 adds per Commit (50 members). Worst cases measured: Welcome 140 KB (creation of 50) / 136 KB (add to a full 50 tree); Commits in a freshly created tree (no parent keys, a path secret to every leaf) ~67 KB (self-update/removal at 50), ~69 KB (one add at 49), ~85 KB (twelve adds at 38). The 0.2 bound was 64 KiB |

## 0.3.3: AI member

**0.3.3** adds the AI-member GroupContext extension **`0xF0B1`**, required in group chats and advertised by
every leaf. Only an effective admin may change it, under versioned transition rules; it names the group's
trusted AI-gateway key; silent listening is suspended while its sender is not a member. Its parameter-set
capability is **`0xF0A4`**, which replaces `0xF0A3` in the same way `0xF0A3` replaced `0xF0A2`. The core
only enforces who may configure an AI member and which gateway key the group trusts; what the AI service does
with content sent to it is outside the core (see [../THREAT-MODEL.md](../THREAT-MODEL.md)). Source of truth:
`crates/securecore-core/src/ai.rs`.

## Not in profile 0.3

Groups larger than 50 (DS-served tree, after 2.1), invite links, join requests, external joins / GroupInfo publication, multi-device,
PSKs, ReInit (IANA code point migration), group calls, sealed sender.

## Conformance tests

```bash
cargo test -p securecore-core --test group_policy     # forged Add/Remove/GCE by non-admins, non-admin Welcome,
                                                      # past-epoch injection by a removed member, 0.2 KeyPackage,
                                                      # substituted KeyPackage, tampered Commit, promotion
cargo test -p securecore-store --test groups          # 3–50 members over a DS model: create, add, remove, leave,
                                                      # admin fallback, concurrent Commits, future-epoch hold,
                                                      # M2 on Commits, replay, crash re-send, offline catch-up, cap
cargo test -p securecore-core --test direct_commit_policy   # 0.3.2: 1:1 accepts only an identity-keeping path-only
                                                            # self-update (forged Remove/GCE/identity swap refused)
cargo test -p securecore-store --test pcs_self_update       # 0.3.2: 1:1 rotation round trip, no inbox event, a state
                                                            # copied before the rotation cannot read after it (and
                                                            # its negative control), jitter, backoff, gate off by
                                                            # default, concurrent rotations converge via the epoch
                                                            # gate, admins commit and members propose in group chats
cargo test -p securecore-core --test update_proposal_policy # option C': forged member Updates (identity swap, credential
                                                            # not self-bound) refused and not stored; a non-admin
                                                            # cannot commit an Update; an admin's Commit rotates it;
                                                            # a stolen state that even holds the proposal cannot
                                                            # follow the Commit (no key for the new leaf)
cargo test -p securecore-store --test pcs_member_updates    # option C': member Update committed by the admin; a member
                                                            # state copied before its Update cannot follow (and the
                                                            # negative control: an admin rotation alone does not
                                                            # heal it); a vanished admin freezes nothing past 120 s;
                                                            # refusal backoff and the 48 h path-only fallback; a Commit
                                                            # arriving after expiry still merges; an admin rotation skips
                                                            # stale Updates; an online admin that never commits cannot
                                                            # block the fallback; a pending Update never blocks a
                                                            # member's own Commit
cargo test -p securecore-core pcs                           # PCS policy boundaries
cargo test -p securecore-core --test group_size_probe -- --ignored --nocapture   # size measurements
```
