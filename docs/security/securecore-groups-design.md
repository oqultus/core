# SecureCore group chats — design (profile `oqulta-mls-profile/0.3`)

**Status:** design record for the group-chat layer of profile 0.3 (October 2026). The shipping core implements
profile `oqulta-mls-profile/0.3.3`, which keeps these rules and adds the post-compromise-security and AI-member
parameter sets ([securecore-mls-profile-0.3.md](securecore-mls-profile-0.3.md)). Relay-side behaviour (§4) is
described for context; the relay is not part of this repository.
**Scope:** native MLS group chats on SecureCore. 1:1 conversations are unchanged.
**Rule:** no new cryptography. Everything below is RFC 9420 as implemented by `openmls =0.9.2`, plus
application policy (who may commit what) and Delivery Service ordering, both of which RFC 9420 leaves to the
application (§14, §16) and the MLS architecture (RFC 9750 §5, §6).

## 1. What ships

| feature | how |
|---|---|
| Create a group (3–50 members) | one MLS group; creator commits Add for all initial members (epoch 0→1); one Welcome to every new member |
| Add members (admin) | Add Commit + Welcome; existing members get the Commit, new members the Welcome |
| Remove members (admin) | Remove Commit (with path update, OpenMLS default); the removed member gets the Commit too, learns it was removed, and keeps nothing it can use |
| Leave (anyone) | RFC 9420 Remove proposal for the own leaf (`MlsGroup::leave_group`, a `PrivateMessage`); the leaver stops sending at once; the next Commit by any remaining member covers it |
| Admin rules | admin set in an application GroupContext extension; checked by **every** member before a Commit is merged |
| Member list + verification | per member: fingerprint, pairwise safety number (existing derivation), "verified" only if the user compared it; group epoch authenticator (RFC 9420 §8.7) for the whole group |
| Ordering | the relay is the DS: one accepted Commit per `(group, epoch)` ; per-recipient FIFO; the core also holds messages that arrive ahead of their epoch |
| Offline catch-up | relay queue (30 days) + core hold of early/future-epoch messages; the same durable inbox as 1:1 |
| Removed members cannot decrypt | MLS removal + path update; plus a policy that refuses past-epoch messages from senders no longer in the group (§5, R-P1) |
| Legacy (libsignal) groups | stay readable, become read-only in the SecureCore build (no send, no membership change); never migrated silently |

Out of scope (stays refused): external joins / GroupInfo, invite links, join requests, multi-device,
PSKs, ReInit, Update proposals by reference, group calls (SFU), groups > 50 (would need a DS-served tree).

## 2. Group size cap: 50 members

Measured on suite 0x004E with a fully populated tree, on a low-end Android phone and an x86-64 host
(`crates/securecore-core/examples/group_scale_bench.rs`). The Welcome grows ~2.7 KB per member,
and all of that is the ratchet tree carried inside it; without the tree it is a constant 1.6 KB. Membership
operations stay under 75 ms on the low-end phone even at 100 members. The cap is **50 members**, with a
Welcome-only size bound — `MAX_WELCOME_BYTES` = 192 KiB in the core (largest measured Welcome at 50: 140 KB at creation,
136 KB for an add to a full tree) with a 262,144-character relay row for Welcomes (`gw`). The per-message bound
rises from 64 KiB to **128 KiB**: right after creation the tree's parent nodes have no keys, so a Commit encrypts
its path secret to every other member — measured ~67 KB for a self-update or removal at 50, ~69 KB for one add at
49, ~85 KB for twelve adds at 38 (`crates/securecore-core/examples/group_sparse_sizes.rs`). One Commit adds at most 12 members
(`MAX_ADDS_PER_COMMIT`). Larger groups would need a DS-served tree (not implemented).

The cap is checked by the core on create/add and on every incoming Welcome and Commit
(`securecore_core::group::MAX_GROUP_MEMBERS`: one profile parameter, the same on every device, because a
difference would make members refuse each other's Commits). The relay checks its own configurable cap
(`RELAY_MLS_GROUP_MAX_MEMBERS`, default 50, clamped to 3..50, never above the profile's).

## 3. Profile 0.3 (changes from 0.2)

`PROFILE_VERSION = "oqulta-mls-profile/0.3"`. Suite, credentials, KeyPackage rules, padding, out-of-order
bounds, relay authentication, safety numbers and every 1:1 rule stay exactly as in 0.2.

1. **Leaf capabilities** add one extension type: `0xF0A1` *oqulta-group-admins* (RFC 9420 §17.3 private-use
   range). A GroupContext extension must be listed by every member's capabilities (RFC 9420 §12.1.7), so a
   KeyPackage from a 0.2 build cannot be added to a group; the app says "this contact needs to update".
   1:1 groups never carry the extension, so 0.2 ↔ 0.3 1:1 conversations keep working.
2. **Two kinds of group**, told apart by the extension: a *conversation* (2 members, no extension, 0.2
   rules, unchanged) and a *group chat* (extension present, 2–50 members). `conversation_for(peer)` only
   ever returns conversations, so a group chat that shrinks to 2 members never becomes someone's 1:1.
3. **Admin extension data:** `admins<V>` = concatenation of 32-byte Ed25519 device keys, 1–50 entries,
   strictly ascending (canonical, no duplicates). Anything else is malformed and the Welcome/Commit is
   refused. **Effective admins** = admins ∩ current members; if that is empty, the member with the lowest
   leaf index (deterministic on every device).
4. **Commit policy** (checked on every StagedCommit — incoming before merge, own before it is sent):
   - R-C1 Add: only an effective admin commits Adds. Added leaves: self-bound basic credential, profile suite,
     capabilities include `0xF0A1`, signature key not already a member.
   - R-C2 Remove: each removed leaf is either the sender of a by-reference Remove proposal for **its own**
     leaf (a leave), or the committer is an effective admin.
   - R-C3 GroupContextExtensions: only an effective admin; the new admin list must be canonical; the
     extension may not be dropped (a group chat cannot turn into a conversation).
   - R-C4 Path-only Commits (key rotation, PCS) and Commits that only cover leave proposals: any member (core
     policy). The relay additionally accepts a Commit only from an effective admin, except one that only removes
     members whose leave it relayed, so with that relay rotations are made by admins.
   - Note: an inbound Add proposal is verified by OpenMLS inside `process_message`
     (signature, lifetime, capabilities) before R-C1 runs; own adds go through `validate_peer_key_package`, which
     refuses a foreign suite before any signature check. The inbound path is reachable only by an authenticated
     member and touches public inputs only.
   - R-C5 Refused in any Commit: Update proposals by reference, PreSharedKey, ReInit, ExternalInit, AppAck,
     custom proposals, and any proposal sent by value by a non-committer that is not a self-Remove.
   - R-C6 Size after the Commit ≤ 50; at most 12 members added per Commit.
   - R-C7 UpdatePath: the committer's new leaf keeps the committer's own signature key under a
     self-bound credential. Profile 0.3 has no identity-key rotation; a path update rotates only the HPKE keys.
   - R-C8 A GroupContextExtensions change may only name admins who are members after the Commit.
   - Violations are `Rejected` with no state change (the store's transaction rolls back).
5. **Standalone proposals:** only a Remove whose removed leaf is the sender's own leaf (a leave) is
   accepted and stored as a pending proposal; every other standalone proposal is still refused.
6. **Welcome acceptance (group chats):** the Welcome's sender (`welcome_sender`) must be an expected peer
   (a contact the user added) **and** the relay-authenticated sender (rule M2) **and** an effective admin of
   the new group; every member self-bound; size ≤ 50; admin extension valid. A Welcome from a non-contact is
   held as an invitation (existing bounds: 20 total, 3 per KeyPackage, 7-day TTL), released when the user
   accepts it. The 0.2 rule for 2-member conversations is unchanged.
7. **Epoch handling:**
   - a Commit is accepted only for the group's current epoch;
   - a message up to **4 epochs ahead** (Commits not yet processed: the relay is per-recipient FIFO, but a Commit
     left on the relay after a transient failure opens a gap) is held locally if its relay sender is
     a current member, within 50 per group, 200 in total and **25 per relay sender**, for 7 days,
     and retried after each merged Commit. At capacity, from a non-member, or without a relay-reported sender it is
     Rejected, never Held, so a flood cannot stall the queue. Known loss bound: the first
     messages of a member added inside such a gap, and a sender's messages beyond 25 while a Commit is held, are
     Rejected (lost);
   - a message for a past epoch is decrypted (window `max_past_epochs = 3`) only if its sender is still a member
     now (R-P1: a removed member cannot inject into a retained past epoch). Content from an epoch before a merged
     removal is NOT refused any more (refusing it lost honest messages and protected nothing; the
     removed member could read it at the relay anyway). What keeps it from existing is the relay's `gsend` epoch
     gate (§4) — against an honest relay only;
   - an epoch older than the window, and any further ahead than 4, is Rejected.
8. **Own Commits are two-phase:** the core creates the Commit and keeps it pending (OpenMLS pending
   commit, persisted in the same SQLite transaction) together with an outgoing record (envelope id, Commit,
   Welcome, recipients). Nothing is merged until the relay accepts it (`commit_accepted` → merge) or rejects
   it (`commit_conflict` → clear; the user action is re-run on the new epoch). After a crash the app reads
   the outgoing record and re-sends it with the same envelope id (relay idempotent). While a Commit is
   pending, the group sends no application messages: the **core** refuses (OpenMLS itself would encrypt at the
   old epoch); the app queues them.
9. **Leave is durable**: the leaving device stops showing the group's messages at once, and its
   leave proposal is renewed for every new epoch and re-sent until a merged Commit removes it. A stored leave
   request blocks every member's sending (OpenMLS) until a Commit covers it, so members commit leaves promptly
   (deterministic committer: an effective admin among the remaining members, else the lowest remaining leaf;
   any member that wants to send commits it itself).
10. **Re-adding** a member who was removed or left replaces its inactive local group, but only from a Welcome to a
    LATER epoch than the one it left (a replayed older Welcome on the never-consumed
    last-resort KeyPackage is refused). Residuals: a device with no local group has no floor for a
    replayed invitation (it joins an old epoch it never had); a device whose removal Commit expired on the relay
    (offline > 30 days) keeps a stale active group and cannot be re-added.
11. **Wedged group detection and repair** (known residual). The relay cannot verify a `PrivateMessage` Commit, so a member can get an invalid one
    through the epoch gate. **Who can:** an effective admin; any member through the "commit a relayed leave"
    exception; and, once the creator has left the roster, **any member** (the relay's admin mirror is the
    creator, fixed: with no mirrored admin left the relay accepts membership changes from every member; the
    relay does not follow core admin changes either, so core-promoted admins cannot pass the relay while the creator
    remains — no promote UI in the current apps).
    - **Full wedge:** the Commit is garbage for everyone, every member refuses it, the relay's epoch is past all of
      them and nothing more can be committed or sent.
    - **Partial wedge:** a committer can encrypt bad path secrets to only some subtrees (RFC 9420 cannot
      prevent it). Those members refuse; the rest merge and carry on with no signal. Members do NOT all refuse "the
      same way".
    - **Detection (core):** a Commit for the group's CURRENT epoch that the relay delivered and this device Rejects
      — directly, after being held as a future-epoch message, or dropped after repeated interrupted processing
      — marks the group **wedged**, records the relay-reported sender as the suspected offender
      (`GroupDetails.wedged_by`) and writes one durable group event. A replay names a past epoch and is never counted.
      `GroupDetails.wedged_authenticated` is true only when the Commit's MLS signature verified and it broke
      this profile's policy; otherwise only the relay names the sender — a malicious relay can attribute one junk
      item to any member, so the UI says "reported by the relay" and never accuses.
    - **Repair (app):** the group becomes read-only with a notice. The repairer is the effective admin, skipping the
      suspect and members with a pending leave request (`GroupDetails.leaving`), else the lowest remaining
      leaf. Its one-tap **Repair group** creates a new group with the old members minus the suspect and the leavers,
      same title; the successor notice (`gi.succeeds`) is queued durably in the old lineage's new group and re-sent
      until the relay accepts it, and the old group is marked as continued only after the new group is accepted
     . Members link the old group to the successor only if the notice comes from their computed repairer
      and the successor's members are a subset of the old members minus the suspect and leavers; otherwise
      they show a warning line and keep the old group read-only. A notice that arrives before this device saw the
      wedge is kept and re-checked when it does. Repairs are rate-limited on the repairer (3 per lineage per 24 h);
      receivers do not enforce it. Repair needs a human tap.
    - **Partial-wedge victims:** their repairer is usually not wedged and sees nothing, so a victim's notice says
      the device cannot follow the group and asks an admin to remove and re-add it. A Welcome to a later epoch
      replaces the wedged local group only if it comes from an effective admin of that LOCAL group (
      otherwise any contact could fork the group id and take it over) and is for a later epoch; the
      re-added member reads new messages. The same inviter rule applies to re-adding a removed member.
    - DS-side validation (PublicMessage handshakes or a DS-held tree) is the planned fix; not implemented.

## 4. Relay as Delivery Service (context; the relay is a separate component)

New authenticated ops on SecureCore (auth v2) sockets, all behind `RELAY_MLS_GROUPS_ENABLED` (default off):

| op | payload | relay checks | effect |
|---|---|---|---|
| `gcreate` | `{id, group, epoch, members:[keys], welcome}` | group id unknown; sender ∈ members; 3 ≤ \|members\| ≤ 50; `welcome` is a Welcome | in ONE transaction: register `group → {epoch, roster}`; queue `{v:3,k:"gw",b:[Welcome]}` for every other member |
| `gcommit` | `{id, group, members:[keys], added:[keys], commit, welcome?}` | sender ∈ roster; Commit is a `PrivateMessage` with `content_type = commit`, `group_id = group`, `epoch = stored epoch`; added ⊆ members; \|members\| ≤ 50 | in ONE transaction: epoch += 1; roster = members; queue `k:"gc"` [Commit] to every old-roster member except the sender (removed members included, so they learn it) and `k:"gw"` [Welcome] to every added member. A Commit for any other epoch → `{t:"g_conflict", op, id, epoch}` and nothing stored. Membership changes need a relay-side admin (the creator; mirror of §3.4) except a Commit that only removes members whose leave request (`gp`) the relay relayed; the roster after must equal (before − removed) ∪ added. Same `id` again → the earlier answer |
| `gsend` | `{id, group, payload}` with `k:"m"` (application) or `k:"gp"` (leave proposal) | sender ∈ roster; header `group_id = group`; content type matches `k`; **header epoch = stored epoch** (else `g_conflict`, not recorded); one relayed leave per (group, member, epoch) | queue the same payload (one MLS PrivateMessage, identical for every member) to every roster member except the sender; `m` rows obey the per-recipient offline quota |

- The relay reads only what RFC 9420 puts in clear: wire format, and in a `PrivateMessage` the group id,
  epoch and content type. It decrypts nothing.
- Per-recipient row ids are `base64url(SHA-256(id ‖ 0 ‖ recipient))[0..43]` — deterministic, so a re-send is
  idempotent; receivers use their row id as the message's envelope id, as today.
- The existing 1:1 `send` refuses a `PrivateMessage` whose content type is commit or proposal, and any
  payload for a group id registered in the group table (a Commit can only enter through the epoch gate).
- Wake, ack (recipient-only, R1), liveness, quotas and the 30-day sweep apply to group rows unchanged.
- What the relay learns (added to the threat model): the group's roster of device keys (opaque base64url device
  keys, no names), its epoch, its admin (creator), which members asked to leave, which member committed, and
  sizes/timing. Fan-out already exposed the recipients; the roster makes it explicit. **Retention is bounded:** a
  group with no group operation for 180 days (`RELAY_MLS_GROUP_RETENTION_DAYS`) is forgotten, idempotency records
  and relayed-leave records after 30 days; group rows themselves follow the normal 30-day envelope sweep.
- Member Update proposals (`gu`, profile 0.3.2): the relay accepts a `gu` only while an effective admin of the
  group has a live authenticated socket. That check reads live socket presence at the moment of the `gu`; it
  stores nothing new, and no record of which admin was online when is kept or logged. What it learns beyond the
  above: that a member is rotating its leaf (it already sees every Commit). A malicious relay or admin can
  withhold a member's rotation (refuse `gu`, or relay it and never commit); 48 h after the member's first Update
  attempt the member commits a path-only rotation itself (rate-limited by the relay to 1 per member per hour), so
  the delay is bounded. To allow that fallback the relay keeps one row per (group, member)
  : the time of the member's first and latest `gu` since its last accepted own
  Commit (relayed or refused; the fallback needs the first ≥ 48 h ago and the latest within 2 h, since members retry
  hourly while unrotated) and a 1 h rate window (≤ 2 `gu` per member per hour, else `g_err rate_limited`). The row
  is deleted when that member's own Commit is accepted and swept after 30 days idle. It reveals when a member was
  trying to rotate, which the relay already sees from the `gu` traffic.
- **What a malicious relay can do** : drop, delay, reorder or withhold
  (RFC 9750 §8). By withholding a removal Commit from a member B it keeps B writing at the old epoch; the removed
  member reads it, and members who already merged the removal also show it (see §3.7), so **nobody detects
  this leak**. The `gsend` epoch gate prevents it only when the relay is honest. A malicious relay can fork a group
  by accepting two Commits for one epoch (visible as undecryptable messages, a wedged group (§3.11) and different
  epoch authenticators) and can falsely attribute a wedge to an innocent member. It cannot read, forge or attribute
  messages, and cannot make a removed member decrypt content written after the removal.

## 5. Core API (securecore-store / FFI, all one SQLite transaction each)

```
group_create(members: [(key_package, device_key)]) -> {group_id, epoch, welcome, envelope_id}
group_add(group_id, [(key_package, device_key)])  -> PendingCommit {envelope_id, epoch, commit, welcome, members, added}
group_remove(group_id, [device_key])              -> PendingCommit
group_commit_proposals(group_id)                  -> PendingCommit   // covers leave proposals (R-C4)
group_leave(group_id)                             -> {envelope_id, proposal}   // group marked "left": no more sends
commit_accepted(group_id)                         -> GroupChange   // merge
commit_conflict(group_id)                         -> ()            // clear pending
pending_group_ops()                               -> [PendingCommit | PendingCreate | PendingLeave]   // crash re-send
group_info(group_id) -> {kind, epoch, members, admins, own_status: active|left|removed}
process_envelope(...)  // unchanged signature; new outcomes: GroupChanged{group_id, epoch, added, removed, by},
                       // RemovedFromGroup{group_id}, LeaveRequested{group_id, member}
```

Every incoming Commit, Welcome and proposal goes through `process_envelope` with the relay-reported sender
(M2), so the 0.2 delivery policy (Processed / Pending / Rejected / Held, per-item savepoints, durable inbox,
poison-pill guard) applies unchanged.

## 6. App integration (informative; the apps are not part of this repository)

- `MlsEngine` gains `createGroup / addMembers / removeMembers / leaveGroup / groupMembers` and the commit
  lifecycle (send → accepted/conflict → re-run), plus the crash re-send of `pending_group_ops` on connect.
- Group metadata (name, avatar later) travels as an application object `{t:'group-info', name, v}` sent by
  an admin to the group; it is not security-relevant and never changes membership.
- System lines in the timeline for every membership change, built from the core's `GroupChanged` (never
  from app objects): "A added B", "B left", "A removed C", "You were removed".
- Member list: per member fingerprint + verified/unverified (verification is pairwise and stays per
  contact); the group epoch authenticator under "Verify group".
- Legacy groups: read-only banner, composer disabled, no member actions.

## 7. Tests (before any device run)

Core (Rust, in-process devices with persistent stores): 3–50 member create/add/remove/leave; admin rules
(non-admin Add/Remove/GCE refused with no state change; leave by non-admin works; admin leaves → effective
admin rule); concurrent Commits (two members commit at the same epoch; the relay picks one; the loser clears
and re-runs; no fork); future-epoch hold and release; removed member cannot decrypt the next epoch and
cannot inject into a retained past epoch (R-P1); replayed Commit / Welcome / proposal; forged Commit
(non-member, bit flips); member substitution in an Add (KeyPackage for another key); malicious DS
(reorder, duplicate, drop, withhold Welcome, deliver a conflicting Commit); crash between commit creation
and `commit_accepted` (re-send, exactly one merge); size cap; 0.2 KeyPackage refused for group adds; a
2-member group chat never returned by `conversation_for`.
Relay (ExUnit): epoch gate under N concurrent `gcommit`s (exactly one wins); roster authorization (removed /
non-member refused); idempotent re-send; atomic fan-out; plain `send` refuses commits/proposals and group ids.
Device proof: ≥3 members across Android and iPhone devices — create, message, add,
remove, leave, kill/restart and offline catch-up, removed member sees nothing new; relay DB+WAL grep shows no
plaintext.
