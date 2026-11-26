//! Option C': post-compromise security for group-chat members that are not
//! admins. A member proposes an Update of its own leaf (`gu`); an online effective admin commits it; every member
//! merges; the proposer's old leaf secrets stop working.
//!
//! * U1 the full flow, and the proposer's PCS state resets;
//! * U2 a copy of the member's state taken before its Update cannot follow the Commit or read the next epoch — and
//!   the negative control: an admin-only rotation alone does NOT heal it;
//! * U3 freeze bound: an admin that took the proposal and vanished cannot freeze the group: after 120 s every member
//!   parks it and sends again;
//! * U4 a member that is not an admin cannot commit Updates;
//! * U5 refused (no admin online): discarded at once (no freeze), retried after the 1 h backoff, and after 48 h of
//!   refusals the member commits a path-only rotation itself (the relay's fallback; it rate-limits).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    missing_docs
)]

use std::path::PathBuf;

use securecore_core::pcs::{
    SELF_UPDATE_MAX_MESSAGES, SELF_UPDATE_RETRY_SECONDS, UPDATE_FALLBACK_REFRESH_SECONDS,
    UPDATE_FALLBACK_SECONDS, UPDATE_PROPOSAL_EXPIRY_SECONDS,
};
use securecore_core::Incoming;
use securecore_store::{Delivery, Device};

/// Deliver like the app does (`process_delivery`: the store's bookkeeping runs), expecting it processed.
fn deliver(x: &Device, bytes: &[u8]) -> Incoming {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = format!("e{}", N.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    match x.process_delivery(&id, bytes) {
        Delivery::Processed(incoming, _) => incoming,
        other => panic!("not processed: {other:?}"),
    }
}

struct TempDb(PathBuf);

impl TempDb {
    fn new(tag: &str) -> Self {
        let mut p = std::env::temp_dir();
        let nonce: u64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        p.push(format!(
            "securecore-pcsm-{tag}-{}-{nonce}.sqlite",
            std::process::id()
        ));
        Self(p)
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", self.0.display()));
        }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A (admin) creates a group chat with B and C; both join.
fn group(a: &Device, b: &Device, c: &Device) -> Vec<u8> {
    let invites = vec![
        (b.new_key_packages(1).unwrap().remove(0), b.public_key()),
        (c.new_key_packages(1).unwrap().remove(0), c.public_key()),
    ];
    let create = a.create_group_chat(&invites).unwrap();
    let g = create.group_id.clone();
    a.group_op_done(&g, &create.envelope_id, true).unwrap();
    for x in [b, c] {
        x.expect_peer(&a.public_key()).unwrap();
        assert!(matches!(
            deliver(x, &create.message),
            Incoming::Joined {
                group_chat: true,
                ..
            }
        ));
    }
    g
}

/// Make B's leaf due by count (1,000 own messages), at real time: no clock tricks.
fn make_due(b: &Device, g: &[u8]) {
    for i in 0..SELF_UPDATE_MAX_MESSAGES {
        b.encrypt(g, format!("m{i}").as_bytes()).unwrap();
    }
}

fn open3(t: &str) -> (TempDb, TempDb, TempDb, Device, Device, Device) {
    let (da, db, dc) = (
        TempDb::new(&format!("{t}a")),
        TempDb::new(&format!("{t}b")),
        TempDb::new(&format!("{t}c")),
    );
    let (a, b, c) = (
        Device::open(&da.0).unwrap(),
        Device::open(&db.0).unwrap(),
        Device::open(&dc.0).unwrap(),
    );
    (da, db, dc, a, b, c)
}

/// B proposes; the relay relays it (an admin is online); A and C store it; A commits; all merge.
fn member_update_round(a: &Device, b: &Device, c: &Device, g: &[u8]) -> Vec<u8> {
    make_due(b, g);
    let up = b.self_update_if_due(g, now()).unwrap().expect("due");
    assert_eq!(up.op, "update");
    b.group_op_done(g, &up.envelope_id, true).unwrap(); // the relay relayed the `gu`
    for x in [a, c] {
        assert!(matches!(
            deliver(x, &up.message),
            Incoming::UpdateRequested { ref member, .. } if *member == b.public_key()
        ));
    }
    let commit = a.group_commit_pending(g).unwrap();
    let change = a
        .group_op_done(g, &commit.envelope_id, true)
        .unwrap()
        .unwrap();
    assert!(
        change.rotated.contains(&b.public_key()),
        "B's leaf replaced: {change:?}"
    );
    for x in [b, c] {
        assert!(matches!(
            deliver(x, &commit.message),
            Incoming::GroupChanged(_)
        ));
    }
    commit.message
}

fn send(from: &Device, to: &[&Device], g: &[u8], text: &[u8]) {
    let ct = from.encrypt(g, text).unwrap();
    for x in to {
        match deliver(x, &ct) {
            Incoming::Application { plaintext, .. } => assert_eq!(plaintext, text),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn u1_member_update_committed_by_the_admin() {
    let (_da, _db, _dc, a, b, c) = open3("u1");
    let g = group(&a, &b, &c);
    let epoch = a.group_epoch(&g).unwrap();
    member_update_round(&a, &b, &c, &g);
    for x in [&a, &b, &c] {
        assert_eq!(x.group_epoch(&g).unwrap(), epoch + 1);
    }
    assert_eq!(
        b.own_leaf_state(&g).unwrap().messages_since,
        0,
        "B's PCS state reset by the merge"
    );
    send(&b, &[&a, &c], &g, b"after B's rotation");
    send(&c, &[&a, &b], &g, b"everyone still talks");
}

#[test]
fn u2_a_member_state_copied_before_its_update_cannot_follow() {
    let (da, db, dc) = (TempDb::new("u2a"), TempDb::new("u2b"), TempDb::new("u2c"));
    let stolen = TempDb::new("u2-stolen");
    let (a, b, c) = (
        Device::open(&da.0).unwrap(),
        Device::open(&db.0).unwrap(),
        Device::open(&dc.0).unwrap(),
    );
    let g = group(&a, &b, &c);
    drop(b);
    std::fs::copy(&db.0, &stolen.0).unwrap();
    let (b, thief) = (
        Device::open(&db.0).unwrap(),
        Device::open(&stolen.0).unwrap(),
    );
    let commit = member_update_round(&a, &b, &c, &g);
    // The stolen state never held B's Update proposal (made after the theft) nor its new leaf secret.
    let old = thief.group_epoch(&g).unwrap();
    assert!(!matches!(
        thief.process_delivery("stolen-commit", &commit),
        Delivery::Processed(..)
    ));
    assert_eq!(thief.group_epoch(&g).unwrap(), old);
    let ct = a.encrypt(&g, b"after B's update").unwrap();
    assert!(
        !matches!(thief.process_delivery("stolen-ct", &ct), Delivery::Processed(Incoming::Application { ref plaintext, .. }, _) if plaintext.as_slice() == b"after B's update"),
        "PCS broken: the stolen member state read the next epoch"
    );
    assert!(matches!(deliver(&b, &ct), Incoming::Application { .. }));
}

/// Negative control for U2: an admin's own path-only rotation does not heal B's stolen state (A's UpdatePath is
/// encrypted to B's unchanged leaf key), so the stolen state follows and reads.
#[test]
fn u2_control_an_admin_rotation_alone_does_not_heal_a_members_stolen_state() {
    let (da, db, dc) = (
        TempDb::new("u2ca"),
        TempDb::new("u2cb"),
        TempDb::new("u2cc"),
    );
    let stolen = TempDb::new("u2c-stolen");
    let (a, b, c) = (
        Device::open(&da.0).unwrap(),
        Device::open(&db.0).unwrap(),
        Device::open(&dc.0).unwrap(),
    );
    let g = group(&a, &b, &c);
    drop(b);
    std::fs::copy(&db.0, &stolen.0).unwrap();
    let (b, thief) = (
        Device::open(&db.0).unwrap(),
        Device::open(&stolen.0).unwrap(),
    );
    let op = a.group_self_update(&g).unwrap();
    a.group_op_done(&g, &op.envelope_id, true).unwrap();
    for x in [&b, &c, &thief] {
        assert!(matches!(deliver(x, &op.message), Incoming::GroupChanged(_)));
    }
    let ct = a
        .encrypt(&g, b"readable by the stolen member state")
        .unwrap();
    assert!(matches!(deliver(&thief, &ct), Incoming::Application { .. }));
}

#[test]
fn u3_a_vanished_admin_cannot_freeze_the_group() {
    let (_da, _db, _dc, a, b, c) = open3("u3");
    let g = group(&a, &b, &c);
    make_due(&b, &g);
    let up = b.self_update_if_due(&g, now()).unwrap().unwrap();
    b.group_op_done(&g, &up.envelope_id, true).unwrap();
    for x in [&a, &c] {
        assert!(matches!(
            deliver(x, &up.message),
            Incoming::UpdateRequested { .. }
        ));
    }
    // The admin "crashes" before committing. While the proposal is pending nobody can send (GRP-R-4)…
    for x in [&a, &b, &c] {
        assert!(
            x.encrypt(&g, b"blocked").is_err(),
            "a pending proposal blocks sending"
        );
    }
    // …and after 120 s every member parks it and sends again (if the admin's Commit still comes, see U6).
    let later = now() + UPDATE_PROPOSAL_EXPIRY_SECONDS + 1;
    for x in [&a, &b, &c] {
        x.expire_stale_updates(later).unwrap();
    }
    send(&c, &[&a, &b], &g, b"unfrozen");
    send(&b, &[&a, &c], &g, b"me too");
}

#[test]
fn u4_a_member_that_is_not_an_admin_cannot_commit_updates() {
    let (_da, _db, _dc, a, b, c) = open3("u4");
    let g = group(&a, &b, &c);
    make_due(&b, &g);
    let up = b.self_update_if_due(&g, now()).unwrap().unwrap();
    assert!(matches!(
        deliver(&c, &up.message),
        Incoming::UpdateRequested { .. }
    ));
    assert!(
        c.group_commit_pending(&g).is_err(),
        "only an effective admin commits member updates"
    );
    let _ = a;
}

#[test]
fn u5_refused_without_admin_backoff_then_the_48h_fallback() {
    let (_da, _db, _dc, a, b, c) = open3("u5");
    let g = group(&a, &b, &c);
    make_due(&b, &g);
    let t0 = now();
    let up = b.self_update_if_due(&g, t0).unwrap().unwrap();
    assert_eq!(up.op, "update");
    // The relay refused it: no effective admin online. Discarded at once: B can send (no freeze).
    b.group_op_done(&g, &up.envelope_id, false).unwrap();
    b.encrypt(&g, b"not frozen").unwrap();
    // Backoff: nothing within the hour; then it proposes again.
    assert!(b.self_update_if_due(&g, t0 + 1).unwrap().is_none());
    let up2 = b
        .self_update_if_due(&g, t0 + SELF_UPDATE_RETRY_SECONDS)
        .unwrap()
        .unwrap();
    assert_eq!(up2.op, "update", "still proposing before 48 h");
    b.group_op_done(&g, &up2.envelope_id, false).unwrap();
    // 48 h later its last proposal is stale (> 90 min), so it asks once more (the relay's fallback needs a member
    // still asking), and an hour after that commits a path-only rotation of its own.
    let t48 = t0 + UPDATE_FALLBACK_SECONDS + SELF_UPDATE_RETRY_SECONDS;
    let refresh = b.self_update_if_due(&g, t48).unwrap().unwrap();
    assert_eq!(refresh.op, "update");
    b.group_op_done(&g, &refresh.envelope_id, false).unwrap();
    let fb = b
        .self_update_if_due(&g, t48 + SELF_UPDATE_RETRY_SECONDS)
        .unwrap()
        .unwrap();
    assert_eq!(fb.op, "commit", "48 h fallback: path-only Commit");
    let change = b.group_op_done(&g, &fb.envelope_id, true).unwrap().unwrap();
    assert!(change.rotated.contains(&b.public_key()));
    assert!(change.added.is_empty() && change.removed.is_empty());
    for x in [&a, &c] {
        assert!(matches!(deliver(x, &fb.message), Incoming::GroupChanged(_)));
    }
    send(&a, &[&b, &c], &g, b"after the fallback");
}

/// A member that parked the proposal (its 120 s ran out, e.g. it was offline) before the
/// admin's Commit reached it still merges that Commit: the parked proposal is put back for it. Both the proposer and
/// another member; the admin's Commit arrives late, as after a re-send.
#[test]
fn u6_a_commit_arriving_after_expiry_still_merges() {
    let (_da, _db, _dc, a, b, c) = open3("u6");
    let g = group(&a, &b, &c);
    make_due(&b, &g);
    let up = b.self_update_if_due(&g, now()).unwrap().unwrap();
    b.group_op_done(&g, &up.envelope_id, true).unwrap();
    for x in [&a, &c] {
        assert!(matches!(
            deliver(x, &up.message),
            Incoming::UpdateRequested { .. }
        ));
    }
    let commit = a.group_commit_pending(&g).unwrap();
    a.group_op_done(&g, &commit.envelope_id, true)
        .unwrap()
        .unwrap();
    // B and C park the proposal before the Commit reaches them (B even sends meanwhile).
    let later = now() + UPDATE_PROPOSAL_EXPIRY_SECONDS + 1;
    for x in [&b, &c] {
        x.expire_stale_updates(later).unwrap();
    }
    assert!(b.encrypt(&g, b"parked, not frozen").is_ok());
    for x in [&b, &c] {
        match deliver(x, &commit.message) {
            Incoming::GroupChanged(ch) => assert!(ch.rotated.contains(&b.public_key())),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(b.own_leaf_state(&g).unwrap().messages_since, 0);
    send(&c, &[&a, &b], &g, b"same epoch everywhere");
}

/// An admin's own scheduled rotation, even long after a
/// member's Update arrived, covers it (an admin commits every pending Update); members that parked it meanwhile put
/// it back, and everyone merges.
#[test]
fn u7_an_admin_rotation_covers_pending_member_updates() {
    let (_da, _db, _dc, a, b, c) = open3("u7");
    let g = group(&a, &b, &c);
    make_due(&a, &g);
    make_due(&b, &g);
    let up = b.self_update_if_due(&g, now()).unwrap().unwrap();
    b.group_op_done(&g, &up.envelope_id, true).unwrap();
    for x in [&a, &c] {
        assert!(matches!(
            deliver(x, &up.message),
            Incoming::UpdateRequested { .. }
        ));
    }
    let late = now() + UPDATE_PROPOSAL_EXPIRY_SECONDS + 1;
    // Everyone parked it meanwhile, the admin too: the admin puts it back for its Commit.
    for x in [&a, &b, &c] {
        x.expire_stale_updates(late).unwrap();
    }
    let rot = a.self_update_if_due(&g, late).unwrap().expect("admin due");
    assert_eq!(rot.op, "commit");
    let change = a
        .group_op_done(&g, &rot.envelope_id, true)
        .unwrap()
        .unwrap();
    assert!(change.rotated.contains(&a.public_key()) && change.rotated.contains(&b.public_key()));
    for x in [&b, &c] {
        assert!(matches!(
            deliver(x, &rot.message),
            Incoming::GroupChanged(_)
        ));
    }
    assert_eq!(
        b.own_leaf_state(&g).unwrap().messages_since,
        0,
        "B rotated by reference"
    );
    send(&c, &[&a, &b], &g, b"merged everywhere");
}

/// An admin that stays online (the relay accepts every `gu`) but never commits cannot
/// hold a member's PCS past the 48 h fallback.
#[test]
fn u8_an_online_admin_that_never_commits_cannot_block_the_fallback() {
    let (_da, _db, _dc, a, b, c) = open3("u8");
    let g = group(&a, &b, &c);
    make_due(&b, &g);
    let t0 = now();
    let mut t = t0;
    while t < t0 + UPDATE_FALLBACK_SECONDS {
        let up = b.self_update_if_due(&g, t).unwrap().expect("due");
        assert_eq!(up.op, "update");
        b.group_op_done(&g, &up.envelope_id, true).unwrap(); // relayed: an admin is online
        b.expire_stale_updates(t + UPDATE_PROPOSAL_EXPIRY_SECONDS + 1)
            .unwrap(); // never committed
        t += SELF_UPDATE_RETRY_SECONDS;
    }
    let fb = b.self_update_if_due(&g, t).unwrap().unwrap();
    assert_eq!(
        fb.op, "commit",
        "48 h after the first attempt: path-only Commit"
    );
    let change = b.group_op_done(&g, &fb.envelope_id, true).unwrap().unwrap();
    assert_eq!(change.rotated, vec![b.public_key()]);
    for x in [&a, &c] {
        assert!(matches!(deliver(x, &fb.message), Incoming::GroupChanged(_)));
    }
}

/// Another member's pending Update never blocks a member's own Commit (here a manual
/// rotation): it is parked first, so the Commit covers only the member's own leaf.
#[test]
fn u9_a_pending_member_update_does_not_block_another_members_commit() {
    let (_da, _db, _dc, a, b, c) = open3("u9");
    let g = group(&a, &b, &c);
    make_due(&b, &g);
    let up = b.self_update_if_due(&g, now()).unwrap().unwrap();
    b.group_op_done(&g, &up.envelope_id, true).unwrap();
    for x in [&a, &c] {
        assert!(matches!(
            deliver(x, &up.message),
            Incoming::UpdateRequested { .. }
        ));
    }
    let own = c.group_self_update(&g).unwrap();
    let change = c
        .group_op_done(&g, &own.envelope_id, true)
        .unwrap()
        .unwrap();
    assert_eq!(change.rotated, vec![c.public_key()]);
    for x in [&a, &b] {
        assert!(matches!(
            deliver(x, &own.message),
            Incoming::GroupChanged(_)
        ));
    }
    send(&b, &[&a, &c], &g, b"B can send after the epoch moved on");
}

/// The relay answered "refused" but relayed the proposal anyway (a malicious relay, or a
/// re-send re-evaluated). The proposer can send at once, and still merges the admin's Commit of that proposal.
#[test]
fn u10_refused_but_relayed_still_merges() {
    let (_da, _db, _dc, a, b, c) = open3("u10");
    let g = group(&a, &b, &c);
    make_due(&b, &g);
    let up = b.self_update_if_due(&g, now()).unwrap().unwrap();
    for x in [&a, &c] {
        assert!(matches!(
            deliver(x, &up.message),
            Incoming::UpdateRequested { .. }
        ));
    }
    b.group_op_done(&g, &up.envelope_id, false).unwrap();
    assert!(b.encrypt(&g, b"not frozen after a refusal").is_ok());
    let commit = a.group_commit_pending(&g).unwrap();
    a.group_op_done(&g, &commit.envelope_id, true)
        .unwrap()
        .unwrap();
    for x in [&b, &c] {
        match deliver(x, &commit.message) {
            Incoming::GroupChanged(ch) => assert!(ch.rotated.contains(&b.public_key())),
            other => panic!("{other:?}"),
        }
    }
    send(&b, &[&a, &c], &g, b"same epoch everywhere");
}

/// A member offline around the 48 h mark does not send a fallback Commit the relay would
/// refuse (its latest `gu` is older than 2 h there): it asks once more, then commits within the relay's window.
#[test]
fn u11_a_stale_member_asks_again_before_the_fallback() {
    let (_da, _db, _dc, a, b, c) = open3("u11");
    let g = group(&a, &b, &c);
    make_due(&b, &g);
    let t0 = now();
    let up = b.self_update_if_due(&g, t0).unwrap().unwrap();
    b.group_op_done(&g, &up.envelope_id, false).unwrap();
    let back = t0 + UPDATE_FALLBACK_SECONDS + 2 * 60 * 60; // offline since t0
    let again = b.self_update_if_due(&g, back).unwrap().unwrap();
    assert_eq!(again.op, "update", "stale: ask again first");
    b.group_op_done(&g, &again.envelope_id, false).unwrap();
    assert!(
        b.self_update_if_due(&g, back + 60).unwrap().is_none(),
        "backoff"
    );
    let next = back + SELF_UPDATE_RETRY_SECONDS;
    assert!(next < back + UPDATE_FALLBACK_REFRESH_SECONDS);
    let fb = b.self_update_if_due(&g, next).unwrap().unwrap();
    assert_eq!(fb.op, "commit");
    let _ = (&a, &c);
}

/// Two Updates of the same member pending at the admin in one epoch (the first was never committed, the member
/// asked again an hour later): MLS allows one Update per leaf; the admin parks the older one (OpenMLS also keeps one
/// per sender, so this checks the outcome, not which mechanism chose); B is rotated once and everyone merges.
#[test]
fn u12_the_admin_commits_only_the_newest_update_of_a_member() {
    let (_da, _db, _dc, a, b, c) = open3("u12");
    let g = group(&a, &b, &c);
    make_due(&b, &g);
    let t0 = now();
    let up1 = b.self_update_if_due(&g, t0).unwrap().unwrap();
    b.group_op_done(&g, &up1.envelope_id, true).unwrap();
    for x in [&a, &c] {
        assert!(matches!(
            deliver(x, &up1.message),
            Incoming::UpdateRequested { .. }
        ));
    }
    b.expire_stale_updates(t0 + UPDATE_PROPOSAL_EXPIRY_SECONDS + 1)
        .unwrap();
    let up2 = b
        .self_update_if_due(&g, t0 + SELF_UPDATE_RETRY_SECONDS)
        .unwrap()
        .unwrap();
    assert_eq!(up2.op, "update");
    b.group_op_done(&g, &up2.envelope_id, true).unwrap();
    for x in [&a, &c] {
        assert!(matches!(
            deliver(x, &up2.message),
            Incoming::UpdateRequested { .. }
        ));
    }
    let commit = a.group_commit_pending(&g).unwrap();
    let change = a
        .group_op_done(&g, &commit.envelope_id, true)
        .unwrap()
        .unwrap();
    assert_eq!(
        change
            .rotated
            .iter()
            .filter(|k| **k == b.public_key())
            .count(),
        1
    );
    for x in [&b, &c] {
        assert!(matches!(
            deliver(x, &commit.message),
            Incoming::GroupChanged(_)
        ));
    }
    send(&b, &[&a, &c], &g, b"rotated once");
}

/// A member removed while it has own parked Update proposals processes its removal cleanly.
#[test]
fn u13_removal_with_own_parked_updates() {
    let (_da, _db, _dc, a, b, c) = open3("u13");
    let g = group(&a, &b, &c);
    make_due(&b, &g);
    let up = b.self_update_if_due(&g, now()).unwrap().unwrap();
    b.group_op_done(&g, &up.envelope_id, false).unwrap(); // refused: parked
    let rm = a.group_remove(&g, &[b.public_key()]).unwrap();
    a.group_op_done(&g, &rm.envelope_id, true).unwrap().unwrap();
    assert!(matches!(
        deliver(&b, &rm.message),
        Incoming::GroupChanged(_)
    ));
    assert!(b.encrypt(&g, b"removed").is_err());
    assert!(matches!(
        deliver(&c, &rm.message),
        Incoming::GroupChanged(_)
    ));
}

/// The fallback clock belongs to the member's own leaf. An admin Commit that does not
/// rotate the member (here the admin's own rotation while the member's proposals found no admin online) does not
/// reset it: the member still reaches its fallback 48 h after its first attempt.
#[test]
fn u14_an_admin_commit_that_does_not_rotate_the_member_keeps_its_clock() {
    let (_da, _db, _dc, a, b, c) = open3("u14");
    let g = group(&a, &b, &c);
    make_due(&b, &g);
    let t0 = now();
    let mut t = t0;
    let mut admin_committed = false;
    while t < t0 + UPDATE_FALLBACK_SECONDS {
        let up = b.self_update_if_due(&g, t).unwrap().expect("due");
        assert_eq!(up.op, "update");
        b.group_op_done(&g, &up.envelope_id, false).unwrap(); // refused: no admin online
        if !admin_committed && t >= t0 + 24 * 60 * 60 {
            // The admin comes online briefly and commits its own rotation; B's proposals never reached it.
            let rot = a.group_self_update(&g).unwrap();
            let change = a
                .group_op_done(&g, &rot.envelope_id, true)
                .unwrap()
                .unwrap();
            assert!(!change.rotated.contains(&b.public_key()));
            for x in [&b, &c] {
                assert!(matches!(
                    deliver(x, &rot.message),
                    Incoming::GroupChanged(_)
                ));
            }
            admin_committed = true;
        }
        t += SELF_UPDATE_RETRY_SECONDS;
    }
    assert!(admin_committed);
    let fb = b.self_update_if_due(&g, t).unwrap().unwrap();
    assert_eq!(
        fb.op, "commit",
        "48 h after B's first attempt, despite the admin's Commit"
    );
}
