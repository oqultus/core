//! Post-compromise security: periodic own-leaf rotation in 1:1 conversations, profile 0.3.
//!
//! * P1 a 1:1 path-only self-update goes through the two-phase path; the peer accepts it; both keep talking;
//! * P2 the peer gets no inbox event for it (nothing the user should see);
//! * P3 PCS: a copy of the device state taken BEFORE the rotation cannot read what is sent after it;
//! * P4 due by age (7 days), never two own Commits at once, and the accept resets the leaf state;
//! * P5 due by count (1,000 own messages), and only own messages count;
//! * P6 1:1 rotation is OFF until enabled, and a group chat member that is not an admin never commits;
//! * P7 both peers due at once: the relay epoch gate accepts one, the other is refused, backs off, converges;
//! * P3 also has its negative control: when only the PEER rotates, the stolen state follows (A heals only through
//!   its own rotation), so the test can tell a break from a pass.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::PathBuf;

use securecore_core::pcs::{
    jitter_seconds, SELF_UPDATE_MAX_AGE_SECONDS, SELF_UPDATE_MAX_MESSAGES,
    SELF_UPDATE_RETRY_SECONDS,
};
use securecore_core::Incoming;
use securecore_store::{Delivery, Device};

struct TempDb(PathBuf);

impl TempDb {
    fn new(tag: &str) -> Self {
        let mut p = std::env::temp_dir();
        let nonce: u64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        p.push(format!(
            "securecore-pcs-{tag}-{}-{nonce}.sqlite",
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

fn pair(a: &Device, b: &Device) -> Vec<u8> {
    let kp = b.new_key_packages(1).unwrap().remove(0);
    let created = a.create_group_with_peer(&kp, &b.public_key()).unwrap();
    b.expect_peer(&a.public_key()).unwrap();
    assert!(matches!(
        b.process_incoming(&created.welcome).unwrap(),
        Incoming::Joined { .. }
    ));
    created.group_id
}

fn send(from: &Device, to: &Device, group: &[u8], text: &[u8]) {
    let ct = from.encrypt(group, text).unwrap();
    match to.process_incoming(&ct).unwrap() {
        Incoming::Application {
            plaintext, sender, ..
        } => {
            assert_eq!(plaintext, text);
            assert_eq!(sender, from.public_key());
        }
        other => panic!("expected Application, got {other:?}"),
    }
}

/// A rotates its leaf in the 1:1 group and the relay accepts it; B processes the Commit.
fn rotate(a: &Device, b: &Device, group: &[u8]) {
    a.set_direct_rotation(true).unwrap();
    let op = a.group_self_update(group).unwrap();
    assert_eq!(op.op, "commit");
    assert!(a
        .group_op_done(group, &op.envelope_id, true)
        .unwrap()
        .is_some());
    match b.process_incoming(&op.message).unwrap() {
        Incoming::GroupChanged(c) => {
            assert_eq!(c.committer, a.public_key());
            assert!(c.added.is_empty() && c.removed.is_empty());
            assert_eq!(c.members_after.len(), 2);
            assert_eq!(c.epoch, a.group_epoch(group).unwrap());
        }
        other => panic!("expected GroupChanged, got {other:?}"),
    }
}

#[test]
fn p1_one_to_one_self_update_round_trip() {
    let (da, db) = (TempDb::new("a"), TempDb::new("b"));
    let (a, b) = (Device::open(&da.0).unwrap(), Device::open(&db.0).unwrap());
    let g = pair(&a, &b);
    send(&a, &b, &g, b"before");
    let epoch = a.group_epoch(&g).unwrap();
    rotate(&a, &b, &g);
    assert_eq!(a.group_epoch(&g).unwrap(), epoch + 1);
    assert_eq!(b.group_epoch(&g).unwrap(), epoch + 1);
    send(&a, &b, &g, b"after, from A");
    send(&b, &a, &g, b"after, from B");
    // B can rotate too.
    rotate(&b, &a, &g);
    send(&a, &b, &g, b"after both");
}

#[test]
fn p2_the_peer_gets_no_inbox_event_for_a_rotation() {
    let (da, db) = (TempDb::new("a"), TempDb::new("b"));
    let (a, b) = (Device::open(&da.0).unwrap(), Device::open(&db.0).unwrap());
    let g = pair(&a, &b);
    a.set_direct_rotation(true).unwrap();
    let op = a.group_self_update(&g).unwrap();
    a.group_op_done(&g, &op.envelope_id, true).unwrap();
    let d = b
        .process_envelope("env-rotation", &[&op.message], Some(&a.public_key()))
        .remove(0);
    assert!(
        matches!(d, Delivery::Processed(Incoming::GroupChanged(_), _)),
        "{d:?}"
    );
    assert!(
        b.inbox().unwrap().is_empty(),
        "a 1:1 key rotation must not reach the user's inbox"
    );
}

/// The stolen copy of A taken before A's rotation: it receives EVERYTHING A receives afterwards (the relay serves
/// both), including A's own rotation Commit, and still cannot read what B sends after the rotation.
#[test]
fn p3_a_state_copied_before_the_rotation_cannot_read_after_it() {
    let (da, db, stolen) = (TempDb::new("a"), TempDb::new("b"), TempDb::new("a-stolen"));
    let (a, b) = (Device::open(&da.0).unwrap(), Device::open(&db.0).unwrap());
    let g = pair(&a, &b);
    send(&b, &a, &g, b"before the theft");
    drop(a); // checkpoints the WAL into the file
    std::fs::copy(&da.0, &stolen.0).unwrap();
    let (a, thief) = (
        Device::open(&da.0).unwrap(),
        Device::open(&stolen.0).unwrap(),
    );
    // Control: before A rotates, the stolen state reads B's traffic.
    let ct0 = b.encrypt(&g, b"old epoch").unwrap();
    assert!(matches!(
        thief.process_incoming(&ct0),
        Ok(Incoming::Application { .. })
    ));
    assert!(matches!(
        a.process_incoming(&ct0),
        Ok(Incoming::Application { .. })
    ));
    // A rotates; the relay accepts; B merges; the thief is handed A's Commit too.
    a.set_direct_rotation(true).unwrap();
    let op = a.group_self_update(&g).unwrap();
    a.group_op_done(&g, &op.envelope_id, true).unwrap();
    assert!(matches!(
        b.process_incoming(&op.message).unwrap(),
        Incoming::GroupChanged(_)
    ));
    // A's UpdatePath has no ciphertext for A's own leaf, and the stolen state did not make that Commit (it holds no
    // pending own Commit), so it cannot process it and has no way into the new epoch.
    let old_epoch = thief.group_epoch(&g).unwrap();
    assert!(
        thief.process_incoming(&op.message).is_err(),
        "the stolen state must not advance with A's own Commit"
    );
    assert_eq!(thief.group_epoch(&g).unwrap(), old_epoch);
    for text in [&b"after the rotation"[..], b"and again"] {
        let ct = b.encrypt(&g, text).unwrap();
        let stolen_read = thief.process_incoming(&ct);
        assert!(
            !matches!(&stolen_read, Ok(Incoming::Application { plaintext, .. }) if plaintext.as_slice() == text),
            "PCS broken: the pre-rotation state read a post-rotation message"
        );
        match a.process_incoming(&ct).unwrap() {
            Incoming::Application { plaintext, .. } => assert_eq!(plaintext, text.to_vec()),
            other => panic!("{other:?}"),
        }
    }
}

/// Negative control for P3: if only B rotates, the stolen copy of A FOLLOWS (B's UpdatePath is encrypted to A's
/// unchanged leaf key) and reads B's next message. This is why A must rotate its own leaf, and it shows P3 can fail.
#[test]
fn p3_control_a_peer_rotation_alone_does_not_heal_a_stolen_state() {
    let (da, db, stolen) = (TempDb::new("a"), TempDb::new("b"), TempDb::new("a-stolen"));
    let (a, b) = (Device::open(&da.0).unwrap(), Device::open(&db.0).unwrap());
    let g = pair(&a, &b);
    drop(a);
    std::fs::copy(&da.0, &stolen.0).unwrap();
    let (a, thief) = (
        Device::open(&da.0).unwrap(),
        Device::open(&stolen.0).unwrap(),
    );
    let op = {
        b.set_direct_rotation(true).unwrap();
        b.group_self_update(&g)
    }
    .unwrap();
    b.group_op_done(&g, &op.envelope_id, true).unwrap();
    assert!(matches!(
        a.process_incoming(&op.message).unwrap(),
        Incoming::GroupChanged(_)
    ));
    assert!(matches!(
        thief.process_incoming(&op.message).unwrap(),
        Incoming::GroupChanged(_)
    ));
    let ct = b.encrypt(&g, b"readable by the stolen state").unwrap();
    match thief.process_incoming(&ct).unwrap() {
        Incoming::Application { plaintext, .. } => {
            assert_eq!(plaintext, b"readable by the stolen state".to_vec())
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn p4_due_by_age_with_jitter_never_twice_backoff_and_reset() {
    let (da, db) = (TempDb::new("a"), TempDb::new("b"));
    let (a, b) = (Device::open(&da.0).unwrap(), Device::open(&db.0).unwrap());
    let g = pair(&a, &b);
    a.set_direct_rotation(true).unwrap();
    let t0 = a.own_leaf_state(&g).unwrap().rotated_at_s;
    let due = t0 + SELF_UPDATE_MAX_AGE_SECONDS + jitter_seconds(&a.public_key(), &g);
    assert!(
        a.self_update_if_due(&g, t0).unwrap().is_none(),
        "fresh leaf"
    );
    assert!(
        a.self_update_if_due(&g, due - 1).unwrap().is_none(),
        "jitter is part of the age trigger"
    );
    let op = a
        .self_update_if_due(&g, due)
        .unwrap()
        .expect("due after 7 days + jitter");
    // Never two own Commits at once.
    assert!(a
        .self_update_if_due(&g, due + 2 * SELF_UPDATE_RETRY_SECONDS)
        .unwrap()
        .is_none());
    // Refused by the relay: not reset, and no new attempt for an hour (sends are not held on a doomed Commit).
    a.group_op_done(&g, &op.envelope_id, false).unwrap();
    assert!(
        a.self_update_if_due(&g, due + 1).unwrap().is_none(),
        "backoff after a refused attempt"
    );
    let op2 = a
        .self_update_if_due(&g, due + SELF_UPDATE_RETRY_SECONDS)
        .unwrap()
        .expect("retried after the backoff");
    a.group_op_done(&g, &op2.envelope_id, true).unwrap();
    assert!(matches!(
        b.process_incoming(&op2.message).unwrap(),
        Incoming::GroupChanged(_)
    ));
    let after = a.own_leaf_state(&g).unwrap();
    assert!(after.rotated_at_s >= t0);
    assert_eq!(after.messages_since, 0);
    assert!(
        a.self_update_if_due(&g, after.rotated_at_s + 2 * SELF_UPDATE_RETRY_SECONDS)
            .unwrap()
            .is_none(),
        "reset by the accept"
    );
}

#[test]
fn p5_due_by_count_counts_only_own_messages() {
    let (da, db) = (TempDb::new("a"), TempDb::new("b"));
    let (a, b) = (Device::open(&da.0).unwrap(), Device::open(&db.0).unwrap());
    let g = pair(&a, &b);
    a.set_direct_rotation(true).unwrap();
    let t0 = a.own_leaf_state(&g).unwrap().rotated_at_s;
    for i in 0..SELF_UPDATE_MAX_MESSAGES - 1 {
        send(&a, &b, &g, format!("m{i}").as_bytes());
    }
    // Messages A receives do not count toward A's rotation.
    for i in 0..5 {
        send(&b, &a, &g, format!("from b {i}").as_bytes());
    }
    assert_eq!(
        a.own_leaf_state(&g).unwrap().messages_since,
        SELF_UPDATE_MAX_MESSAGES - 1
    );
    assert!(a.self_update_if_due(&g, t0).unwrap().is_none());
    send(&a, &b, &g, b"the thousandth");
    assert!(
        a.self_update_if_due(&g, t0).unwrap().is_some(),
        "due after 1,000 own messages"
    );
}

#[test]
fn p6_one_to_one_rotation_is_off_until_enabled() {
    let (da, db) = (TempDb::new("a"), TempDb::new("b"));
    let (a, b) = (Device::open(&da.0).unwrap(), Device::open(&db.0).unwrap());
    let g = pair(&a, &b);
    let far = a.own_leaf_state(&g).unwrap().rotated_at_s + 10 * SELF_UPDATE_MAX_AGE_SECONDS;
    assert!(
        a.self_update_if_due(&g, far).unwrap().is_none(),
        "off by default (relay epoch gate)"
    );
    assert!(
        a.group_self_update(&g).is_err(),
        "the manual rotation is gated too"
    );
    a.set_direct_rotation(true).unwrap();
    assert!(a.self_update_if_due(&g, far).unwrap().is_some());
}

/// Both peers due at the same time. The relay's epoch gate accepts the first Commit for the epoch and
/// refuses the second; the loser drops its own, merges the winner's, and both stay on ONE epoch.
#[test]
fn p7_both_peers_due_at_once_converge_through_the_epoch_gate() {
    let (da, db) = (TempDb::new("a"), TempDb::new("b"));
    let (a, b) = (Device::open(&da.0).unwrap(), Device::open(&db.0).unwrap());
    let g = pair(&a, &b);
    a.set_direct_rotation(true).unwrap();
    b.set_direct_rotation(true).unwrap();
    let far = a
        .own_leaf_state(&g)
        .unwrap()
        .rotated_at_s
        .max(b.own_leaf_state(&g).unwrap().rotated_at_s)
        + 2 * SELF_UPDATE_MAX_AGE_SECONDS;
    let epoch = a.group_epoch(&g).unwrap();
    let op_a = a.self_update_if_due(&g, far).unwrap().unwrap();
    let op_b = b.self_update_if_due(&g, far).unwrap().unwrap();
    assert_eq!((op_a.epoch, op_b.epoch), (epoch, epoch));
    // Relay model: one accepted Commit per (group, epoch); A's arrives first.
    a.group_op_done(&g, &op_a.envelope_id, true).unwrap();
    b.group_op_done(&g, &op_b.envelope_id, false).unwrap();
    assert!(matches!(
        b.process_incoming(&op_a.message).unwrap(),
        Incoming::GroupChanged(_)
    ));
    assert_eq!(a.group_epoch(&g).unwrap(), epoch + 1);
    assert_eq!(b.group_epoch(&g).unwrap(), epoch + 1);
    assert_eq!(
        a.group_epoch_authenticator(&g).unwrap(),
        b.group_epoch_authenticator(&g).unwrap()
    );
    send(&a, &b, &g, b"still one conversation");
    send(&b, &a, &g, b"yes");
    // B, still due, retries after its backoff and wins the next epoch.
    let op_b2 = b
        .self_update_if_due(&g, far + SELF_UPDATE_RETRY_SECONDS)
        .unwrap()
        .unwrap();
    b.group_op_done(&g, &op_b2.envelope_id, true).unwrap();
    assert!(matches!(
        a.process_incoming(&op_b2.message).unwrap(),
        Incoming::GroupChanged(_)
    ));
    assert_eq!(
        a.group_epoch_authenticator(&g).unwrap(),
        b.group_epoch_authenticator(&g).unwrap()
    );
}

/// Group chats (option C'): on the PCS schedule an effective admin commits a path-only rotation; a member that is
/// not an admin proposes an Update instead (`gu`), which an online admin commits. Full flows: pcs_member_updates.rs.
#[test]
fn p8_in_a_group_chat_the_admin_commits_and_a_member_proposes() {
    let (da, db, dc) = (TempDb::new("a"), TempDb::new("b"), TempDb::new("c"));
    let (a, b, c) = (
        Device::open(&da.0).unwrap(),
        Device::open(&db.0).unwrap(),
        Device::open(&dc.0).unwrap(),
    );
    let invites = vec![
        (b.new_key_packages(1).unwrap().remove(0), b.public_key()),
        (c.new_key_packages(1).unwrap().remove(0), c.public_key()),
    ];
    let create = a.create_group_chat(&invites).unwrap();
    let g = create.group_id.clone();
    a.group_op_done(&g, &create.envelope_id, true).unwrap();
    b.expect_peer(&a.public_key()).unwrap();
    assert!(matches!(
        b.process_incoming(&create.message).unwrap(),
        Incoming::Joined {
            group_chat: true,
            ..
        }
    ));
    let far = 10 * SELF_UPDATE_MAX_AGE_SECONDS + a.own_leaf_state(&g).unwrap().rotated_at_s;
    assert_eq!(
        b.self_update_if_due(&g, far).unwrap().unwrap().op,
        "update",
        "a member proposes"
    );
    assert_eq!(
        a.self_update_if_due(&g, far).unwrap().unwrap().op,
        "commit",
        "the admin commits"
    );
}

/// P7, the other order: A's Commit reaches B BEFORE the relay's refusal of B's own. Merging A's Commit drops B's
/// pending one; the late refusal is then a no-op; both stay on one epoch.
#[test]
fn p7b_the_winners_commit_arriving_first_drops_the_losers_pending_one() {
    let (da, db) = (TempDb::new("a"), TempDb::new("b"));
    let (a, b) = (Device::open(&da.0).unwrap(), Device::open(&db.0).unwrap());
    let g = pair(&a, &b);
    a.set_direct_rotation(true).unwrap();
    b.set_direct_rotation(true).unwrap();
    let far = a
        .own_leaf_state(&g)
        .unwrap()
        .rotated_at_s
        .max(b.own_leaf_state(&g).unwrap().rotated_at_s)
        + 2 * SELF_UPDATE_MAX_AGE_SECONDS;
    let op_a = a.self_update_if_due(&g, far).unwrap().unwrap();
    let op_b = b.self_update_if_due(&g, far).unwrap().unwrap();
    a.group_op_done(&g, &op_a.envelope_id, true).unwrap();
    assert!(matches!(
        b.process_incoming(&op_a.message).unwrap(),
        Incoming::GroupChanged(_)
    ));
    assert!(
        b.group_op_done(&g, &op_b.envelope_id, false)
            .unwrap()
            .is_none(),
        "late refusal is a no-op"
    );
    assert_eq!(
        a.group_epoch_authenticator(&g).unwrap(),
        b.group_epoch_authenticator(&g).unwrap()
    );
    send(&b, &a, &g, b"one conversation");
}
