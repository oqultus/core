//! Group chats (profile 0.3) on the host: persistent devices, and a model of
//! the relay Delivery Service (epoch gate, roster, per-recipient FIFO) that
//! follows design §4. Every device call is what the apps make over UniFFI.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::needless_range_loop,
    clippy::type_complexity,
    missing_docs
)]

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;

use securecore_core::group::MAX_GROUP_MEMBERS;
use securecore_core::{message_epoch_and_type, Error, Incoming};
use securecore_store::{Delivery, Device, GroupOp, Pending};

struct TempDb(PathBuf);

impl TempDb {
    fn new(tag: &str) -> Self {
        let mut p = std::env::temp_dir();
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // A process-wide counter too: parallel tests can create the same tag in the same nanosecond.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        p.push(format!(
            "securecore-groups-{tag}-{}-{nonce}-{n}.sqlite",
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

struct Peer {
    db: TempDb,
    d: Device,
    key: Vec<u8>,
    /// Application plaintexts received, in order.
    got: Vec<Vec<u8>>,
    /// Group events received (inbox kind "group"), as JSON strings.
    events: Vec<String>,
}

fn peer(tag: &str) -> Peer {
    let db = TempDb::new(tag);
    let d = Device::open(&db.0).unwrap();
    let key = d.public_key();
    Peer {
        db,
        d,
        key,
        got: Vec::new(),
        events: Vec::new(),
    }
}

impl Peer {
    fn kp(&self) -> (Vec<u8>, Vec<u8>) {
        (
            self.d.new_key_packages(1).unwrap().remove(0),
            self.key.clone(),
        )
    }

    fn drain(&mut self) {
        let items = self.d.inbox().unwrap();
        let mut done = Vec::new();
        for i in items {
            if i.kind == "app" {
                self.got.push(i.plaintext);
            } else {
                self.events.push(String::from_utf8(i.plaintext).unwrap());
            }
            done.push(i.seq);
        }
        self.d.inbox_done(&done).unwrap();
    }

    fn restart(&mut self) {
        let d = Device::open(&self.db.0).unwrap();
        self.d = d;
    }
}

/// The relay model: one accepted Commit per (group, epoch), a roster per
/// group, per-recipient FIFO queues of (row id, item, relay sender).
#[derive(Default)]
struct Ds {
    epoch: HashMap<Vec<u8>, u64>,
    roster: HashMap<Vec<u8>, Vec<Vec<u8>>>,
    queue: HashMap<Vec<u8>, VecDeque<(String, Vec<u8>, Vec<u8>)>>,
    answered: HashMap<String, bool>,
    seq: u64,
}

impl Ds {
    fn push(&mut self, to: &[u8], item: Vec<u8>, from: &[u8]) {
        self.seq += 1;
        let id = format!("row{}", self.seq);
        self.queue
            .entry(to.to_vec())
            .or_default()
            .push_back((id, item, from.to_vec()));
    }

    /// Send an own operation the way the app does (gcreate / gcommit / gsend).
    fn send_op(&mut self, from: &[u8], op: &GroupOp) -> bool {
        if let Some(a) = self.answered.get(&op.envelope_id) {
            return *a;
        }
        let ok = match op.op.as_str() {
            "create" => {
                if self.epoch.contains_key(&op.group_id) {
                    false
                } else {
                    self.epoch.insert(op.group_id.clone(), op.epoch);
                    self.roster.insert(op.group_id.clone(), op.members.clone());
                    for m in op.members.iter().filter(|m| m.as_slice() != from) {
                        self.push(m, op.message.clone(), from);
                    }
                    true
                }
            }
            "commit" => {
                let (epoch, ct) = message_epoch_and_type(&op.message).unwrap();
                assert_eq!(ct, 3, "gcommit carries a commit");
                let roster = self.roster[&op.group_id].clone();
                if !roster.iter().any(|m| m.as_slice() == from) || epoch != self.epoch[&op.group_id]
                {
                    false
                } else {
                    for m in roster.iter().filter(|m| m.as_slice() != from) {
                        self.push(m, op.message.clone(), from);
                    }
                    if let Some(w) = &op.welcome {
                        for m in &op.added {
                            self.push(m, w.clone(), from);
                        }
                    }
                    *self.epoch.get_mut(&op.group_id).unwrap() += 1;
                    self.roster.insert(op.group_id.clone(), op.members.clone());
                    true
                }
            }
            "leave" => {
                self.gsend(from, &op.group_id, &op.message);
                true
            }
            other => panic!("unknown op {other}"),
        };
        self.answered.insert(op.envelope_id.clone(), ok);
        ok
    }

    fn gsend(&mut self, from: &[u8], group: &[u8], msg: &[u8]) {
        let roster = self.roster[group].clone();
        assert!(
            roster.iter().any(|m| m.as_slice() == from),
            "sender not in roster"
        );
        for m in roster.iter().filter(|m| m.as_slice() != from) {
            self.push(m, msg.to_vec(), from);
        }
    }

    /// Deliver everything queued for `p`, oldest first, with the shared ack
    /// policy: an item stays queued only if its outcome is Held.
    fn deliver(&mut self, p: &mut Peer) -> Vec<Delivery> {
        let mut out = Vec::new();
        while let Some((id, item, from)) = self.queue.get_mut(&p.key).and_then(VecDeque::pop_front)
        {
            let d = p.d.process_envelope(&id, &[&item], Some(&from)).remove(0);
            if matches!(d, Delivery::Held(_)) {
                self.queue
                    .get_mut(&p.key)
                    .unwrap()
                    .push_front((id, item, from));
                out.push(d);
                break;
            }
            out.push(d);
        }
        p.drain();
        out
    }
}

/// Send an own op and report the relay's answer back to the core.
fn run(ds: &mut Ds, p: &mut Peer, op: &GroupOp) -> bool {
    let ok = ds.send_op(&p.key, op);
    p.d.group_op_done(&op.group_id, &op.envelope_id, ok)
        .unwrap();
    p.drain();
    ok
}

fn contacts(all: &[&Peer]) {
    for a in all {
        for b in all {
            if a.key != b.key {
                a.d.expect_peer(&b.key).unwrap();
            }
        }
    }
}

fn send(ds: &mut Ds, p: &Peer, group: &[u8], text: &[u8]) {
    let m = p.d.encrypt(group, text).unwrap();
    ds.gsend(&p.key, group, &m);
}

fn rejected(ds: &[Delivery]) -> usize {
    ds.iter()
        .filter(|d| matches!(d, Delivery::Rejected(_)))
        .count()
}

/// A (admin), B, C, D: create, everyone joins, messages reach everyone.
fn four() -> (Ds, Vec<Peer>, Vec<u8>) {
    let mut ps: Vec<Peer> = ["a", "b", "c", "d"].iter().map(|t| peer(t)).collect();
    contacts(&ps.iter().collect::<Vec<_>>());
    let invites: Vec<_> = ps[1..].iter().map(Peer::kp).collect();
    let op = ps[0].d.create_group_chat(&invites).unwrap();
    assert_eq!(op.op, "create");
    assert_eq!(op.members.len(), 4);
    let mut ds = Ds::default();
    let g = op.group_id.clone();
    assert!(run(&mut ds, &mut ps[0], &op));
    for p in ps[1..].iter_mut() {
        let out = ds.deliver(p);
        assert!(
            matches!(
                &out[..],
                [Delivery::Processed(
                    Incoming::Joined {
                        group_chat: true,
                        ..
                    },
                    _
                )]
            ),
            "{out:?}"
        );
        assert!(p.events[0].contains("\"t\":\"joined\""));
    }
    (ds, ps, g)
}

#[test]
fn create_message_and_verify_four_members() {
    let (mut ds, mut ps, g) = four();
    let auth = ps[0].d.group_epoch_authenticator(&g).unwrap();
    for p in &ps {
        let info = p.d.group_info(&g).unwrap();
        assert!(info.group_chat && info.active);
        assert_eq!(info.members.len(), 4);
        assert_eq!(info.effective_admins, vec![ps[0].key.clone()]);
        assert_eq!(p.d.group_epoch_authenticator(&g).unwrap(), auth);
        assert!(p.d.pending_group_ops().unwrap().is_empty());
    }
    send(&mut ds, &ps[2], &g, b"hello from c");
    for i in [0, 1, 3] {
        ds.deliver(&mut ps[i]);
        assert_eq!(ps[i].got, vec![b"hello from c".to_vec()]);
    }
    // A group chat is never a 1:1 conversation.
    assert_eq!(ps[0].d.conversation_for(&ps[1].key).unwrap(), None);
}

#[test]
fn non_contact_inviter_is_held_until_accepted() {
    let mut a = peer("a");
    let mut b = peer("b");
    let mut c = peer("c");
    // A knows B and C; C does NOT know A yet.
    a.d.expect_peer(&b.key).unwrap();
    a.d.expect_peer(&c.key).unwrap();
    b.d.expect_peer(&a.key).unwrap();
    let op = a.d.create_group_chat(&[b.kp(), c.kp()]).unwrap();
    let mut ds = Ds::default();
    assert!(run(&mut ds, &mut a, &op));
    send(&mut ds, &a, &op.group_id, b"early");
    let out = ds.deliver(&mut c);
    assert!(
        matches!(out[0], Delivery::Pending(Pending::Invitation { .. })),
        "{out:?}"
    );
    assert!(
        matches!(out[1], Delivery::Pending(Pending::EarlyMessage { .. })),
        "{out:?}"
    );
    let held = c.d.pending_invitations().unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].inviter, a.key);
    // Accepting the inviter joins and releases the early message.
    c.d.expect_peer(&a.key).unwrap();
    c.drain();
    assert_eq!(c.got, vec![b"early".to_vec()]);
    ds.deliver(&mut b);
    assert_eq!(b.got, vec![b"early".to_vec()]);
}

#[test]
fn admin_adds_member_who_reads_only_from_then_on() {
    let (mut ds, mut ps, g) = four();
    send(&mut ds, &ps[1], &g, b"before e");
    let mut e = peer("e");
    contacts(&[&ps[0], &e]);
    let op = ps[0].d.group_add(&g, &[e.kp()]).unwrap();
    assert_eq!(op.added, vec![e.key.clone()]);
    // While the Commit waits for the relay, the admin sends nothing.
    assert!(ps[0].d.encrypt(&g, b"x").is_err());
    assert!(run(&mut ds, &mut ps[0], &op));
    assert!(ps[0].events.iter().any(|e| e.contains("\"t\":\"changed\"")));
    let out = ds.deliver(&mut e);
    assert!(
        matches!(&out[..], [Delivery::Processed(Incoming::Joined { .. }, _)]),
        "{out:?}"
    );
    for p in ps[1..].iter_mut() {
        ds.deliver(p);
        assert_eq!(p.d.group_info(&g).unwrap().members.len(), 5);
    }
    send(&mut ds, &ps[3], &g, b"after e");
    ds.deliver(&mut e);
    assert_eq!(e.got, vec![b"after e".to_vec()]);
    let auth = ps[0].d.group_epoch_authenticator(&g).unwrap();
    assert_eq!(e.d.group_epoch_authenticator(&g).unwrap(), auth);
}

#[test]
fn non_admin_cannot_add_or_remove() {
    let (_ds, ps, g) = four();
    let e = peer("e");
    assert!(matches!(
        ps[1].d.group_add(&g, &[e.kp()]),
        Err(Error::Refused(_))
    ));
    assert!(matches!(
        ps[1].d.group_remove(&g, &[ps[2].key.clone()]),
        Err(Error::Refused(_))
    ));
    // Nothing was left pending.
    assert!(ps[1].d.pending_group_ops().unwrap().is_empty());
    assert!(!ps[1].d.group_info(&g).unwrap().commit_pending);
}

#[test]
fn removed_member_cannot_read_the_next_epoch() {
    let (mut ds, mut ps, g) = four();
    let op = ps[0].d.group_remove(&g, &[ps[2].key.clone()]).unwrap();
    assert!(run(&mut ds, &mut ps[0], &op));
    let out = ds.deliver(&mut ps[2]);
    match &out[..] {
        [Delivery::Processed(Incoming::GroupChanged(c), _)] => {
            assert_eq!(c.removed, vec![ps[2].key.clone()])
        }
        other => panic!("{other:?}"),
    }
    assert!(!ps[2].d.group_info(&g).unwrap().active);
    assert!(ps[2].d.encrypt(&g, b"still here?").is_err());
    for i in [1, 3] {
        ds.deliver(&mut ps[i]);
        assert_eq!(ps[i].d.group_info(&g).unwrap().members.len(), 3);
    }
    // The relay roster no longer has C; even if a malicious relay forwards
    // the next message to C, C cannot decrypt it.
    let m = ps[1].d.encrypt(&g, b"secret after removal").unwrap();
    ds.gsend(&ps[1].key, &g, &m);
    ds.push(&ps[2].key.clone(), m, &ps[1].key.clone());
    let out = ds.deliver(&mut ps[2]);
    assert_eq!(rejected(&out), 1, "{out:?}");
    assert!(ps[2].got.is_empty());
    for i in [0, 3] {
        ds.deliver(&mut ps[i]);
        assert_eq!(ps[i].got, vec![b"secret after removal".to_vec()]);
    }
}

#[test]
fn leave_is_committed_by_any_member() {
    let (mut ds, mut ps, g) = four();
    let op = ps[3].d.group_leave(&g).unwrap();
    assert!(run(&mut ds, &mut ps[3], &op));
    assert!(!ps[3].d.group_info(&g).unwrap().active);
    assert!(ps[3].d.encrypt(&g, b"x").is_err());
    for i in 0..3 {
        let out = ds.deliver(&mut ps[i]);
        assert!(
            matches!(
                &out[..],
                [Delivery::Processed(Incoming::LeaveRequested { .. }, _)]
            ),
            "{out:?}"
        );
    }
    // B (not an admin) commits the leave.
    let op = ps[1].d.group_commit_leaves(&g).unwrap();
    assert_eq!(op.members.len(), 3);
    assert!(run(&mut ds, &mut ps[1], &op));
    for i in [0, 2, 3] {
        ds.deliver(&mut ps[i]);
    }
    for i in 0..3 {
        assert_eq!(ps[i].d.group_info(&g).unwrap().members.len(), 3);
    }
    assert!(!ps[3].d.group_info(&g).unwrap().active);
}

#[test]
fn admin_leaving_hands_admin_to_lowest_leaf() {
    let (mut ds, mut ps, g) = four();
    let op = ps[0].d.group_leave(&g).unwrap();
    assert!(run(&mut ds, &mut ps[0], &op));
    for i in 1..4 {
        ds.deliver(&mut ps[i]);
    }
    let op = ps[2].d.group_commit_leaves(&g).unwrap();
    assert!(run(&mut ds, &mut ps[2], &op));
    for i in [0, 1, 3] {
        ds.deliver(&mut ps[i]);
    }
    let info = ps[1].d.group_info(&g).unwrap();
    assert_eq!(info.members.len(), 3);
    assert_eq!(info.effective_admins.len(), 1);
    // The fallback admin (lowest leaf) is the same on every device and can add.
    let admin = info.effective_admins[0].clone();
    for i in 1..4 {
        assert_eq!(
            ps[i].d.group_info(&g).unwrap().effective_admins,
            vec![admin.clone()]
        );
    }
    let idx = (1..4).find(|i| ps[*i].key == admin).unwrap();
    let e = peer("e");
    contacts(&[&ps[idx], &e]);
    assert!(ps[idx].d.group_add(&g, &[e.kp()]).is_ok());
}

#[test]
fn concurrent_commits_one_wins_loser_reruns() {
    let (mut ds, mut ps, g) = four();
    let mut e = peer("e");
    contacts(&[&ps[0], &e]);
    // Same epoch: B rotates its keys, A adds E. The relay sees B's first.
    let b_op = ps[1].d.group_self_update(&g).unwrap();
    let a_op = ps[0].d.group_add(&g, &[e.kp()]).unwrap();
    assert_eq!(b_op.epoch, a_op.epoch);
    assert!(run(&mut ds, &mut ps[1], &b_op));
    assert!(
        !run(&mut ds, &mut ps[0], &a_op),
        "second commit for the epoch must lose"
    );
    assert!(!ps[0].d.group_info(&g).unwrap().commit_pending);
    ds.deliver(&mut ps[0]);
    // A re-runs its action on the new epoch and wins this time.
    let a_op = ps[0].d.group_add(&g, &[e.kp()]).unwrap();
    assert!(run(&mut ds, &mut ps[0], &a_op));
    for i in 1..4 {
        ds.deliver(&mut ps[i]);
    }
    ds.deliver(&mut e);
    let auth = ps[0].d.group_epoch_authenticator(&g).unwrap();
    for p in ps.iter().chain([&e]) {
        assert_eq!(p.d.group_epoch_authenticator(&g).unwrap(), auth, "no fork");
    }
}

#[test]
fn commit_merged_from_another_while_own_pending_is_safe() {
    let (mut ds, mut ps, g) = four();
    let b_op = ps[1].d.group_self_update(&g).unwrap();
    let c_op = ps[2].d.group_self_update(&g).unwrap();
    assert!(run(&mut ds, &mut ps[2], &c_op));
    // B receives C's winning Commit BEFORE hearing the relay's answer.
    ds.deliver(&mut ps[1]);
    assert!(
        ps[1].d.pending_group_ops().unwrap().is_empty(),
        "obsolete own op dropped"
    );
    // The late conflict answer is a no-op.
    assert!(!ds.send_op(&ps[1].key, &b_op));
    assert_eq!(
        ps[1].d.group_op_done(&g, &b_op.envelope_id, false).unwrap(),
        None
    );
    assert_eq!(
        ps[1].d.group_epoch_authenticator(&g).unwrap(),
        ps[2].d.group_epoch_authenticator(&g).unwrap()
    );
}

#[test]
fn future_epoch_message_is_held_and_released() {
    let (mut ds, mut ps, g) = four();
    let op = ps[0].d.group_self_update(&g).unwrap();
    assert!(run(&mut ds, &mut ps[0], &op));
    ds.deliver(&mut ps[1]);
    // B (already at the new epoch) writes; a reordering relay gives D the
    // message before the Commit.
    let m = ps[1].d.encrypt(&g, b"new epoch").unwrap();
    let q = ds.queue.get_mut(&ps[3].key).unwrap();
    q.push_front((String::from("early-row"), m, ps[1].key.clone()));
    let out = ds.deliver(&mut ps[3]);
    assert!(
        matches!(out[0], Delivery::Pending(Pending::EarlyMessage { .. })),
        "{out:?}"
    );
    match &out[1] {
        Delivery::Processed(Incoming::GroupChanged(_), released) => {
            assert_eq!(released.delivered.len(), 1)
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(ps[3].got, vec![b"new epoch".to_vec()]);
}

#[test]
fn replayed_commit_and_wrong_relay_sender_are_rejected() {
    let (mut ds, mut ps, g) = four();
    let op = ps[0].d.group_self_update(&g).unwrap();
    assert!(run(&mut ds, &mut ps[0], &op));
    // M2: the relay claims the Commit came from B.
    let (id, item, _from) = ds.queue.get_mut(&ps[2].key).unwrap().pop_front().unwrap();
    let d = ps[2]
        .d
        .process_envelope(&id, &[&item], Some(&ps[1].key))
        .remove(0);
    assert!(
        matches!(d, Delivery::Rejected(Error::IdentityMismatch)),
        "{d:?}"
    );
    let d = ps[2]
        .d
        .process_envelope(&id, &[&item], Some(&ps[0].key))
        .remove(0);
    assert!(
        matches!(d, Delivery::Processed(Incoming::GroupChanged(_), _)),
        "{d:?}"
    );
    // Replay of the same Commit (past epoch handshake).
    let d = ps[2]
        .d
        .process_envelope("replay", &[&item], Some(&ps[0].key))
        .remove(0);
    assert!(matches!(d, Delivery::Rejected(_)), "{d:?}");
}

#[test]
fn crash_after_commit_resends_and_merges_once() {
    let (mut ds, mut ps, g) = four();
    let e = peer("e");
    contacts(&[&ps[0], &e]);
    let op = ps[0].d.group_add(&g, &[e.kp()]).unwrap();
    // The app dies before the relay answer reaches the core.
    assert!(ds.send_op(&ps[0].key, &op));
    ps[0].restart();
    let pending = ps[0].d.pending_group_ops().unwrap();
    assert_eq!(pending, vec![op.clone()]);
    // Re-send (idempotent), then the answer.
    assert!(ds.send_op(&ps[0].key, &pending[0]));
    let change = ps[0]
        .d
        .group_op_done(&g, &op.envelope_id, true)
        .unwrap()
        .unwrap();
    assert_eq!(change.added, vec![e.key.clone()]);
    assert_eq!(
        ps[0].d.group_op_done(&g, &op.envelope_id, true).unwrap(),
        None
    );
    assert_eq!(ps[0].d.group_info(&g).unwrap().members.len(), 5);
    ds.deliver(&mut ps[1]);
    assert_eq!(
        ps[0].d.group_epoch_authenticator(&g).unwrap(),
        ps[1].d.group_epoch_authenticator(&g).unwrap()
    );
}

#[test]
fn offline_member_catches_up_in_order_after_restart() {
    let (mut ds, mut ps, g) = four();
    // D is offline through: message, add E, message, remove B, message.
    send(&mut ds, &ps[1], &g, b"one");
    let e = peer("e");
    contacts(&[&ps[0], &e]);
    let op = ps[0].d.group_add(&g, &[e.kp()]).unwrap();
    assert!(run(&mut ds, &mut ps[0], &op));
    ds.deliver(&mut ps[1]);
    ds.deliver(&mut ps[2]);
    send(&mut ds, &ps[2], &g, b"two");
    let op = ps[0].d.group_remove(&g, &[ps[1].key.clone()]).unwrap();
    assert!(run(&mut ds, &mut ps[0], &op));
    ds.deliver(&mut ps[2]);
    send(&mut ds, &ps[2], &g, b"three");
    ps[3].restart();
    let out = ds.deliver(&mut ps[3]);
    assert_eq!(rejected(&out), 0, "{out:?}");
    assert_eq!(
        ps[3].got,
        vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]
    );
    let info = ps[3].d.group_info(&g).unwrap();
    assert_eq!(info.members.len(), 4);
    assert!(!info.members.contains(&ps[1].key));
}

#[test]
fn size_cap_is_enforced() {
    let a = peer("a");
    let others: Vec<Peer> = (0..MAX_GROUP_MEMBERS)
        .map(|i| peer(&format!("m{i}")))
        .collect();
    for o in &others {
        a.d.expect_peer(&o.key).unwrap();
    }
    let all: Vec<_> = others.iter().map(Peer::kp).collect();
    assert!(matches!(
        a.d.create_group_chat(&all),
        Err(Error::Refused(_))
    ));
    assert!(
        matches!(a.d.create_group_chat(&all[..1]), Err(Error::Refused(_))),
        "3 at least"
    );
    let op =
        a.d.create_group_chat(&all[..MAX_GROUP_MEMBERS - 1])
            .unwrap();
    assert_eq!(op.members.len(), MAX_GROUP_MEMBERS);
    // 50 members. The creation Welcome (49 KeyPackages) fits the core's Welcome
    // bound and the relay's Welcome row limit (262,144 characters of base64url JSON).
    assert!(
        op.message.len() <= securecore_core::MAX_WELCOME_BYTES,
        "welcome {} bytes",
        op.message.len()
    );
    let chars = op.message.len().div_ceil(3) * 4 + 32;
    assert!(chars < 262_144, "welcome {} bytes", op.message.len());
    let mut ds = Ds::default();
    let mut a = a;
    assert!(run(&mut ds, &mut a, &op));
    // The first and the last invitee join from it (the whole 140 KB Welcome is processed).
    let mut others = others;
    for i in [0usize, MAX_GROUP_MEMBERS - 2] {
        others[i].d.expect_peer(&a.key).unwrap();
        let out = ds.deliver(&mut others[i]);
        assert!(
            matches!(
                out.last(),
                Some(Delivery::Processed(Incoming::Joined { .. }, _))
            ),
            "{out:?}"
        );
        assert_eq!(
            others[i].d.group_info(&op.group_id).unwrap().members.len(),
            MAX_GROUP_MEMBERS
        );
    }
    // The heaviest Commit in a fresh 50-member tree (a path to every other leaf, ~67 KB) fits the message bound and
    // the members who joined process it.
    let rot = a.d.group_self_update(&op.group_id).unwrap();
    assert!(
        rot.message.len() > 65_536,
        "{} bytes: the old 64 KiB bound would refuse it",
        rot.message.len()
    );
    assert!(rot.message.len() <= securecore_core::MAX_MESSAGE_BYTES);
    assert!(run(&mut ds, &mut a, &rot));
    for i in [0usize, MAX_GROUP_MEMBERS - 2] {
        let out = ds.deliver(&mut others[i]);
        assert!(
            matches!(
                out.last(),
                Some(Delivery::Processed(Incoming::GroupChanged(_), _))
            ),
            "{out:?}"
        );
    }
    // 51 is refused.
    let extra = peer("extra");
    a.d.expect_peer(&extra.key).unwrap();
    assert!(matches!(
        a.d.group_add(&op.group_id, &[extra.kp()]),
        Err(Error::Refused(_))
    ));
}

#[test]
fn cap_50_adds_are_batched_and_welcome_bound_is_by_wire_format() {
    let a = peer("a");
    let others: Vec<Peer> = (0..20).map(|i| peer(&format!("b{i}"))).collect();
    for o in &others {
        a.d.expect_peer(&o.key).unwrap();
    }
    let all: Vec<_> = others.iter().map(Peer::kp).collect();
    let op = a.d.create_group_chat(&all[..2]).unwrap();
    let mut ds = Ds::default();
    let mut a = a;
    assert!(run(&mut ds, &mut a, &op));
    // More than 12 added in one Commit is refused (its KeyPackages would push the Commit past the bound); 12 fits.
    assert!(matches!(
        a.d.group_add(&op.group_id, &all[2..15]),
        Err(Error::Refused(_))
    ));
    let add = a.d.group_add(&op.group_id, &all[2..14]).unwrap();
    assert!(
        add.message.len() <= securecore_core::MAX_MESSAGE_BYTES,
        "commit {} bytes",
        add.message.len()
    );
    // Size bounds before decoding: a non-Welcome over 128 KiB and a Welcome over 192 KiB are TooLarge.
    let mut big = vec![0u8; securecore_core::MAX_MESSAGE_BYTES + 1];
    big[..4].copy_from_slice(&[0, 1, 0, 2]); // mls10, PrivateMessage
    assert!(matches!(a.d.process_incoming(&big), Err(Error::TooLarge)));
    let mut w = vec![0u8; securecore_core::MAX_WELCOME_BYTES + 1];
    w[..4].copy_from_slice(&[0, 1, 0, 3]); // mls10, Welcome
    assert!(matches!(a.d.process_incoming(&w), Err(Error::TooLarge)));
    // A Welcome-sized message under the bound is decoded (and refused for what it is, not for its size).
    w.truncate(securecore_core::MAX_MESSAGE_BYTES + 1);
    assert!(!matches!(a.d.process_incoming(&w), Err(Error::TooLarge)));
}

// ---------- regressions ----------

#[test]
fn grp_r_2_a_leave_racing_a_commit_is_renewed_and_lands() {
    let (mut ds, mut ps, g) = four();
    // A's self-update wins the epoch; D (not yet seen it) leaves at the old epoch.
    let op = ps[0].d.group_self_update(&g).unwrap();
    assert!(run(&mut ds, &mut ps[0], &op));
    let leave = ps[3].d.group_leave(&g).unwrap();
    assert!(run(&mut ds, &mut ps[3], &leave));
    for i in 0..3 {
        // The stale proposal is refused by everyone (past-epoch handshake).
        let out = ds.deliver(&mut ps[i]);
        assert!(out
            .iter()
            .all(|d| !matches!(d, Delivery::Processed(Incoming::LeaveRequested { .. }, _))));
    }
    // D merges A's Commit: its leave is renewed for the new epoch (never lost).
    ds.deliver(&mut ps[3]);
    let renewed = ps[3].d.pending_group_ops().unwrap();
    assert_eq!(renewed.len(), 1);
    assert_eq!(renewed[0].op, "leave");
    assert_ne!(renewed[0].envelope_id, leave.envelope_id);
    assert_eq!(
        ps[3].d.group_leave(&g).unwrap(),
        renewed[0],
        "retry returns the live op"
    );
    assert!(run(&mut ds, &mut ps[3], &renewed[0]));
    // Messages D still decrypts while it is waiting to be removed are never shown.
    send(&mut ds, &ps[1], &g, b"while D is leaving");
    for i in 0..3 {
        ds.deliver(&mut ps[i]);
    }
    let op = ps[2].d.group_commit_leaves(&g).unwrap();
    assert!(run(&mut ds, &mut ps[2], &op));
    for i in [0, 1, 3] {
        ds.deliver(&mut ps[i]);
    }
    assert!(ps[3].got.is_empty());
    assert!(ps[3].d.pending_group_ops().unwrap().is_empty());
    for i in 0..3 {
        assert_eq!(ps[i].d.group_info(&g).unwrap().members.len(), 3);
    }
}

#[test]
fn grp_r_5_a_removed_member_can_be_added_again() {
    let (mut ds, mut ps, g) = four();
    let op = ps[0].d.group_remove(&g, &[ps[3].key.clone()]).unwrap();
    assert!(run(&mut ds, &mut ps[0], &op));
    ds.deliver(&mut ps[3]);
    assert!(!ps[3].d.group_info(&g).unwrap().active);
    let kp = ps[3].kp();
    let op = ps[0].d.group_add(&g, &[kp]).unwrap();
    assert!(run(&mut ds, &mut ps[0], &op));
    let out = ds.deliver(&mut ps[3]);
    assert!(
        matches!(
            out.last(),
            Some(Delivery::Processed(Incoming::Joined { .. }, _))
        ),
        "{out:?}"
    );
    assert!(ps[3].d.group_info(&g).unwrap().active);
    ds.deliver(&mut ps[1]);
    send(&mut ds, &ps[1], &g, b"welcome back");
    ds.deliver(&mut ps[3]);
    assert_eq!(ps[3].got, vec![b"welcome back".to_vec()]);
}

#[test]
fn grp_r_3_future_epoch_flood_is_refused_not_held() {
    let (mut ds, mut ps, g) = four();
    let op = ps[0].d.group_self_update(&g).unwrap();
    assert!(run(&mut ds, &mut ps[0], &op));
    ds.deliver(&mut ps[1]);
    // B (at the new epoch) floods D, who has not seen the Commit, ahead of it.
    let q: Vec<_> = ds.queue.remove(&ps[3].key).unwrap().into_iter().collect();
    let mut flood = VecDeque::new();
    for i in 0..60 {
        let m = ps[1].d.encrypt(&g, format!("f{i}").as_bytes()).unwrap();
        flood.push_back((format!("flood{i}"), m, ps[1].key.clone()));
    }
    flood.extend(q);
    ds.queue.insert(ps[3].key.clone(), flood);
    let out = ds.deliver(&mut ps[3]);
    assert!(
        !out.iter().any(|d| matches!(d, Delivery::Held(_))),
        "the queue never stalls"
    );
    assert!(matches!(
        out.last(),
        Some(Delivery::Processed(Incoming::GroupChanged(_), _))
    ));
    // A non-member's future-epoch item is refused outright.
    let mut e = peer("e");
    let m = ps[1].d.encrypt(&g, b"x").unwrap();
    let _ = &mut e;
    let d = ps[2]
        .d
        .process_envelope("nm", &[&m], Some(&e.key))
        .remove(0);
    assert!(matches!(d, Delivery::Rejected(_)), "{d:?}");
}

#[test]
fn delta_3_an_honest_message_from_before_a_removal_is_still_shown_on_the_committer() {
    let (mut ds, mut ps, g) = four();
    // B writes at the old epoch; the relay accepted it before A's removal of C, but A merges its own Commit
    // (relay answer) before its inbound queue reaches B's message.
    let early = ps[1].d.encrypt(&g, b"sent before the removal").unwrap();
    let op = ps[0].d.group_remove(&g, &[ps[2].key.clone()]).unwrap();
    assert!(run(&mut ds, &mut ps[0], &op));
    let d = ps[0]
        .d
        .process_envelope("early", &[&early], Some(&ps[1].key))
        .remove(0);
    assert!(
        matches!(d, Delivery::Processed(Incoming::Application { .. }, _)),
        "{d:?}"
    );
    ps[0].drain();
    assert_eq!(ps[0].got, vec![b"sent before the removal".to_vec()]);
}

#[test]
fn delta_1_a_replayed_old_welcome_cannot_roll_a_removed_member_back() {
    let mut ps: Vec<Peer> = ["a", "b", "c", "d"].iter().map(|t| peer(t)).collect();
    contacts(&ps.iter().collect::<Vec<_>>());
    let mut invites: Vec<_> = ps[1..3].iter().map(Peer::kp).collect();
    // D joins on its last-resort KeyPackage, which a Welcome never consumes.
    invites.push((
        ps[3].d.new_last_resort_key_package().unwrap(),
        ps[3].key.clone(),
    ));
    let op = ps[0].d.create_group_chat(&invites).unwrap();
    let old_welcome = op.message.clone();
    let mut ds = Ds::default();
    let g = op.group_id.clone();
    assert!(run(&mut ds, &mut ps[0], &op));
    for p in ps[1..].iter_mut() {
        ds.deliver(p);
    }
    for victim in [2usize, 3] {
        let op = ps[0].d.group_remove(&g, &[ps[victim].key.clone()]).unwrap();
        assert!(run(&mut ds, &mut ps[0], &op));
        ds.deliver(&mut ps[3]);
    }
    assert!(!ps[3].d.group_info(&g).unwrap().active);
    let d = ps[3]
        .d
        .process_envelope("replay", &[&old_welcome], Some(&ps[0].key))
        .remove(0);
    assert!(matches!(d, Delivery::Rejected(Error::Refused(_))), "{d:?}");
    assert!(!ps[3].d.group_info(&g).unwrap().active, "still removed");
    assert!(ps[3].d.encrypt(&g, b"x").is_err());
}

#[test]
fn delta_2_a_gap_after_a_held_commit_loses_no_honest_message() {
    let (mut ds, mut ps, g) = four();
    let op = ps[0].d.group_self_update(&g).unwrap();
    assert!(run(&mut ds, &mut ps[0], &op));
    ds.deliver(&mut ps[1]);
    let op = ps[1].d.group_self_update(&g).unwrap();
    assert!(run(&mut ds, &mut ps[1], &op));
    send(&mut ds, &ps[1], &g, b"at epoch 3");
    // D's first Commit is transiently Held and redelivered after the others.
    let mut q: VecDeque<_> = ds.queue.remove(&ps[3].key).unwrap();
    let first = q.pop_front().unwrap();
    q.push_back(first);
    ds.queue.insert(ps[3].key.clone(), q);
    ds.deliver(&mut ps[3]);
    assert_eq!(ps[3].d.group_epoch(&g).unwrap(), 3);
    assert_eq!(ps[3].got, vec![b"at epoch 3".to_vec()]);
}

/// A group message is ONE MLS PrivateMessage of the group: every member decrypts the same ciphertext to the same
/// plaintext from the same MLS-authenticated sender (no per-member fan-out that could diverge).
#[test]
fn every_member_decrypts_the_same_application_message_from_one_ciphertext() {
    let (_ds, ps, g) = four();
    let ct = ps[1].d.encrypt(&g, b"one message for everyone").unwrap();
    let mut seen = Vec::new();
    for i in [0usize, 2, 3] {
        let d = ps[i]
            .d
            .process_envelope(&format!("row-{i}"), &[&ct], Some(&ps[1].key))
            .remove(0);
        match d {
            Delivery::Processed(
                Incoming::Application {
                    sender,
                    plaintext,
                    group_id,
                },
                _,
            ) => {
                assert_eq!(group_id, g);
                seen.push((sender, plaintext));
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(seen
        .iter()
        .all(|s| *s == (ps[1].key.clone(), b"one message for everyone".to_vec())));
}

/// Design §3.10 (DS-R-3): a member gets an invalid "Commit" through the relay's epoch gate (here: B's own
/// ciphertext relabelled as a Commit, which the relay cannot tell apart). Every honest member refuses it, flags
/// the group as wedged with B as the suspected offender (once, durably, as a group event), the gate is now past
/// every honest member, and the admin can rebuild the group without B.
#[test]
fn ds_r_3_a_wedging_commit_is_detected_and_the_group_can_be_rebuilt_without_the_offender() {
    let (mut ds, mut ps, g) = four();
    let mut forged = ps[1].d.encrypt(&g, b"not a commit").unwrap();
    // MLSMessage: version(2) wire_format(2) group_id<V>(1 + 32) epoch(8) content_type(1).
    assert_eq!(forged[4], 32);
    forged[45] = 3;
    let fake = GroupOp {
        group_id: g.clone(),
        envelope_id: "garbage".into(),
        op: "commit".into(),
        epoch: 1,
        message: forged.clone(),
        welcome: None,
        members: ps.iter().map(|p| p.key.clone()).collect(),
        added: Vec::new(),
    };
    assert!(
        ds.send_op(&ps[1].key.clone(), &fake),
        "the relay accepts it: it cannot read a PrivateMessage"
    );
    for i in [0usize, 2, 3] {
        let out = ds.deliver(&mut ps[i]);
        assert_eq!(rejected(&out), 1, "{out:?}");
        assert_eq!(
            ps[i].d.group_wedged_by(&g).unwrap(),
            Some(ps[1].key.clone())
        );
        assert_eq!(
            ps[i]
                .events
                .iter()
                .filter(|e| e.contains("\"t\":\"wedged\""))
                .count(),
            1
        );
        // A replay of the same item is not counted again.
        ps[i]
            .d
            .process_envelope("garbage-again", &[&forged], Some(&ps[1].key));
        ps[i].drain();
        assert_eq!(
            ps[i]
                .events
                .iter()
                .filter(|e| e.contains("\"t\":\"wedged\""))
                .count(),
            1
        );
    }
    // The gate is past every honest member: the admin's removal of B can never be accepted.
    let rm = ps[0].d.group_remove(&g, &[ps[1].key.clone()]).unwrap();
    assert!(!run(&mut ds, &mut ps[0], &rm));
    // Repair: the admin builds a new group with the same members minus the offender.
    let invites: Vec<_> = [2usize, 3].iter().map(|&i| ps[i].kp()).collect();
    let op = ps[0].d.create_group_chat(&invites).unwrap();
    assert!(run(&mut ds, &mut ps[0], &op));
    for i in [2usize, 3] {
        let out = ds.deliver(&mut ps[i]);
        assert!(
            matches!(
                out.last(),
                Some(Delivery::Processed(Incoming::Joined { .. }, _))
            ),
            "{out:?}"
        );
    }
    assert!(
        ds.deliver(&mut ps[1]).is_empty(),
        "the offender is not invited"
    );
}

/// A Commit for a PAST epoch (a replay of a merged one) is refused but does not mark the group wedged.
#[test]
fn ds_r_3_a_replayed_commit_does_not_wedge() {
    let (mut ds, mut ps, g) = four();
    let op = ps[0].d.group_self_update(&g).unwrap();
    assert!(run(&mut ds, &mut ps[0], &op));
    ds.deliver(&mut ps[2]);
    let d = ps[2]
        .d
        .process_envelope("replay", &[&op.message], Some(&ps[0].key))
        .remove(0);
    assert!(matches!(d, Delivery::Rejected(_)));
    assert_eq!(ps[2].d.group_wedged_by(&g).unwrap(), None);
}

/// A wedging Commit that a lagging member first HOLDS (future epoch) and refuses only when it is
/// released after the missing Commit merges is recorded as a wedge there too.
#[test]
fn r4_1_a_wedge_released_from_hold_is_detected() {
    let (mut ds, mut ps, g) = four();
    let op = ps[0].d.group_self_update(&g).unwrap();
    assert!(run(&mut ds, &mut ps[0], &op));
    let honest = op.message.clone();
    ds.deliver(&mut ps[1]);
    ds.deliver(&mut ps[3]);
    let _ = ds.queue.get_mut(&ps[2].key).unwrap().pop_front();
    let mut forged = ps[1].d.encrypt(&g, b"not a commit").unwrap();
    forged[45] = 3;
    let d = ps[2]
        .d
        .process_envelope("f-c", &[&forged], Some(&ps[1].key))
        .remove(0);
    assert!(matches!(d, Delivery::Pending(_)), "{d:?}");
    let d = ps[2]
        .d
        .process_envelope("h-c", &[&honest], Some(&ps[0].key))
        .remove(0);
    assert!(matches!(d, Delivery::Processed(..)), "{d:?}");
    ps[2].drain();
    assert_eq!(ps[2].d.group_epoch(&g).unwrap(), 2);
    assert_eq!(
        ps[2].d.group_wedge(&g).unwrap(),
        Some((ps[1].key.clone(), false))
    );
    assert_eq!(
        ps[2]
            .events
            .iter()
            .filter(|e| e.contains("\"t\":\"wedged\""))
            .count(),
        1
    );
}

/// Bytes a relay relabels and attributes to a member are recorded as a wedge reported by the relay,
/// never as an authenticated one.
#[test]
fn r4_7_relay_framing_is_recorded_as_unauthenticated() {
    let (_ds, mut ps, g) = four();
    let mut junk = ps[0].d.encrypt(&g, b"x").unwrap();
    junk[45] = 3;
    let d = ps[3]
        .d
        .process_envelope("junk", &[&junk], Some(&ps[2].key))
        .remove(0);
    assert!(matches!(d, Delivery::Rejected(_)));
    assert_eq!(
        ps[3].d.group_wedge(&g).unwrap(),
        Some((ps[2].key.clone(), false))
    );
    ps[3].drain();
    assert!(ps[3]
        .events
        .iter()
        .any(|e| e.contains("\"t\":\"wedged\"") && e.contains("\"authenticated\":false")));
}

/// A member's uncommitted leave request is visible in the group details, so a repair neither picks
/// it as repairer nor re-invites it.
#[test]
fn r4_3_pending_leaves_are_listed() {
    let (mut ds, mut ps, g) = four();
    let op = ps[3].d.group_leave(&g).unwrap();
    assert!(run(&mut ds, &mut ps[3], &op));
    for i in 0..3 {
        ds.deliver(&mut ps[i]);
        assert_eq!(
            ps[i].d.group_info(&g).unwrap().leaving,
            vec![ps[3].key.clone()]
        );
    }
    let op = ps[1].d.group_commit_leaves(&g).unwrap();
    assert!(run(&mut ds, &mut ps[1], &op));
    ds.deliver(&mut ps[0]);
    assert!(ps[0].d.group_info(&g).unwrap().leaving.is_empty());
}

/// Partial wedge: one member cannot follow the group (here: it refused a "Commit" the others never
/// saw) while everyone else moves on. The admin removes and re-adds it; the Welcome to the later epoch replaces the
/// wedged local group (an older Welcome still cannot, DELTA-1), and the member reads new messages again.
#[test]
fn r4_2_a_wedged_member_is_re_added_by_remove_and_add() {
    let (mut ds, mut ps, g) = four();
    let op = ps[0].d.group_self_update(&g).unwrap();
    assert!(run(&mut ds, &mut ps[0], &op));
    for i in [1usize, 3] {
        ds.deliver(&mut ps[i]);
    }
    let _ = ds.queue.get_mut(&ps[2].key).unwrap().pop_front();
    let mut junk = ps[2].d.encrypt(&g, b"x").unwrap();
    junk[45] = 3;
    ps[2]
        .d
        .process_envelope("victim", &[&junk], Some(&ps[1].key));
    assert!(ps[2].d.group_wedge(&g).unwrap().is_some());
    assert_eq!(ps[2].d.group_epoch(&g).unwrap(), 1);
    let op = ps[0].d.group_remove(&g, &[ps[2].key.clone()]).unwrap();
    assert!(run(&mut ds, &mut ps[0], &op));
    let kp = ps[2].kp();
    let op = ps[0].d.group_add(&g, &[kp]).unwrap();
    assert!(run(&mut ds, &mut ps[0], &op));
    let out = ds.deliver(&mut ps[2]);
    assert!(
        out.iter()
            .any(|d| matches!(d, Delivery::Processed(Incoming::Joined { .. }, _))),
        "{out:?}"
    );
    assert!(ps[2].d.group_wedge(&g).unwrap().is_none());
    assert_eq!(ps[2].d.group_epoch(&g).unwrap(), 4);
    ds.deliver(&mut ps[1]);
    send(&mut ds, &ps[1], &g, b"back in");
    ds.deliver(&mut ps[2]);
    assert_eq!(ps[2].got.last(), Some(&b"back in".to_vec()));
}

/// End to end: The relay labels one junk item as a Commit "from" member C (unauthenticated wedge mark),
/// then E — merely a contact of D, NOT a member of the group — sends a Welcome to a forked group with the same id,
/// E as sole admin. It is refused: D keeps its group chat and its admins.
#[test]
fn r5_1_relay_wedge_plus_contact_fork_does_not_replace_the_group() {
    use openmls::prelude::tls_codec::Serialize as _;
    use openmls::prelude::*;
    use openmls_rust_crypto::OpenMlsRustCrypto;
    let (_ds, ps, g) = four();
    let e_p = OpenMlsRustCrypto::default();
    let e = securecore_core::DeviceIdentity::generate().unwrap();
    let e_key = e.public_key().to_vec();
    ps[3].d.expect_peer(&e_key).unwrap();
    // 1. relay-fabricated wedge mark
    let mut junk = ps[0].d.encrypt(&g, b"x").unwrap();
    junk[45] = 3;
    ps[3].d.process_envelope("junk", &[&junk], Some(&ps[2].key));
    assert_eq!(
        ps[3].d.group_wedge(&g).unwrap(),
        Some((ps[2].key.clone(), false))
    );
    // 2. E forks the group
    let exts = Extensions::from_vec(vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[ExtensionType::Unknown(
                securecore_core::group::ADMINS_EXTENSION_TYPE,
            )],
            &[],
            &[],
        )),
        Extension::Unknown(
            securecore_core::group::ADMINS_EXTENSION_TYPE,
            UnknownExtension(
                securecore_core::group::encode_admins(std::slice::from_ref(&e_key)).unwrap(),
            ),
        ),
    ])
    .unwrap();
    let cfg = securecore_core::profile::create_config_builder()
        .with_group_context_extensions(exts)
        .build();
    let mut fork = MlsGroup::new_with_group_id(
        &e_p,
        e.key_pair(),
        &cfg,
        GroupId::from_slice(&g),
        CredentialWithKey {
            credential: BasicCredential::new(e_key.clone()).into(),
            signature_key: e_key.clone().into(),
        },
    )
    .unwrap();
    for _ in 0..3 {
        let _ = fork
            .self_update(&e_p, e.key_pair(), LeafNodeParameters::default())
            .unwrap();
        fork.merge_pending_commit(&e_p).unwrap();
    }
    let (kp, _) = ps[3].kp();
    let kp = securecore_core::validate_peer_key_package(&e_p, &kp, &ps[3].key).unwrap();
    let (_c, w, _) = fork.add_members(&e_p, e.key_pair(), &[kp]).unwrap();
    let w = w.tls_serialize_detached().unwrap();
    let d = ps[3]
        .d
        .process_envelope("fork", &[&w], Some(&e_key))
        .remove(0);
    assert!(matches!(d, Delivery::Rejected(_)), "{d:?}");
    assert_eq!(
        ps[3].d.group_info(&g).unwrap().admins,
        vec![ps[0].key.clone()]
    );
    assert!(ps[3].d.group_wedge(&g).unwrap().is_some());
}

/// Cap 50: a 50-member creation Welcome (~140 KB) that arrives before the inviter is expected is HELD and joined
/// once accepted (the held-invitation path re-processes the stored bytes under the same 192 KiB bound); a Welcome
/// over the bound is refused outright and never held.
#[test]
fn cap_50_welcome_held_as_invitation_and_over_size_refused() {
    let a = peer("a");
    let mut others: Vec<Peer> = (0..MAX_GROUP_MEMBERS - 1)
        .map(|i| peer(&format!("h{i}")))
        .collect();
    for o in &others {
        a.d.expect_peer(&o.key).unwrap();
    }
    let all: Vec<_> = others.iter().map(Peer::kp).collect();
    let op = a.d.create_group_chat(&all).unwrap();
    assert!(op.message.len() > 128 * 1024);
    let x = &mut others[0];
    let d =
        x.d.process_envelope("w50", &[&op.message], Some(&a.key))
            .remove(0);
    assert!(matches!(d, Delivery::Pending(_)), "{d:?}");
    assert_eq!(x.d.pending_invitations().unwrap().len(), 1);
    let accepted = x.d.expect_peer(&a.key).unwrap();
    assert!(
        accepted.delivered.iter().any(|m| matches!(
            m,
            Incoming::Joined {
                group_chat: true,
                ..
            }
        )),
        "{accepted:?}"
    );
    assert_eq!(
        x.d.group_info(&op.group_id).unwrap().members.len(),
        MAX_GROUP_MEMBERS
    );
    let y = &others[1];
    let mut big = vec![0u8; securecore_core::MAX_WELCOME_BYTES + 1];
    big[..4].copy_from_slice(&[0, 1, 0, 3]);
    let d =
        y.d.process_envelope("wbig", &[&big], Some(&a.key))
            .remove(0);
    assert!(matches!(d, Delivery::Rejected(Error::TooLarge)), "{d:?}");
    assert!(y.d.pending_invitations().unwrap().is_empty());
}
