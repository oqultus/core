//! Atomicity (B-6; SRLabs S1-3): every state-changing call is one
//! transaction. (1) A rejected delivery changes no stored state at all.
//! (2) A process killed right before COMMIT leaves the last committed state,
//! and the same delivery then succeeds (it was never acked).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
#[cfg(feature = "fault-injection")]
use std::process::Command;

use securecore_store::{Delivery, Device};

/// The child died of SIGABRT, i.e. at the fault point (`std::process::abort`), not of an earlier failure such as
/// a failed open or a missing input file, which exits with a panic status instead.
#[cfg(feature = "fault-injection")]
fn aborted_at_fault_point(status: std::process::ExitStatus) -> bool {
    use std::os::unix::process::ExitStatusExt as _;
    const SIGABRT: i32 = 6;
    status.signal() == Some(SIGABRT)
}

fn temp(tag: &str) -> PathBuf {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("sc-atom-{tag}-{}-{n}.sqlite", std::process::id()))
}

/// Every row of every table except delivery bookkeeping, as text.
fn snapshot(path: &Path) -> Vec<String> {
    let c = rusqlite::Connection::open(path).unwrap();
    let tables: Vec<String> = c
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .filter(|t: &String| t != "securecore_deliveries_in_flight" && !t.starts_with("sqlite_"))
        .collect();
    let mut out = Vec::new();
    for t in tables {
        let mut stmt = c.prepare(&format!("SELECT * FROM \"{t}\"")).unwrap();
        let n = stmt.column_count();
        let mut rows: Vec<String> = stmt
            .query_map([], |r| {
                let mut v = Vec::new();
                for i in 0..n {
                    v.push(format!("{:?}", r.get_ref(i).unwrap()));
                }
                Ok(v.join("|"))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        rows.sort();
        out.push(format!("{t}: {}", rows.join(";")));
    }
    out
}

#[test]
fn a_rejected_delivery_changes_no_stored_state() {
    let (pa, pb) = (temp("a"), temp("b"));
    let a = Device::open(&pa).unwrap();
    let b = Device::open(&pb).unwrap();
    let kp = b.new_key_packages(1).unwrap().remove(0);
    let g = a.create_group_with_peer(&kp, &b.public_key()).unwrap();
    b.expect_peer(&a.public_key()).unwrap();
    assert!(matches!(
        b.process_delivery("w", &g.welcome),
        Delivery::Processed(..)
    ));
    let ct = a.encrypt(&g.group_id, b"x").unwrap();
    let mut bad = ct.clone();
    let n = bad.len() - 3;
    bad[n] ^= 1;
    let before = snapshot(&pb);
    assert!(matches!(
        b.process_delivery("t", &bad),
        Delivery::Rejected(_)
    ));
    assert_eq!(before, snapshot(&pb), "tampered delivery left a trace");
    // A Welcome for someone else, a garbage message: no trace either.
    assert!(matches!(
        b.process_delivery("j", &[1, 2, 3]),
        Delivery::Rejected(_)
    ));
    assert_eq!(before, snapshot(&pb));
    // The genuine message still decrypts.
    assert!(matches!(
        b.process_delivery("m", &ct),
        Delivery::Processed(..)
    ));
    assert_ne!(before, snapshot(&pb), "a processed delivery is stored");
}

/// Child half of the crash test: run when SC_CRASH_CHILD names the database.
#[test]
#[ignore = "run only as the child process of the crash test"]
fn crash_child() {
    let Ok(path) = std::env::var("SC_CRASH_CHILD") else {
        return;
    };
    let welcome = std::fs::read(format!("{path}.welcome")).unwrap();
    let b = Device::open(Path::new(&path)).unwrap();
    // SECURECORE_FAULT=before_commit aborts inside this call.
    let _ = b.process_delivery("w", &welcome);
    unreachable!("the fault point should have aborted the process");
}

#[cfg(feature = "fault-injection")]
#[test]
fn a_crash_before_commit_leaves_the_last_committed_state_and_redelivery_works() {
    let (pa, pb) = (temp("a"), temp("b"));
    let a = Device::open(&pa).unwrap();
    let b = Device::open(&pb).unwrap();
    let kp = b.new_key_packages(1).unwrap().remove(0);
    let g = a.create_group_with_peer(&kp, &b.public_key()).unwrap();
    b.expect_peer(&a.public_key()).unwrap();
    drop(b);
    std::fs::write(format!("{}.welcome", pb.display()), &g.welcome).unwrap();
    let before = snapshot(&pb);

    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_child", "--ignored", "--nocapture"])
        .env("SC_CRASH_CHILD", &pb)
        .env("SECURECORE_FAULT", "before_commit")
        .status()
        .unwrap();
    assert!(
        aborted_at_fault_point(status),
        "child must have been killed mid-transaction at the fault point: {status:?}"
    );

    // Nothing of the interrupted join was stored ...
    assert_eq!(
        before,
        snapshot(&pb),
        "a killed transaction left partial state"
    );
    // ... and the same (never acked) delivery now succeeds.
    let b = Device::open(&pb).unwrap();
    assert!(b.groups().unwrap().is_empty());
    assert!(matches!(
        b.process_delivery("w", &g.welcome),
        Delivery::Processed(..)
    ));
    assert_eq!(b.groups().unwrap(), vec![g.group_id.clone()]);
    let ct = a.encrypt(&g.group_id, b"after the crash").unwrap();
    match b.process_delivery("m", &ct) {
        Delivery::Processed(securecore_core::Incoming::Application { plaintext, .. }, _) => {
            assert_eq!(plaintext, b"after the crash");
        }
        o => panic!("{o:?}"),
    }
}

/// Child half of the discard crash test: run when SC_DISCARD_CRASH_CHILD names the database.
#[test]
#[ignore = "run only as the child process of the discard crash test"]
fn discard_crash_child() {
    let Ok(path) = std::env::var("SC_DISCARD_CRASH_CHILD") else {
        return;
    };
    let inviter = std::fs::read(format!("{path}.inviter")).unwrap();
    let b = Device::open(Path::new(&path)).unwrap();
    // SECURECORE_FAULT=discard_between_deletes aborts after the held messages are deleted, before the invitation.
    let _ = b.discard_held_invitation(&inviter);
    unreachable!("the fault point should have aborted the process");
}

/// Discarding a held invitation is one transaction. A process killed between deleting the held
/// messages and deleting the Welcome leaves both; the discard then completes.
#[cfg(feature = "fault-injection")]
#[test]
fn i555_a_crash_inside_discard_deletes_nothing() {
    // Own tags: tests run in parallel and the clock's resolution can repeat a timestamp.
    let (pa, pb) = (temp("discard-a"), temp("discard-b"));
    let a = Device::open(&pa).unwrap();
    let b = Device::open(&pb).unwrap();
    let kp = b.new_key_packages(1).unwrap().remove(0);
    let g = a.create_group_with_peer(&kp, &b.public_key()).unwrap();
    let early = a.encrypt(&g.group_id, b"early").unwrap();
    let inviter = a.public_key();
    assert!(matches!(
        b.process_envelope("w", &[&g.welcome], Some(&inviter))[0],
        Delivery::Pending(securecore_store::Pending::Invitation { .. })
    ));
    assert!(matches!(
        b.process_envelope("m", &[&early], Some(&inviter))[0],
        Delivery::Pending(securecore_store::Pending::EarlyMessage { .. })
    ));
    drop(b);
    std::fs::write(format!("{}.inviter", pb.display()), &inviter).unwrap();
    let before = snapshot(&pb);

    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "discard_crash_child", "--ignored", "--nocapture"])
        .env("SC_DISCARD_CRASH_CHILD", &pb)
        .env("SECURECORE_FAULT", "discard_between_deletes")
        .status()
        .unwrap();
    assert!(
        aborted_at_fault_point(status),
        "child must have been killed mid-transaction at the fault point: {status:?}"
    );
    assert_eq!(before, snapshot(&pb), "a killed discard left partial state");

    let b = Device::open(&pb).unwrap();
    assert_eq!(b.pending_invitations().unwrap().len(), 1);
    let d = b.discard_held_invitation(&inviter).unwrap();
    assert_eq!((d.invitations, d.messages), (1, 1));
    assert!(b.pending_invitations().unwrap().is_empty());
    assert!(b.expect_peer(&inviter).unwrap().delivered.is_empty());
}
