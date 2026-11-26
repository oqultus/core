//! Retirement of replaced last-resort KeyPackages: after a newer one is
//! confirmed published, the old one's private init and encryption keys stay only for the
//! grace period, are then deleted from the store (rows and bytes), and a
//! Welcome to it can no longer be joined. Retirement survives restarts and is
//! atomic under a crash. One-time KeyPackages are deleted on use.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
#[cfg(feature = "fault-injection")]
use std::process::Command;

use securecore_store::{
    Delivery, Device, LAST_RESORT_GRACE_SECONDS, MAX_UNCONFIRMED_LAST_RESORT_KEY_PACKAGES,
};

#[cfg(feature = "fault-injection")]
fn aborted_at_fault_point(status: std::process::ExitStatus) -> bool {
    use std::os::unix::process::ExitStatusExt as _;
    const SIGABRT: i32 = 6;
    status.signal() == Some(SIGABRT)
}

/// A store path unique within this test binary (tests run as parallel threads).
fn temp(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "sc-lr-{tag}-{}-{seq}-{n}.sqlite",
        std::process::id()
    ))
}

fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

/// The stored private bundles (`openmls_key_packages.key_package`), as raw blobs.
fn bundles(path: &Path) -> Vec<Vec<u8>> {
    let c = rusqlite::Connection::open(path).unwrap();
    let mut stmt = c
        .prepare("SELECT key_package FROM openmls_key_packages ORDER BY key_package")
        .unwrap();
    stmt.query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// The private init and encryption keys of a stored bundle, as they are
/// encoded inside it (JSON), plus the init key's raw bytes.
fn private_keys(blob: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let b: openmls::prelude::KeyPackageBundle = serde_json::from_slice(blob).unwrap();
    let v: serde_json::Value = serde_json::from_slice(blob).unwrap();
    let field = |k: &str| serde_json::to_vec(&v[k]).unwrap();
    let (init, enc) = (field("private_init_key"), field("private_encryption_key"));
    assert!(
        init.len() > 100 && enc.len() > 30,
        "unexpected bundle encoding"
    );
    assert!(windows_found(blob, &init) > 0 && windows_found(blob, &enc) > 0);
    (init, enc, b.init_private_key().to_vec())
}

/// Every cell of every table, as `{:?}` text (blobs as their bytes).
fn dump(path: &Path) -> String {
    let c = rusqlite::Connection::open(path).unwrap();
    let tables: Vec<String> = c
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut out = String::new();
    for t in tables {
        let mut stmt = c.prepare(&format!("SELECT * FROM \"{t}\"")).unwrap();
        let n = stmt.column_count();
        let rows: Vec<String> = stmt
            .query_map([], |r| {
                let mut v = Vec::new();
                for i in 0..n {
                    v.push(match r.get_ref(i).unwrap() {
                        rusqlite::types::ValueRef::Blob(b) | rusqlite::types::ValueRef::Text(b) => {
                            hex(b)
                        }
                        other => format!("{other:?}"),
                    });
                }
                Ok(v.join("|"))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        out.push_str(&format!("{t}: {}\n", rows.join(";")));
    }
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The database file's raw bytes after folding the WAL into it and truncating
/// the WAL (no other connection open).
fn raw_file(path: &Path) -> Vec<u8> {
    let c = rusqlite::Connection::open(path).unwrap();
    c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    drop(c);
    let wal = PathBuf::from(format!("{}-wal", path.display()));
    if let Ok(w) = std::fs::metadata(&wal) {
        assert_eq!(w.len(), 0, "WAL not truncated");
    }
    std::fs::read(path).unwrap()
}

/// How many 48-byte windows (stride 48) of `needle` occur in `hay`. A blob
/// longer than a page is split across overflow pages, so it is searched for
/// window by window.
fn windows_found(hay: &[u8], needle: &[u8]) -> usize {
    needle
        .as_chunks::<48>()
        .0
        .iter()
        .filter(|w| hay.windows(w.len()).any(|h| h == *w))
        .count()
}

/// Pretend every replacement happened `secs` ago (the store's clock is the
/// system clock; tests move the recorded time instead).
fn age_replacements(path: &Path, secs: i64) {
    let c = rusqlite::Connection::open(path).unwrap();
    c.execute(
        "UPDATE securecore_last_resort_key_packages SET superseded_at = superseded_at - ?1 \
         WHERE superseded_at IS NOT NULL",
        [secs],
    )
    .unwrap();
}

/// Pretend every recorded time (creation, confirmed publish, replacement and
/// lifetime end) is `secs` earlier: the same as the clock jumping `secs` forward.
fn age_everything(path: &Path, secs: i64) {
    let c = rusqlite::Connection::open(path).unwrap();
    c.execute(
        "UPDATE securecore_last_resort_key_packages SET created_at = created_at - ?1, \
         published_at = published_at - ?1, superseded_at = superseded_at - ?1, \
         not_after = not_after - ?1",
        [secs],
    )
    .unwrap();
}

/// Tracked last-resort KeyPackages in creation order: (ref, replaced at).
fn tracked(path: &Path) -> Vec<(Vec<u8>, Option<i64>)> {
    let c = rusqlite::Connection::open(path).unwrap();
    let mut stmt = c
        .prepare(
            "SELECT key_package_ref, superseded_at FROM securecore_last_resort_key_packages \
             ORDER BY id",
        )
        .unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn wal_bytes(path: &Path) -> Vec<u8> {
    std::fs::read(format!("{}-wal", path.display())).unwrap_or_default()
}

fn wal_truncate_pending(path: &Path) -> bool {
    let c = rusqlite::Connection::open(path).unwrap();
    c.query_row(
        "SELECT COUNT(*) FROM securecore_meta WHERE k = 'wal_truncate_pending'",
        [],
        |r| r.get::<_, i64>(0),
    )
    .unwrap()
        > 0
}

/// Publish a new last-resort KeyPackage and confirm it (what the app does).
fn rotate(b: &Device) -> Vec<u8> {
    let kp = b.new_last_resort_key_package_with_ref().unwrap();
    b.mark_last_resort_published(&kp.key_package_ref).unwrap();
    kp.key_package_ref
}

/// B's current last-resort KeyPackage (published and confirmed), a Welcome A
/// built from it, and B's stored bundle for it.
fn invited(a: &Device, b: &Device, pb: &Path) -> (Vec<u8>, Vec<u8>) {
    let before = bundles(pb);
    let kp = b.new_last_resort_key_package_with_ref().unwrap();
    b.mark_last_resort_published(&kp.key_package_ref).unwrap();
    let after = bundles(pb);
    let blob = after
        .into_iter()
        .find(|x| !before.contains(x))
        .expect("a new bundle row");
    let g = a
        .create_group_with_peer(&kp.key_package, &b.public_key())
        .unwrap();
    (g.welcome, blob)
}

#[test]
fn within_the_grace_period_a_welcome_to_the_replaced_key_package_still_joins() {
    let (pa, pb) = (temp("grace-a"), temp("grace-b"));
    let a = Device::open(&pa).unwrap();
    let b = Device::open(&pb).unwrap();
    let (welcome, old) = invited(&a, &b, &pb);
    rotate(&b);
    assert!(bundles(&pb).contains(&old), "kept during the grace period");
    // Nearly the whole grace period later, still kept.
    drop(b);
    age_replacements(&pb, LAST_RESORT_GRACE_SECONDS - 60);
    let b = Device::open(&pb).unwrap();
    assert_eq!(b.sweep_last_resort_key_packages().unwrap(), 0);
    assert!(bundles(&pb).contains(&old));
    b.expect_peer(&a.public_key()).unwrap();
    assert!(matches!(
        b.process_delivery("w", &welcome),
        Delivery::Processed(..)
    ));
    // A last-resort bundle is not consumed by use: it is still kept until retired.
    assert!(bundles(&pb).contains(&old));
}

#[test]
fn after_the_grace_period_the_old_keys_are_gone_and_its_welcome_is_refused() {
    let (pa, pb) = (temp("after-a"), temp("after-b"));
    let a = Device::open(&pa).unwrap();
    let b = Device::open(&pb).unwrap();
    let (welcome, old) = invited(&a, &b, &pb);
    let (init, enc, init_raw) = private_keys(&old);
    rotate(&b);
    let current = tracked(&pb);
    assert_eq!(current.len(), 2);
    assert!(current[0].1.is_some() && current[1].1.is_none());
    drop(b);
    // Positive control: the old bundle and its keys are in the store and its file.
    let before = dump(&pb);
    assert!(before.contains(&hex(&old)));
    let file = raw_file(&pb);
    assert!(windows_found(&file, &old) > 0);
    assert!(windows_found(&file, &init) > 0 && windows_found(&file, &enc) > 0);

    age_replacements(&pb, LAST_RESORT_GRACE_SECONDS);
    let b = Device::open(&pb).unwrap();
    assert_eq!(
        b.sweep_last_resort_key_packages().unwrap(),
        0,
        "open already retired it"
    );
    assert!(!bundles(&pb).contains(&old));
    assert_eq!(
        tracked(&pb),
        vec![current[1].clone()],
        "the current one stays"
    );

    b.expect_peer(&a.public_key()).unwrap();
    assert!(matches!(
        b.process_delivery("w", &welcome),
        Delivery::Rejected(_)
    ));
    assert!(b.groups().unwrap().is_empty());
    drop(b);

    // No old key material in any table cell, nor in the database file.
    let after = dump(&pb);
    assert!(!after.contains(&hex(&old)), "old bundle row left");
    assert!(!after.contains(&hex(&init)), "old init private key left");
    assert!(
        !after.contains(&hex(&enc)),
        "old encryption private key left"
    );
    assert!(
        !after.contains(&hex(&init_raw)),
        "old init private key left (raw)"
    );
    let file = raw_file(&pb);
    assert_eq!(
        windows_found(&file, &init),
        0,
        "old init key left in the file"
    );
    assert_eq!(
        windows_found(&file, &enc),
        0,
        "old encryption key left in the file"
    );
    // The rest of the old bundle, except what it shares with the kept ones (the
    // device's credential and signature key are in every KeyPackage).
    let kept = bundles(&pb).concat();
    let own: Vec<u8> = old
        .as_chunks::<48>()
        .0
        .iter()
        .filter(|w| !kept.windows(w.len()).any(|h| h == *w))
        .flatten()
        .copied()
        .collect();
    assert!(own.len() > 48 * 20, "the old bundle has its own bytes");
    assert_eq!(
        windows_found(&file, &own),
        0,
        "old bundle bytes left in the file"
    );
}

#[test]
fn the_wal_holds_no_retired_keys_while_the_store_is_still_open() {
    let (pa, pb) = (temp("wal-a"), temp("wal-b"));
    let a = Device::open(&pa).unwrap();
    let b = Device::open(&pb).unwrap();
    let (_, old) = invited(&a, &b, &pb);
    let (init, enc, _) = private_keys(&old);
    rotate(&b);
    age_replacements(&pb, LAST_RESORT_GRACE_SECONDS);
    // Positive control: with the store open, the old keys are in the WAL.
    let wal = wal_bytes(&pb);
    assert!(windows_found(&wal, &init) > 0 && windows_found(&wal, &enc) > 0);

    assert_eq!(b.sweep_last_resort_key_packages().unwrap(), 1);
    // Still open, no checkpoint by the test: the store truncated the WAL itself.
    assert_eq!(
        wal_bytes(&pb).len(),
        0,
        "WAL not truncated after retirement"
    );
    assert!(!wal_truncate_pending(&pb));
    let file = std::fs::read(&pb).unwrap();
    assert_eq!(
        windows_found(&file, &init),
        0,
        "old init key left in the file"
    );
    assert_eq!(
        windows_found(&file, &enc),
        0,
        "old encryption key left in the file"
    );
    // Retirement on the delivery path truncates it as well.
    let (_, old2) = invited(&a, &b, &pb);
    let (init2, _, _) = private_keys(&old2);
    rotate(&b);
    age_replacements(&pb, LAST_RESORT_GRACE_SECONDS);
    assert!(windows_found(&wal_bytes(&pb), &init2) > 0);
    let _ = b.process_delivery("x", b"not a message");
    assert!(!bundles(&pb).contains(&old2));
    // The delivery itself wrote again after the truncation, but none of the old keys.
    assert_eq!(
        windows_found(&wal_bytes(&pb), &init2),
        0,
        "old init key left in the WAL"
    );
    assert_eq!(windows_found(&std::fs::read(&pb).unwrap(), &init2), 0);
}

#[test]
fn a_busy_reader_defers_the_wal_truncation_until_it_is_gone() {
    let (pa, pb) = (temp("reader-a"), temp("reader-b"));
    let a = Device::open(&pa).unwrap();
    let b = Device::open(&pb).unwrap();
    let (_, old) = invited(&a, &b, &pb);
    let (init, _, _) = private_keys(&old);
    rotate(&b);
    // A second connection pins a read snapshot.
    let reader = rusqlite::Connection::open(&pb).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT COUNT(*) FROM openmls_key_packages", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(
        b.retire_superseded_last_resort_key_packages().unwrap(),
        1,
        "a busy reader never fails the retirement"
    );
    assert!(!bundles(&pb).contains(&old));
    assert!(
        wal_truncate_pending(&pb),
        "the pending truncation is recorded"
    );
    assert!(!wal_bytes(&pb).is_empty());
    reader.execute_batch("COMMIT").unwrap();
    drop(reader);
    // The next transaction retries it.
    assert_eq!(b.sweep_last_resort_key_packages().unwrap(), 0);
    assert_eq!(wal_bytes(&pb).len(), 0, "WAL not truncated on retry");
    assert!(!wal_truncate_pending(&pb));
    assert_eq!(windows_found(&std::fs::read(&pb).unwrap(), &init), 0);

    // Pending across a restart: the next open retries it.
    let (_, old2) = invited(&a, &b, &pb);
    rotate(&b);
    let reader = rusqlite::Connection::open(&pb).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT COUNT(*) FROM openmls_key_packages", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(
        b.retire_superseded_last_resort_key_packages().unwrap(),
        2,
        "old2 and the one before it"
    );
    assert!(!bundles(&pb).contains(&old2));
    assert!(wal_truncate_pending(&pb));
    drop(b);
    reader.execute_batch("COMMIT").unwrap();
    drop(reader);
    let _b = Device::open(&pb).unwrap();
    assert!(
        !wal_truncate_pending(&pb),
        "open did not retry the truncation"
    );
    assert_eq!(wal_bytes(&pb).len(), 0);
}

#[test]
fn nothing_is_retired_until_a_newer_one_is_confirmed_published() {
    let pb = temp("gated-b");
    let b = Device::open(&pb).unwrap();
    let first = rotate(&b);
    let second = b.new_last_resort_key_package_with_ref().unwrap();
    // Not confirmed: a year later, still nothing is replaced or retired.
    drop(b);
    age_everything(&pb, 365 * 24 * 60 * 60);
    let b = Device::open(&pb).unwrap();
    assert_eq!(b.sweep_last_resort_key_packages().unwrap(), 0);
    assert_eq!(b.retire_superseded_last_resort_key_packages().unwrap(), 0);
    assert_eq!(bundles(&pb).len(), 2);
    assert!(tracked(&pb).iter().all(|(_, s)| s.is_none()));
    // Confirmed now: the grace period starts now, not at creation.
    assert_eq!(
        b.mark_last_resort_published(&second.key_package_ref)
            .unwrap(),
        0
    );
    assert_eq!(b.sweep_last_resort_key_packages().unwrap(), 0);
    assert_eq!(bundles(&pb).len(), 2);
    let t = tracked(&pb);
    assert_eq!(t[0].0, first);
    assert!(t[0].1.unwrap() >= now() - 5, "replaced at the confirmation");
    assert!(t[1].1.is_none());
    drop(b);
    age_replacements(&pb, LAST_RESORT_GRACE_SECONDS);
    let _b = Device::open(&pb).unwrap();
    assert_eq!(tracked(&pb), vec![(second.key_package_ref, None)]);
    assert_eq!(bundles(&pb).len(), 1);
}

#[test]
fn confirming_a_publish_is_idempotent_and_refuses_unknown_or_replaced_ones() {
    let pb = temp("mark-b");
    let b = Device::open(&pb).unwrap();
    let first = rotate(&b);
    let second = b.new_last_resort_key_package_with_ref().unwrap();
    assert!(matches!(
        b.mark_last_resort_published(&[7u8; 32]),
        Err(securecore_core::Error::Refused(_))
    ));
    b.mark_last_resort_published(&second.key_package_ref)
        .unwrap();
    let after = tracked(&pb);
    assert!(after[0].1.is_some() && after[1].1.is_none());
    assert_eq!(
        b.mark_last_resort_published(&second.key_package_ref)
            .unwrap(),
        0
    );
    assert_eq!(
        tracked(&pb),
        after,
        "a repeated confirmation changes nothing"
    );
    // A late confirmation of the replaced one must not bring it back.
    assert!(matches!(
        b.mark_last_resort_published(&first),
        Err(securecore_core::Error::Refused(_))
    ));
    assert_eq!(tracked(&pb), after);
    assert_eq!(b.retire_superseded_last_resort_key_packages().unwrap(), 1);
    assert!(matches!(
        b.mark_last_resort_published(&first),
        Err(securecore_core::Error::Refused(_))
    ));
    assert_eq!(tracked(&pb), vec![(second.key_package_ref, None)]);
}

#[test]
fn the_latest_confirmed_publish_is_current_whatever_order_they_were_created_in() {
    let (pa, pb) = (temp("order-a"), temp("order-b"));
    let a = Device::open(&pa).unwrap();
    let b = Device::open(&pb).unwrap();
    let current = rotate(&b);
    let older = b.new_last_resort_key_package_with_ref().unwrap();
    let newer = b.new_last_resort_key_package_with_ref().unwrap();
    // The newer one is confirmed first: it replaces the current one, never the
    // older unconfirmed one (its publish may still be confirmed).
    b.mark_last_resort_published(&newer.key_package_ref)
        .unwrap();
    let t = tracked(&pb);
    assert_eq!(t[0].0, current);
    assert!(t[0].1.is_some());
    assert_eq!(t[1], (older.key_package_ref.clone(), None));
    assert_eq!(t[2], (newer.key_package_ref.clone(), None));
    // A year later the older unconfirmed one is still kept.
    drop(b);
    age_everything(&pb, 365 * 24 * 60 * 60);
    let b = Device::open(&pb).unwrap();
    assert_eq!(b.retire_superseded_last_resort_key_packages().unwrap(), 0);
    assert_eq!(
        tracked(&pb),
        vec![
            (older.key_package_ref.clone(), None),
            (newer.key_package_ref.clone(), None)
        ]
    );
    // The older one is confirmed last: it is the current one now, and the
    // newer one (confirmed earlier) is the one replaced.
    b.mark_last_resort_published(&older.key_package_ref)
        .unwrap();
    let t = tracked(&pb);
    assert_eq!(t[0], (older.key_package_ref.clone(), None));
    assert_eq!(t[1].0, newer.key_package_ref);
    assert!(t[1].1.is_some());
    assert_eq!(b.retire_superseded_last_resort_key_packages().unwrap(), 1);
    assert_eq!(tracked(&pb), vec![(older.key_package_ref.clone(), None)]);
    // A Welcome to the current (older-created) one still joins.
    let g = a
        .create_group_with_peer(&older.key_package, &b.public_key())
        .unwrap();
    b.expect_peer(&a.public_key()).unwrap();
    assert!(matches!(
        b.process_delivery("w", &g.welcome),
        Delivery::Processed(..)
    ));
}

#[test]
fn at_most_three_are_kept_unconfirmed_and_their_bytes_can_be_published_again() {
    let pb = temp("cap-b");
    let b = Device::open(&pb).unwrap();
    let current = rotate(&b);
    let p: Vec<_> = (0..3)
        .map(|_| b.new_last_resort_key_package_with_ref().unwrap())
        .collect();
    assert_eq!(MAX_UNCONFIRMED_LAST_RESORT_KEY_PACKAGES, 3);
    assert_eq!(bundles(&pb).len(), 4);
    assert_eq!(b.pending_last_resort_key_packages().unwrap(), p);
    // The same bytes as at creation, also after a restart.
    drop(b);
    let b = Device::open(&pb).unwrap();
    for kp in &p {
        assert_eq!(
            b.last_resort_key_package(&kp.key_package_ref).unwrap(),
            Some(kp.key_package.clone())
        );
    }
    assert!(b.last_resort_key_package(&current).unwrap().is_some());
    assert_eq!(b.last_resort_key_package(&[7u8; 32]).unwrap(), None);
    // A fourth unconfirmed one retires the oldest unconfirmed one at once;
    // the confirmed current one is kept.
    let fourth = b.new_last_resort_key_package_with_ref().unwrap();
    assert_eq!(bundles(&pb).len(), 4);
    assert_eq!(
        b.last_resort_key_package(&p[0].key_package_ref).unwrap(),
        None
    );
    assert!(matches!(
        b.mark_last_resort_published(&p[0].key_package_ref),
        Err(securecore_core::Error::Refused(_))
    ));
    assert_eq!(
        b.pending_last_resort_key_packages().unwrap(),
        vec![p[1].clone(), p[2].clone(), fourth.clone()]
    );
    assert_eq!(tracked(&pb)[0], (current.clone(), None));
    assert!(!wal_truncate_pending(&pb));
    // The ref-less call is capped the same way.
    b.new_last_resort_key_package().unwrap();
    assert_eq!(bundles(&pb).len(), 4);
    assert_eq!(b.pending_last_resort_key_packages().unwrap().len(), 3);
    assert_eq!(tracked(&pb)[0], (current, None));
    // Confirming one makes it current; the others stay pending.
    b.mark_last_resort_published(&fourth.key_package_ref)
        .unwrap();
    assert_eq!(b.pending_last_resort_key_packages().unwrap().len(), 2);
    assert_eq!(b.retire_superseded_last_resort_key_packages().unwrap(), 1);
    assert_eq!(bundles(&pb).len(), 3);
}

#[test]
fn a_store_with_an_earlier_tracking_table_opens_and_keeps_every_key() {
    for (tag, ddl, insert) in [
        (
            "mig1",
            "CREATE TABLE securecore_last_resort_key_packages (\
             key_package_ref BLOB PRIMARY KEY NOT NULL, not_after INTEGER NOT NULL, \
             created_at INTEGER NOT NULL, superseded_at INTEGER) STRICT",
            "INSERT INTO securecore_last_resort_key_packages \
             (key_package_ref, not_after, created_at, superseded_at) VALUES (?1, 0, 0, ?2)",
        ),
        (
            "mig2",
            "CREATE TABLE securecore_last_resort_key_packages (\
             id INTEGER PRIMARY KEY AUTOINCREMENT, key_package_ref BLOB NOT NULL UNIQUE, \
             not_after INTEGER NOT NULL, created_at INTEGER NOT NULL, published_at INTEGER, \
             superseded_at INTEGER) STRICT",
            "INSERT INTO securecore_last_resort_key_packages \
             (key_package_ref, not_after, created_at, published_at, superseded_at) \
             VALUES (?1, 0, 0, 0, ?2)",
        ),
    ] {
        let pb = temp(tag);
        let b = Device::open(&pb).unwrap();
        let first = rotate(&b);
        let second = rotate(&b);
        drop(b);
        // The earlier shape, with the first one replaced long ago.
        let c = rusqlite::Connection::open(&pb).unwrap();
        c.execute_batch("DROP TABLE securecore_last_resort_key_packages")
            .unwrap();
        c.execute_batch(ddl).unwrap();
        c.execute(insert, rusqlite::params![first, 1_i64]).unwrap();
        c.execute(insert, rusqlite::params![second, None::<i64>])
            .unwrap();
        drop(c);

        let b = Device::open(&pb).unwrap();
        assert_eq!(b.last_resort_retirement_error(), None);
        assert_eq!(
            bundles(&pb).len(),
            2,
            "{tag}: nothing retired by the migration"
        );
        let t = tracked(&pb);
        assert_eq!(t.len(), 2, "{tag}: both adopted again");
        assert!(t.iter().all(|(_, s)| s.is_none()), "{tag}: none replaced");
        assert_eq!(b.retire_superseded_last_resort_key_packages().unwrap(), 0);
        drop(b);
        // Opens again without migrating twice; a newer confirmed one replaces both.
        let b = Device::open(&pb).unwrap();
        let current = rotate(&b);
        assert_eq!(b.retire_superseded_last_resort_key_packages().unwrap(), 2);
        assert_eq!(tracked(&pb), vec![(current, None)]);
        assert_eq!(bundles(&pb).len(), 1);
    }
}

#[test]
fn a_failing_retirement_on_open_keeps_the_keys_and_the_store_opens() {
    let pb = temp("failsafe-b");
    let b = Device::open(&pb).unwrap();
    rotate(&b);
    rotate(&b);
    drop(b);
    age_replacements(&pb, LAST_RESORT_GRACE_SECONDS);
    // Make every retirement fail at its last step.
    let c = rusqlite::Connection::open(&pb).unwrap();
    c.execute_batch(
        "CREATE TRIGGER fail_retire BEFORE DELETE ON securecore_last_resort_key_packages \
         BEGIN SELECT RAISE(ABORT, 'injected'); END;",
    )
    .unwrap();
    drop(c);
    let b = Device::open(&pb).expect("a failing retirement must not stop the open");
    assert!(b.last_resort_retirement_error().is_some());
    assert_eq!(bundles(&pb).len(), 2, "the keys are kept");
    assert_eq!(tracked(&pb).len(), 2);
    assert!(!wal_truncate_pending(&pb), "rolled back with it");
    // Deliveries are not blocked by it.
    assert!(!matches!(
        b.process_delivery("x", b"not a message"),
        Delivery::Held(_)
    ));
    assert!(b.last_resort_retirement_error().is_some());
    // The explicit calls report it.
    assert!(b.sweep_last_resort_key_packages().is_err());
    assert_eq!(bundles(&pb).len(), 2);
    // Fixed: the next sweep retires it and clears the error.
    let c = rusqlite::Connection::open(&pb).unwrap();
    c.execute_batch("DROP TRIGGER fail_retire").unwrap();
    drop(c);
    assert_eq!(b.sweep_last_resort_key_packages().unwrap(), 1);
    assert_eq!(b.last_resort_retirement_error(), None);
    assert_eq!(bundles(&pb).len(), 1);
}

#[test]
fn a_forward_clock_jump_never_retires_the_current_one() {
    let (pa, pb) = (temp("fwd-a"), temp("fwd-b"));
    let a = Device::open(&pa).unwrap();
    let b = Device::open(&pb).unwrap();
    let (_, old) = invited(&a, &b, &pb);
    let (welcome, current) = invited(&a, &b, &pb);
    let pending = b.new_last_resort_key_package_with_ref().unwrap();
    drop(b);
    // Ten years ahead: every lifetime has ended and every grace period is over.
    age_everything(&pb, 10 * 365 * 24 * 60 * 60);
    let b = Device::open(&pb).unwrap();
    let rows = bundles(&pb);
    assert!(!rows.contains(&old), "the replaced one is retired");
    assert!(rows.contains(&current), "the current one is kept");
    let t = tracked(&pb);
    assert_eq!(t.len(), 2);
    assert_eq!(
        t[1],
        (pending.key_package_ref, None),
        "the unconfirmed one is kept"
    );
    assert_eq!(b.retire_superseded_last_resort_key_packages().unwrap(), 0);
    b.expect_peer(&a.public_key()).unwrap();
    assert!(!matches!(
        b.process_delivery("w", &welcome),
        Delivery::Held(_)
    ));
    assert!(bundles(&pb).contains(&current));
}

#[test]
fn a_backward_clock_jump_only_lengthens_the_grace_period() {
    let pb = temp("back-b");
    let b = Device::open(&pb).unwrap();
    rotate(&b);
    rotate(&b);
    drop(b);
    // Replaced 30 days "in the future": the clock was set back since.
    let c = rusqlite::Connection::open(&pb).unwrap();
    c.execute(
        "UPDATE securecore_last_resort_key_packages SET superseded_at = ?1 \
         WHERE superseded_at IS NOT NULL",
        [now() + 30 * 24 * 60 * 60],
    )
    .unwrap();
    drop(c);
    let b = Device::open(&pb).unwrap();
    assert_eq!(b.sweep_last_resort_key_packages().unwrap(), 0);
    let replaced = tracked(&pb)[0].1.unwrap();
    assert!(replaced <= now(), "a future time is moved to now");
    assert!(replaced >= now() - 5);
    drop(b);
    age_replacements(&pb, LAST_RESORT_GRACE_SECONDS - 60);
    let b = Device::open(&pb).unwrap();
    assert_eq!(b.sweep_last_resort_key_packages().unwrap(), 0);
    assert_eq!(bundles(&pb).len(), 2);
    drop(b);
    age_replacements(&pb, 60);
    let b = Device::open(&pb).unwrap();
    assert_eq!(bundles(&pb).len(), 1);
    assert_eq!(b.sweep_last_resort_key_packages().unwrap(), 0);
}

#[test]
fn the_explicit_retire_deletes_at_once_and_keeps_the_current_one() {
    let (pa, pb) = (temp("now-a"), temp("now-b"));
    let a = Device::open(&pa).unwrap();
    let b = Device::open(&pb).unwrap();
    let (old_welcome, old) = invited(&a, &b, &pb);
    let (new_welcome, new) = invited(&a, &b, &pb);
    assert_eq!(b.retire_superseded_last_resort_key_packages().unwrap(), 1);
    assert_eq!(
        b.retire_superseded_last_resort_key_packages().unwrap(),
        0,
        "idempotent"
    );
    let rows = bundles(&pb);
    assert!(!rows.contains(&old) && rows.contains(&new));
    b.expect_peer(&a.public_key()).unwrap();
    assert!(matches!(
        b.process_delivery("old", &old_welcome),
        Delivery::Rejected(_)
    ));
    assert!(matches!(
        b.process_delivery("new", &new_welcome),
        Delivery::Processed(..)
    ));
}

#[test]
fn an_expired_current_last_resort_key_package_is_kept() {
    let pb = temp("expired-b");
    let b = Device::open(&pb).unwrap();
    rotate(&b);
    assert_eq!(bundles(&pb).len(), 1);
    drop(b);
    // Its lifetime ended long ago, and it was created and confirmed long ago.
    age_everything(&pb, 60 * 24 * 60 * 60);
    let b = Device::open(&pb).unwrap();
    assert_eq!(b.sweep_last_resort_key_packages().unwrap(), 0);
    assert_eq!(b.retire_superseded_last_resort_key_packages().unwrap(), 0);
    assert_eq!(bundles(&pb).len(), 1, "the current one is never retired");
    assert_eq!(tracked(&pb).len(), 1);
    // Replacing it (and confirming) makes it retirable.
    rotate(&b);
    assert_eq!(b.retire_superseded_last_resort_key_packages().unwrap(), 1);
    assert_eq!(bundles(&pb).len(), 1);
}

#[test]
fn invitations_held_for_a_retired_key_package_are_dropped() {
    let (pa, pb) = (temp("held-a"), temp("held-b"));
    let a = Device::open(&pa).unwrap();
    let b = Device::open(&pb).unwrap();
    let (welcome, _) = invited(&a, &b, &pb);
    let inviter = a.public_key();
    assert!(matches!(
        b.process_envelope("w", &[&welcome], Some(&inviter))[0],
        Delivery::Pending(securecore_store::Pending::Invitation { .. })
    ));
    rotate(&b);
    assert_eq!(
        b.pending_invitations().unwrap().len(),
        1,
        "kept in the grace period"
    );
    assert_eq!(b.retire_superseded_last_resort_key_packages().unwrap(), 1);
    assert!(b.pending_invitations().unwrap().is_empty());
    assert!(b.expect_peer(&inviter).unwrap().delivered.is_empty());
    assert!(b.groups().unwrap().is_empty());
}

#[test]
fn untracked_last_resort_key_packages_are_adopted_once() {
    // A store whose last-resort KeyPackages were created before they were tracked.
    let pb = temp("adopt-b");
    let b = Device::open(&pb).unwrap();
    b.new_last_resort_key_package().unwrap();
    b.new_last_resort_key_package().unwrap();
    b.new_key_packages(2).unwrap();
    drop(b);
    let c = rusqlite::Connection::open(&pb).unwrap();
    c.execute_batch(
        "DELETE FROM securecore_last_resort_key_packages; \
         DELETE FROM securecore_meta WHERE k = 'last_resort_key_packages_adopted';",
    )
    .unwrap();
    // A row that does not decode must not stop the store from opening.
    let provider_version: i64 = c
        .query_row(
            "SELECT provider_version FROM openmls_key_packages LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    c.execute(
        "INSERT INTO openmls_key_packages (key_package_ref, key_package, provider_version) \
         VALUES (X'00', X'7b6e6f74206a736f6e', ?1)",
        [provider_version],
    )
    .unwrap();
    drop(c);
    assert_eq!(bundles(&pb).len(), 5);

    let b = Device::open(&pb).unwrap();
    let t = tracked(&pb);
    assert_eq!(t.len(), 2, "only the last-resort ones are adopted");
    // Either may be the one peers fetch: neither is replaced on adoption.
    assert!(
        t.iter().all(|(_, s)| s.is_none()),
        "none replaced on adoption"
    );
    assert_eq!(b.retire_superseded_last_resort_key_packages().unwrap(), 0);
    drop(b);
    age_everything(&pb, 365 * 24 * 60 * 60);
    let b = Device::open(&pb).unwrap();
    assert_eq!(bundles(&pb).len(), 5, "nothing retired by time alone");
    // A newer confirmed one replaces both.
    let current = rotate(&b);
    assert_eq!(b.retire_superseded_last_resort_key_packages().unwrap(), 2);
    assert_eq!(
        bundles(&pb).len(),
        4,
        "the one-time KeyPackages and the undecodable row are untouched"
    );
    drop(b);
    // Adoption does not run again (a fresh one would re-add nothing anyway).
    let _b = Device::open(&pb).unwrap();
    assert_eq!(tracked(&pb), vec![(current, None)]);
}

#[test]
fn a_one_time_key_package_is_deleted_when_used() {
    let (pa, pb) = (temp("once-a"), temp("once-b"));
    let a = Device::open(&pa).unwrap();
    let b = Device::open(&pb).unwrap();
    let before = bundles(&pb);
    let kp = b.new_key_packages(1).unwrap().remove(0);
    let blob = bundles(&pb)
        .into_iter()
        .find(|x| !before.contains(x))
        .unwrap();
    let g = a.create_group_with_peer(&kp, &b.public_key()).unwrap();
    b.expect_peer(&a.public_key()).unwrap();
    assert!(matches!(
        b.process_delivery("w", &g.welcome),
        Delivery::Processed(..)
    ));
    assert!(
        !bundles(&pb).contains(&blob),
        "one-time bundle kept after use"
    );
    assert!(
        tracked(&pb).is_empty(),
        "one-time KeyPackages are not tracked"
    );
}

/// Child half of the crash test: run when SC_LR_CRASH_CHILD names the database.
#[test]
#[ignore = "run only as the child process of the retirement crash test"]
fn lr_crash_child() {
    let Ok(path) = std::env::var("SC_LR_CRASH_CHILD") else {
        return;
    };
    // SECURECORE_FAULT aborts inside the retirement that open runs.
    let _ = Device::open(Path::new(&path));
    unreachable!("the fault point should have aborted the process");
}

/// Child half of the delivery-path crash test: open (nothing is due yet), let
/// the grace period pass, record the state, then process a delivery, whose
/// retirement the fault point aborts.
#[test]
#[ignore = "run only as the child process of the delivery-path crash test"]
fn lr_delivery_crash_child() {
    let (Ok(path), Ok(state)) = (
        std::env::var("SC_LR_DELIVERY_CHILD"),
        std::env::var("SC_LR_DELIVERY_STATE"),
    ) else {
        return;
    };
    let path = PathBuf::from(path);
    let b = Device::open(&path).unwrap();
    age_replacements(&path, LAST_RESORT_GRACE_SECONDS);
    std::fs::write(&state, dump(&path)).unwrap();
    let _ = b.process_delivery("w", b"any delivery");
    unreachable!("the fault point should have aborted the process");
}

#[cfg(feature = "fault-injection")]
fn crash_during_retirement(fault: &str) {
    let (pa, pb) = (
        temp(&format!("crash-{fault}-a")),
        temp(&format!("crash-{fault}-b")),
    );
    let a = Device::open(&pa).unwrap();
    let b = Device::open(&pb).unwrap();
    let (welcome, old) = invited(&a, &b, &pb);
    rotate(&b);
    drop(b);
    age_replacements(&pb, LAST_RESORT_GRACE_SECONDS);
    let before = dump(&pb);

    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "lr_crash_child", "--ignored", "--nocapture"])
        .env("SC_LR_CRASH_CHILD", &pb)
        .env("SECURECORE_FAULT", fault)
        .status()
        .unwrap();
    assert!(
        aborted_at_fault_point(status),
        "child must have been killed inside the retirement: {status:?}"
    );
    // The interrupted retirement changed nothing ...
    assert_eq!(before, dump(&pb), "a killed retirement left partial state");
    assert!(bundles(&pb).contains(&old));
    // ... and the next open completes it, once.
    let b = Device::open(&pb).unwrap();
    assert!(!bundles(&pb).contains(&old));
    assert_eq!(tracked(&pb).len(), 1);
    assert_eq!(b.sweep_last_resort_key_packages().unwrap(), 0);
    assert_eq!(b.retire_superseded_last_resort_key_packages().unwrap(), 0);
    b.expect_peer(&a.public_key()).unwrap();
    assert!(matches!(
        b.process_delivery("w", &welcome),
        Delivery::Rejected(_)
    ));
}

#[cfg(feature = "fault-injection")]
#[test]
fn a_crash_between_deleting_the_keys_and_the_tracking_row_is_rolled_back_and_redone() {
    crash_during_retirement("last_resort_retire");
}

#[cfg(feature = "fault-injection")]
#[test]
fn a_crash_before_the_retirement_commits_is_rolled_back_and_redone() {
    crash_during_retirement("before_commit");
}

#[cfg(feature = "fault-injection")]
#[test]
fn a_crash_in_the_retirement_on_the_delivery_path_is_rolled_back_and_redone() {
    let (pa, pb) = (temp("dcrash-a"), temp("dcrash-b"));
    let a = Device::open(&pa).unwrap();
    let b = Device::open(&pb).unwrap();
    let (welcome, old) = invited(&a, &b, &pb);
    rotate(&b);
    drop(b);
    let state = temp("dcrash-state");

    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "lr_delivery_crash_child",
            "--ignored",
            "--nocapture",
        ])
        .env("SC_LR_DELIVERY_CHILD", &pb)
        .env("SC_LR_DELIVERY_STATE", &state)
        .env("SECURECORE_FAULT", "last_resort_retire")
        .status()
        .unwrap();
    assert!(
        aborted_at_fault_point(status),
        "child must have been killed inside the retirement: {status:?}"
    );
    // Nothing of the interrupted transaction is left: not the key deletion, not
    // the expiry, not the attempt count.
    let before = std::fs::read_to_string(&state).unwrap();
    assert!(before.contains(&hex(&old)));
    assert_eq!(before, dump(&pb), "a killed retirement left partial state");
    // The next open completes it, once.
    let b = Device::open(&pb).unwrap();
    assert!(!bundles(&pb).contains(&old));
    assert_eq!(tracked(&pb).len(), 1);
    assert_eq!(b.sweep_last_resort_key_packages().unwrap(), 0);
    b.expect_peer(&a.public_key()).unwrap();
    assert!(matches!(
        b.process_delivery("w", &welcome),
        Delivery::Rejected(_)
    ));
}

/// Child half of the WAL crash test: create and replace a last-resort
/// KeyPackage in this session (so its keys are in the WAL), record its bundle,
/// then retire it; the fault point aborts after the retirement commits and
/// before the WAL is truncated.
#[test]
#[ignore = "run only as the child process of the WAL truncation crash test"]
fn lr_wal_crash_child() {
    let (Ok(path), Ok(state)) = (
        std::env::var("SC_LR_WAL_CHILD"),
        std::env::var("SC_LR_WAL_STATE"),
    ) else {
        return;
    };
    let path = PathBuf::from(path);
    let b = Device::open(&path).unwrap();
    let before = bundles(&path);
    rotate(&b);
    let old = bundles(&path)
        .into_iter()
        .find(|x| !before.contains(x))
        .unwrap();
    rotate(&b);
    std::fs::write(&state, &old).unwrap();
    let _ = b.retire_superseded_last_resort_key_packages();
    unreachable!("the fault point should have aborted the process");
}

#[cfg(feature = "fault-injection")]
#[test]
fn a_crash_between_the_retirement_and_the_wal_truncation_is_finished_on_the_next_open() {
    let pb = temp("walcrash-b");
    drop(Device::open(&pb).unwrap());
    let state = temp("walcrash-state");
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "lr_wal_crash_child", "--ignored", "--nocapture"])
        .env("SC_LR_WAL_CHILD", &pb)
        .env("SC_LR_WAL_STATE", &state)
        .env("SECURECORE_FAULT", "before_wal_truncate")
        .status()
        .unwrap();
    assert!(
        aborted_at_fault_point(status),
        "child must have been killed before the WAL truncation: {status:?}"
    );
    let old = std::fs::read(&state).unwrap();
    let (init, enc, _) = private_keys(&old);
    // The retirement committed, the truncation did not run: the old keys are
    // still in the WAL, and the duty is recorded in the store itself.
    assert!(windows_found(&wal_bytes(&pb), &init) > 0);
    let c = rusqlite::Connection::open_with_flags(&pb, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap();
    let flag: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM securecore_meta WHERE k = 'wal_truncate_pending'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let kept: i64 = c
        .query_row("SELECT COUNT(*) FROM openmls_key_packages", [], |r| {
            r.get(0)
        })
        .unwrap();
    drop(c);
    assert_eq!(
        flag, 1,
        "the pending truncation was not recorded with the retirement"
    );
    assert_eq!(kept, 1, "the retirement did not commit");
    assert!(
        windows_found(&wal_bytes(&pb), &init) > 0,
        "nothing else may have truncated the WAL"
    );
    // The next open finishes it.
    let _b = Device::open(&pb).unwrap();
    assert_eq!(wal_bytes(&pb).len(), 0, "WAL not truncated on open");
    assert!(!wal_truncate_pending(&pb));
    let file = std::fs::read(&pb).unwrap();
    assert_eq!(
        windows_found(&file, &init),
        0,
        "old init key left in the file"
    );
    assert_eq!(
        windows_found(&file, &enc),
        0,
        "old encryption key left in the file"
    );
    assert!(!bundles(&pb).contains(&old));
}

/// Two connections on one store: A truncates the WAL after its retirement; between
/// A's checkpoint and A's clearing of the duty, B retires other keys and commits, while a reader keeps B (and A's
/// second checkpoint) from truncating. A must clear only its own duty, so B's stays recorded and B's next
/// transaction truncates the WAL. Interleaved deterministically through a fault-injection hook.
#[cfg(feature = "fault-injection")]
#[test]
fn a_concurrent_retirement_keeps_its_wal_duty_when_another_connection_truncates() {
    use std::cell::RefCell;
    use std::rc::Rc;

    let (pa, pb) = (temp("race-a"), temp("race-b"));
    let peer = Device::open(&pa).unwrap();
    let conn_a = Device::open(&pb).unwrap();
    let conn_b = Device::open(&pb).unwrap();
    let (_, old0) = invited(&peer, &conn_a, &pb);
    let (_, current) = invited(&peer, &conn_a, &pb);

    // Run inside A's truncation, after its checkpoint succeeded and before it clears the duty.
    type Hooked = (Device, rusqlite::Connection, Vec<u8>);
    let state: Rc<RefCell<Option<Hooked>>> = Rc::new(RefCell::new(None));
    let hook_state = Rc::clone(&state);
    let hook_pb = pb.clone();
    securecore_store::set_fault_hook(
        "after_wal_checkpoint",
        Box::new(move || {
            // A reader pins a snapshot: no checkpoint can truncate the WAL while it is open.
            let reader = rusqlite::Connection::open(&hook_pb).unwrap();
            reader.execute_batch("BEGIN").unwrap();
            let _: i64 = reader
                .query_row("SELECT COUNT(*) FROM openmls_key_packages", [], |r| {
                    r.get(0)
                })
                .unwrap();
            // B writes pages holding new keys (`fresh`), replaces them and retires them (and `current`):
            // committed, its truncation blocked by the reader.
            let (_, fresh) = invited(&peer, &conn_b, &hook_pb);
            invited(&peer, &conn_b, &hook_pb);
            assert_eq!(
                conn_b.retire_superseded_last_resort_key_packages().unwrap(),
                2
            );
            let rows = bundles(&hook_pb);
            assert!(!rows.contains(&fresh) && !rows.contains(&current));
            *hook_state.borrow_mut() = Some((conn_b, reader, fresh));
        }),
    );
    assert_eq!(
        conn_a.retire_superseded_last_resort_key_packages().unwrap(),
        1,
        "A retires old0"
    );
    assert!(!bundles(&pb).contains(&old0));
    let (conn_b, reader, fresh) = state.borrow_mut().take().expect("the hook ran");
    let (init1, _, _) = private_keys(&fresh);
    // Positive control: B's retired keys are still in the WAL.
    assert!(windows_found(&wal_bytes(&pb), &init1) > 0);
    assert!(
        wal_truncate_pending(&pb),
        "A cleared B's WAL duty although the WAL still holds B's retired keys"
    );
    reader.execute_batch("COMMIT").unwrap();
    drop(reader);
    // B's next transaction finds its duty and truncates the WAL.
    assert_eq!(conn_b.sweep_last_resort_key_packages().unwrap(), 0);
    assert!(!wal_truncate_pending(&pb));
    assert_eq!(wal_bytes(&pb).len(), 0, "WAL not truncated");
    assert_eq!(windows_found(&std::fs::read(&pb).unwrap(), &init1), 0);
}
