//! At rest: SQLCipher sealing of the whole store.

use securecore_store::{Device, AT_REST_KEY_BYTES};

fn tmp(name: &str) -> std::path::PathBuf {
    let dir =
        std::env::temp_dir().join(format!("securecore-at-rest-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("device.sqlite")
}

const KEY: [u8; AT_REST_KEY_BYTES] = [0x5a; AT_REST_KEY_BYTES];

#[test]
fn sealed_store_reopens_with_its_key_and_keeps_identity() {
    let p = tmp("reopen");
    let first = Device::open_sealed(&p, &KEY).unwrap();
    assert!(first.at_rest_sealed());
    let id = first.public_key();
    let kps = first.new_key_packages(2).unwrap();
    assert_eq!(kps.len(), 2);
    drop(first);
    let again = Device::open_sealed(&p, &KEY).unwrap();
    assert_eq!(again.public_key(), id);
}

#[test]
fn sealed_file_has_no_plaintext_sqlite_header_or_identity() {
    let p = tmp("bytes");
    let d = Device::open_sealed(&p, &KEY).unwrap();
    let id = d.public_key();
    d.new_key_packages(3).unwrap();
    // Read while the store is open, so the WAL still exists and holds recent pages.
    let wal = std::fs::read(p.with_file_name("device.sqlite-wal")).expect("WAL present while open");
    assert!(!wal.is_empty());
    let mut bytes = std::fs::read(&p).unwrap();
    bytes.extend(wal);
    drop(d);
    assert!(
        !bytes.windows(16).any(|w| w == b"SQLite format 3\0"),
        "plaintext SQLite header"
    );
    assert!(
        !bytes.windows(id.len()).any(|w| w == id.as_slice()),
        "public key visible at rest"
    );
    assert!(
        !bytes.windows(14).any(|w| w == b"securecore_met"),
        "schema visible at rest"
    );
}

#[test]
fn wrong_key_and_unsealed_open_fail_without_changing_the_file() {
    let p = tmp("wrong");
    drop(Device::open_sealed(&p, &KEY).unwrap());
    let before = std::fs::read(&p).unwrap();
    assert!(Device::open_sealed(&p, &[0x11; AT_REST_KEY_BYTES]).is_err());
    assert!(Device::open(&p).is_err());
    assert_eq!(std::fs::read(&p).unwrap(), before);
}

#[test]
fn key_length_is_enforced_and_unsealed_stores_still_work() {
    let p = tmp("len");
    assert!(Device::open_sealed(&p, &[0u8; 16]).is_err());
    let u = Device::open(&tmp("plain")).unwrap();
    assert!(!u.at_rest_sealed());
    // An existing unsealed store cannot be opened sealed (no silent re-key).
    let q = tmp("plain2");
    drop(Device::open(&q).unwrap());
    assert!(Device::open_sealed(&q, &KEY).is_err());
}

/// Only a wrong key / not-a-database and corruption are PERMANENT open failures, with stable messages;
/// a store that is merely busy is not.
#[test]
fn open_failures_are_classified() {
    use securecore_store::{OPEN_ERR_CORRUPT, OPEN_ERR_KEY_DOES_NOT_OPEN};
    let storage = |e: securecore_core::Error| match e {
        securecore_core::Error::Storage(m) => m,
        other => panic!("{other:?}"),
    };

    // Wrong key: exactly the stable message.
    let p = tmp("classify-key");
    drop(Device::open_sealed(&p, &KEY).unwrap());
    let err = Device::open_sealed(&p, &[0x22; AT_REST_KEY_BYTES])
        .err()
        .unwrap();
    assert_eq!(storage(err), OPEN_ERR_KEY_DOES_NOT_OPEN);

    // Busy: another connection holds the database in EXCLUSIVE locking mode with a write in progress, so even a
    // reader blocks (WAL readers are otherwise never blocked). The open must wait out the busy timeout
    // and fail TRANSIENTLY, never as a wrong key or corruption. (Mutation-checked: classifying any failure of the
    // key-check read as "does not open", the v0.2.0 behaviour, fails this test.)
    let b = tmp("classify-busy");
    drop(Device::open_sealed(&b, &KEY).unwrap());
    let lock = rusqlite::Connection::open(&b).unwrap();
    lock.execute_batch(&format!(
        "PRAGMA key = \"x'{}'\"; PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE; \
         CREATE TABLE IF NOT EXISTS busy_probe (x INTEGER); INSERT INTO busy_probe VALUES (1);",
        "5a".repeat(AT_REST_KEY_BYTES)
    ))
    .unwrap();
    let started = std::time::Instant::now();
    let busy = Device::open_sealed(&b, &KEY).err().map(storage);
    let waited = started.elapsed();
    lock.execute_batch("ROLLBACK").unwrap();
    let m = busy.expect("an exclusively locked store must not open");
    assert_ne!(
        m, OPEN_ERR_KEY_DOES_NOT_OPEN,
        "busy misclassified as a wrong key"
    );
    assert_ne!(m, OPEN_ERR_CORRUPT, "busy misclassified as corrupt");
    assert!(
        waited >= std::time::Duration::from_secs(4),
        "busy timeout not applied before the key check: {waited:?}"
    );

    // Damaged beyond the first page: one of the two PERMANENT messages (never a transient one).
    let c = tmp("classify-corrupt");
    let d = Device::open_sealed(&c, &KEY).unwrap();
    d.new_key_packages(20).unwrap();
    drop(d);
    let mut bytes = std::fs::read(&c).unwrap();
    assert!(bytes.len() > 3 * 4096, "store has several pages");
    for b in bytes.iter_mut().skip(4096 + 100).take(512) {
        *b ^= 0xA5;
    }
    std::fs::write(&c, bytes).unwrap();
    let m = storage(Device::open_sealed(&c, &KEY).err().unwrap());
    assert!(
        m == OPEN_ERR_KEY_DOES_NOT_OPEN || m == OPEN_ERR_CORRUPT,
        "{m}"
    );
}
