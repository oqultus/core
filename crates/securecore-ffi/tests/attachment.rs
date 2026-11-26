//! FFI attachment surface: round trip, fail-closed errors, and the
//! cross-platform known-answer size table the Android and iOS vector tests
//! also check.

use securecore_ffi::{
    attachment_cipher_size, attachment_open_file, attachment_seal_file, attachment_sweep_staging,
    AttachmentFfiError,
};

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("sc-ffi-att-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn p(d: &std::path::Path, n: &str) -> String {
    d.join(n).to_string_lossy().into_owned()
}

#[test]
fn round_trip() {
    let d = dir("rt");
    let pt: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(d.join("in"), &pt).unwrap();
    let s = attachment_seal_file(p(&d, "in"), p(&d, "c.oqa")).unwrap();
    assert_eq!(s.file_key.len(), 32);
    assert_eq!(s.chash.len(), 32);
    assert_eq!(s.cipher_size, attachment_cipher_size(s.plain_size));
    attachment_open_file(
        p(&d, "c.oqa"),
        p(&d, "out"),
        s.file_key,
        s.chash,
        s.plain_size,
    )
    .unwrap();
    assert_eq!(std::fs::read(d.join("out")).unwrap(), pt);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn errors_map() {
    let d = dir("err");
    std::fs::write(d.join("in"), b"hello").unwrap();
    let s = attachment_seal_file(p(&d, "in"), p(&d, "c.oqa")).unwrap();
    let mut bad = s.chash.clone();
    bad[0] ^= 1;
    assert!(matches!(
        attachment_open_file(
            p(&d, "c.oqa"),
            p(&d, "o1"),
            s.file_key.clone(),
            bad,
            s.plain_size
        ),
        Err(AttachmentFfiError::HashMismatch)
    ));
    assert!(matches!(
        attachment_open_file(
            p(&d, "c.oqa"),
            p(&d, "o2"),
            vec![0; 31],
            s.chash.clone(),
            s.plain_size
        ),
        Err(AttachmentFfiError::BadArgument)
    ));
    assert!(matches!(
        attachment_seal_file(p(&d, "in"), p(&d, "c.oqa")),
        Err(AttachmentFfiError::DestinationExists)
    ));
    assert!(!d.join("o1").exists() && !d.join("o2").exists());
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn cipher_size_table() {
    // Same table as the app's Kotlin and Swift vector tests.
    for (plain, cipher) in [
        (0u64, 0u64),
        (1, 33),
        (100, 136),
        (65_536, 65_568),
        (65_537, 67_632),
        (104_857_601, 0),
    ] {
        assert_eq!(attachment_cipher_size(plain), cipher, "plain {plain}");
    }
}

#[test]
fn sweep_staging_via_ffi() {
    let d = dir("sweep");
    std::fs::write(d.join(".oqa-staging-0123"), b"partial").unwrap();
    std::fs::write(d.join("other"), b"x").unwrap();
    assert_eq!(attachment_sweep_staging(p(&d, "")).unwrap(), 1);
    assert!(d.join("other").exists());
    std::fs::remove_dir_all(&d).unwrap();
}
