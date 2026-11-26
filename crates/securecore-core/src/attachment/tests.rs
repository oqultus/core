use super::*;
use chacha20poly1305::aead::Aead;

const KEY: [u8; KEY_BYTES] = [0x42; KEY_BYTES];
const PREFIX: [u8; NONCE_PREFIX_BYTES] = [1, 2, 3, 4, 5, 6, 7];

fn content(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + 7) as u8).collect()
}

fn seal_vec(pt: &[u8]) -> (Vec<u8>, [u8; HASH_BYTES]) {
    let mut out = Vec::new();
    let h = seal_with(pt, pt.len() as u64, &mut out, &KEY, &PREFIX).expect("seal");
    (out, h)
}

fn open_vec(
    ct: &[u8],
    key: &[u8; KEY_BYTES],
    h: &[u8; HASH_BYTES],
    size: u64,
) -> Result<Vec<u8>, AttachmentError> {
    let mut out = Vec::new();
    open_with(ct, &mut out, key, h, size).map(|()| out)
}

fn sha(b: &[u8]) -> [u8; HASH_BYTES] {
    Sha256::digest(b).into()
}

#[test]
fn constants_agree() {
    assert_eq!(CHUNK_BYTES, 1usize << CHUNK_EXPONENT);
    assert_eq!(CHUNK_U64, CHUNK_BYTES as u64);
    assert_eq!(HEADER_U64, HEADER_BYTES as u64);
    assert_eq!(TAG_U64, TAG_BYTES as u64);
}

// ---- Padmé ----

#[test]
fn padme_values() {
    // Hand-computed from PURBs Algorithm 1.
    for (l, p) in [
        (0u64, 0u64),
        (1, 1),
        (2, 2),
        (7, 7),
        (8, 8),
        (9, 10),
        (100, 104),
        (1000, 1024),
        (65_537, 67_584),
        (100 * 1024 * 1024, 100 * 1024 * 1024),
        (100 * 1024 * 1024 - 1, 100 * 1024 * 1024),
    ] {
        assert_eq!(padme(l), p, "padme({l})");
    }
}

#[test]
fn padme_monotone_and_bounded() {
    let mut prev = 0;
    for l in 1..200_000u64 {
        let p = padme(l);
        assert!(p >= l && p >= prev);
        // overhead ≤ 12% for l ≥ 9
        if l >= 9 {
            assert!((p - l) * 100 <= l * 12, "padme({l}) = {p}");
        }
        prev = p;
    }
}

#[test]
fn cipher_size_bounds() {
    assert_eq!(cipher_size(0), None);
    assert_eq!(cipher_size(MAX_PLAINTEXT_BYTES + 1), None);
    assert_eq!(cipher_size(1), Some(16 + 1 + 16));
    // Design §3: 100 MiB → 16 + 104,857,600 + 1,600 × 16.
    assert_eq!(
        cipher_size(MAX_PLAINTEXT_BYTES),
        Some(16 + 104_857_600 + 1_600 * 16)
    );
}

// ---- Round trips ----

#[test]
fn round_trip_boundary_sizes() {
    for len in [
        1usize, 2, 15, 16, 17, 255, 4096, 65_535, 65_536, 65_537, 131_072, 131_073, 1_000_000,
    ] {
        let pt = content(len);
        let (ct, h) = seal_vec(&pt);
        assert_eq!(
            ct.len() as u64,
            cipher_size(len as u64).unwrap(),
            "len {len}"
        );
        assert_eq!(h, sha(&ct));
        assert_eq!(
            open_vec(&ct, &KEY, &h, len as u64).unwrap(),
            pt,
            "len {len}"
        );
    }
}

#[test]
fn empty_and_oversize_refused() {
    let mut out = Vec::new();
    assert_eq!(
        seal_with(&[][..], 0, &mut out, &KEY, &PREFIX),
        Err(AttachmentError::Empty)
    );
    assert_eq!(
        seal_with(&[][..], MAX_PLAINTEXT_BYTES + 1, &mut out, &KEY, &PREFIX),
        Err(AttachmentError::TooLarge)
    );
}

#[test]
fn source_size_must_match() {
    let pt = content(100);
    let mut out = Vec::new();
    assert_eq!(
        seal_with(&pt[..], 101, &mut out, &KEY, &PREFIX),
        Err(AttachmentError::SourceChanged)
    );
    let mut out = Vec::new();
    assert_eq!(
        seal_with(&pt[..], 99, &mut out, &KEY, &PREFIX),
        Err(AttachmentError::SourceChanged)
    );
}

// ---- Independent re-derivation of the format (not using aead::stream) ----

/// Rebuilds the OQA1 bytes with raw ChaCha20-Poly1305 and a hand-built nonce,
/// so the test pins the documented format rather than the library's behaviour.
fn reference_seal(pt: &[u8]) -> Vec<u8> {
    let mut hdr = [0u8; HEADER_BYTES];
    hdr[..4].copy_from_slice(b"OQA1");
    hdr[4] = 1;
    hdr[5] = 16;
    hdr[8..15].copy_from_slice(&PREFIX);
    let hk = Hkdf::<Sha256>::new(Some(&hdr), &KEY);
    let mut k = [0u8; 32];
    hk.expand(b"oQulta attachment v1 payload", &mut k).unwrap();
    let aead = ChaCha20Poly1305::new((&k).into());
    let padded = padme(pt.len() as u64) as usize;
    let mut body = pt.to_vec();
    body.resize(padded, 0);
    let chunks: Vec<&[u8]> = body.chunks(CHUNK_BYTES).collect();
    let mut out = hdr.to_vec();
    for (i, c) in chunks.iter().enumerate() {
        let mut nonce = [0u8; 12];
        nonce[..7].copy_from_slice(&PREFIX);
        nonce[7..11].copy_from_slice(&(i as u32).to_be_bytes());
        nonce[11] = u8::from(i + 1 == chunks.len());
        let ct = aead
            .encrypt((&nonce).into(), Payload { msg: c, aad: &hdr })
            .unwrap();
        out.extend_from_slice(&ct);
    }
    out
}

#[test]
fn matches_reference_construction() {
    for len in [1usize, 100, 65_536, 65_537, 200_000] {
        let pt = content(len);
        assert_eq!(seal_vec(&pt).0, reference_seal(&pt), "len {len}");
    }
}

/// Known-answer vector: fixed key, prefix and 100-byte input. The app's FFI
/// vector tests on Android and iOS check the same hash.
#[test]
fn known_answer_vector() {
    let pt = content(100);
    let (ct, h) = seal_vec(&pt);
    assert_eq!(ct.len(), 16 + 104 + 16);
    assert_eq!(
        &ct[..16],
        &[0x4f, 0x51, 0x41, 0x31, 1, 16, 0, 0, 1, 2, 3, 4, 5, 6, 7, 0]
    );
    assert_eq!(hex(&h), KAT_100_CHASH.trim());
}

const KAT_100_CHASH: &str = include_str!("kat_100_chash.txt");

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---- Mutations: every one must fail closed ----

fn sample() -> (Vec<u8>, Vec<u8>, [u8; HASH_BYTES]) {
    let pt = content(3 * CHUNK_BYTES + 1000);
    let (ct, h) = seal_vec(&pt);
    (pt, ct, h)
}

/// Opens with the hash recomputed over the mutated bytes, so the AEAD and
/// structure checks are tested on their own, not just the hash pin.
fn open_rehashed(ct: &[u8], size: u64) -> Result<Vec<u8>, AttachmentError> {
    open_vec(ct, &KEY, &sha(ct), size)
}

#[test]
fn bit_flip_anywhere_fails() {
    let (pt, ct, h) = sample();
    for pos in [
        0,
        4,
        5,
        6,
        8,
        14,
        15,
        16,
        100,
        16 + CHUNK_BYTES,
        ct.len() - 17,
        ct.len() - 1,
    ] {
        let mut m = ct.clone();
        m[pos] ^= 0x01;
        assert!(
            open_vec(&m, &KEY, &h, pt.len() as u64).is_err(),
            "flip at {pos} with pinned hash"
        );
        assert!(
            open_rehashed(&m, pt.len() as u64).is_err(),
            "flip at {pos} with matching hash"
        );
    }
}

#[test]
fn header_mutations_are_bad_header_or_auth() {
    let (pt, ct, _) = sample();
    for (pos, val) in [(0usize, b'X'), (4, 2), (5, 15), (6, 1), (7, 1), (15, 1)] {
        let mut m = ct.clone();
        m[pos] = val;
        assert_eq!(
            open_rehashed(&m, pt.len() as u64),
            Err(AttachmentError::BadHeader),
            "pos {pos}"
        );
    }
    let mut m = ct.clone();
    m[10] ^= 0xff; // nonce prefix: header parses, AEAD fails
    assert_eq!(
        open_rehashed(&m, pt.len() as u64),
        Err(AttachmentError::AuthFailed)
    );
}

#[test]
fn truncation_at_every_chunk_boundary_fails() {
    let (pt, ct, _) = sample();
    let full = CHUNK_BYTES + TAG_BYTES;
    for cut in [
        ct.len() - 1,
        16 + 3 * full,
        16 + 2 * full,
        16 + full,
        16,
        15,
        0,
    ] {
        let m = &ct[..cut];
        // The declared size fixes the expected length.
        assert_eq!(
            open_rehashed(m, pt.len() as u64),
            Err(AttachmentError::SizeMismatch),
            "cut {cut}"
        );
    }
}

#[test]
fn truncation_with_matching_declared_size_fails_auth() {
    // A sender (or attacker) declaring the truncated size: the new last chunk
    // was sealed without the last-block flag.
    let (_, ct, _) = sample();
    let full = CHUNK_BYTES + TAG_BYTES;
    let m = &ct[..16 + 3 * full];
    // 3 full chunks: padme(3 × 65,536) = 196,608, so this size is consistent.
    assert_eq!(
        open_rehashed(m, 3 * CHUNK_BYTES as u64),
        Err(AttachmentError::AuthFailed)
    );
}

#[test]
fn reorder_duplicate_append_fail() {
    let (pt, ct, _) = sample();
    let full = CHUNK_BYTES + TAG_BYTES;
    let chunk = |i: usize| ct[16 + i * full..16 + (i + 1) * full].to_vec();
    let tail = ct[16 + 3 * full..].to_vec();
    let hdr = ct[..16].to_vec();
    let swapped = [hdr.clone(), chunk(1), chunk(0), chunk(2), tail.clone()].concat();
    assert_eq!(
        open_rehashed(&swapped, pt.len() as u64),
        Err(AttachmentError::AuthFailed)
    );
    let dup = [hdr.clone(), chunk(0), chunk(0), chunk(2), tail.clone()].concat();
    assert_eq!(
        open_rehashed(&dup, pt.len() as u64),
        Err(AttachmentError::AuthFailed)
    );
    let mut appended = ct.clone();
    appended.extend_from_slice(&chunk(0));
    assert_eq!(
        open_rehashed(&appended, pt.len() as u64),
        Err(AttachmentError::SizeMismatch)
    );
}

#[test]
fn chunk_from_another_file_fails() {
    // Same key and prefix (impossible in practice, worst case for splicing).
    let a = content(2 * CHUNK_BYTES + 5);
    let mut b = a.clone();
    b[CHUNK_BYTES + 1] ^= 1; // differs only inside chunk 1
    let (ca, _) = seal_vec(&a);
    let (cb, _) = seal_vec(&b);
    let full = CHUNK_BYTES + TAG_BYTES;
    // Splice chunk 1 of b into a: same position, same key → this is the one
    // splice STREAM cannot detect, so the hash pin must catch it.
    let mut m = ca.clone();
    m[16 + full..16 + 2 * full].copy_from_slice(&cb[16 + full..16 + 2 * full]);
    let (_, ha) = seal_vec(&a);
    assert_eq!(
        open_vec(&m, &KEY, &ha, a.len() as u64).map(|v| v.len()),
        Err(AttachmentError::HashMismatch)
    );
    // Control: without the hash pin the splice would decrypt (this is why chash is required).
    assert!(open_rehashed(&m, a.len() as u64).is_ok());
}

#[test]
fn wrong_key_hash_size_fail() {
    let (pt, ct, h) = sample();
    let n = pt.len() as u64;
    let mut k2 = KEY;
    k2[0] ^= 1;
    assert_eq!(open_vec(&ct, &k2, &h, n), Err(AttachmentError::AuthFailed));
    let mut h2 = h;
    h2[31] ^= 1;
    assert_eq!(
        open_vec(&ct, &KEY, &h2, n),
        Err(AttachmentError::HashMismatch)
    );
    // A size outside the padding bucket changes the expected length.
    assert_eq!(
        open_vec(&ct, &KEY, &h, padme(n) + 1).map(|v| v.len()),
        Err(AttachmentError::SizeMismatch)
    );
    // Inside the bucket, a larger declared size exposes padding zeros as
    // content. The size is declared by the sender inside the MLS message, so
    // only the sender (who holds the key anyway) can do this; documented.
    let longer = open_vec(&ct, &KEY, &h, n + 1).unwrap();
    assert_eq!(longer[..pt.len()], pt[..]);
    assert_eq!(longer[pt.len()], 0);
    assert_eq!(
        open_vec(&ct, &KEY, &h, 0),
        Err(AttachmentError::SizeMismatch)
    );
}

#[test]
fn smaller_declared_size_with_same_padding_fails_padding() {
    // 100 and 97 bytes both pad to 104; declaring 97 exposes 3 non-zero
    // content bytes as "padding".
    let pt = content(100);
    let (ct, h) = seal_vec(&pt);
    assert_eq!(
        open_vec(&ct, &KEY, &h, 97),
        Err(AttachmentError::BadPadding)
    );
}

#[test]
fn non_zero_padding_is_refused() {
    // Build a ciphertext whose padding is non-zero (a malicious sender).
    let pt = content(100);
    let mut padded = pt.clone();
    padded.resize(104, 0xAA);
    let (ct, h) = seal_vec(&padded); // 104 pads to 104
    assert_eq!(ct.len() as u64, cipher_size(100).unwrap());
    assert_eq!(
        open_vec(&ct, &KEY, &h, 100),
        Err(AttachmentError::BadPadding)
    );
}

#[test]
fn padding_across_chunk_boundary_is_checked() {
    // content = one chunk + 1 byte → padme = 67,584: padding fills the second chunk.
    let len = CHUNK_BYTES + 1;
    let mut padded = content(len);
    padded.resize(padme(len as u64) as usize, 0);
    let last = padded.len() - 1;
    padded[last] = 1;
    let (ct, h) = seal_vec(&padded);
    assert_eq!(
        open_vec(&ct, &KEY, &h, len as u64),
        Err(AttachmentError::BadPadding)
    );
}

// ---- Files ----

fn staging_files(d: &Path) -> usize {
    std::fs::read_dir(d)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(STAGING_PREFIX)
        })
        .count()
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sc-att-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn file_round_trip_and_fresh_keys() {
    let d = tmpdir("rt");
    let src = d.join("in");
    let pt = content(200_000);
    std::fs::write(&src, &pt).unwrap();
    let s1 = seal_file(&src, &d.join("a.oqa")).unwrap();
    let s2 = seal_file(&src, &d.join("b.oqa")).unwrap();
    // Key reuse defence: same input, unrelated output.
    assert_ne!(*s1.file_key, *s2.file_key);
    assert_ne!(s1.chash, s2.chash);
    let a = std::fs::read(d.join("a.oqa")).unwrap();
    let b = std::fs::read(d.join("b.oqa")).unwrap();
    assert_ne!(a[8..15], b[8..15], "nonce prefix is random");
    assert_eq!(a.len() as u64, s1.cipher_size);
    assert_eq!(staging_files(&d), 0);

    open_file(
        &d.join("a.oqa"),
        &d.join("out"),
        s1.file_key.as_ref(),
        &s1.chash,
        s1.plain_size,
    )
    .unwrap();
    assert_eq!(std::fs::read(d.join("out")).unwrap(), pt);
    assert_eq!(staging_files(&d), 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(d.join("out"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "plaintext is not group/other readable");
    }
    let dbg = format!("{s1:?}");
    assert!(dbg.contains("redacted"));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn file_open_failure_leaves_nothing() {
    let d = tmpdir("fail");
    let src = d.join("in");
    std::fs::write(&src, content(70_000)).unwrap();
    let s = seal_file(&src, &d.join("a.oqa")).unwrap();
    let mut ct = std::fs::read(d.join("a.oqa")).unwrap();
    let n = ct.len();
    ct[n - 1] ^= 1;
    std::fs::write(d.join("bad.oqa"), &ct).unwrap();
    let r = open_file(
        &d.join("bad.oqa"),
        &d.join("out"),
        s.file_key.as_ref(),
        &s.chash,
        s.plain_size,
    );
    assert!(r.is_err());
    assert!(!d.join("out").exists());
    assert_eq!(staging_files(&d), 0);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn destinations_are_never_replaced() {
    let d = tmpdir("dst");
    let src = d.join("in");
    std::fs::write(&src, content(10)).unwrap();
    std::fs::write(d.join("taken"), b"keep").unwrap();
    assert_eq!(
        seal_file(&src, &d.join("taken")).err(),
        Some(AttachmentError::DestinationExists)
    );
    assert_eq!(std::fs::read(d.join("taken")).unwrap(), b"keep");
    assert_eq!(staging_files(&d), 0);

    let s = seal_file(&src, &d.join("a.oqa")).unwrap();
    let r = open_file(
        &d.join("a.oqa"),
        &d.join("taken"),
        s.file_key.as_ref(),
        &s.chash,
        s.plain_size,
    );
    assert_eq!(r, Err(AttachmentError::DestinationExists));
    assert_eq!(std::fs::read(d.join("taken")).unwrap(), b"keep");

    std::fs::remove_dir_all(&d).unwrap();
}

#[cfg(unix)]
#[test]
fn symlink_destination_is_refused() {
    let d = tmpdir("sym");
    let src = d.join("in");
    std::fs::write(&src, content(10)).unwrap();
    let s = seal_file(&src, &d.join("a.oqa")).unwrap();
    std::os::unix::fs::symlink(d.join("elsewhere"), d.join("link")).unwrap();
    let r = open_file(
        &d.join("a.oqa"),
        &d.join("link"),
        s.file_key.as_ref(),
        &s.chash,
        s.plain_size,
    );
    assert_eq!(r, Err(AttachmentError::DestinationExists));
    assert!(!d.join("elsewhere").exists());
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn bad_arguments() {
    let d = tmpdir("args");
    std::fs::write(d.join("in"), content(10)).unwrap();
    let s = seal_file(&d.join("in"), &d.join("a.oqa")).unwrap();
    let r = open_file(
        &d.join("a.oqa"),
        &d.join("o"),
        &[0u8; 31],
        &s.chash,
        s.plain_size,
    );
    assert_eq!(r, Err(AttachmentError::BadArgument));
    let r = open_file(
        &d.join("a.oqa"),
        &d.join("o"),
        s.file_key.as_ref(),
        &[0u8; 33],
        s.plain_size,
    );
    assert_eq!(r, Err(AttachmentError::BadArgument));
    std::fs::write(d.join("empty"), b"").unwrap();
    assert_eq!(
        seal_file(&d.join("empty"), &d.join("e.oqa")).err(),
        Some(AttachmentError::Empty)
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
#[ignore = "100 MiB; run with --ignored"]
fn max_size_round_trip() {
    let d = tmpdir("max");
    let pt = content(MAX_PLAINTEXT_BYTES as usize);
    std::fs::write(d.join("in"), &pt).unwrap();
    let s = seal_file(&d.join("in"), &d.join("a.oqa")).unwrap();
    open_file(
        &d.join("a.oqa"),
        &d.join("o"),
        s.file_key.as_ref(),
        &s.chash,
        s.plain_size,
    )
    .unwrap();
    assert_eq!(std::fs::read(d.join("o")).unwrap(), pt);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn stale_staging_does_not_block_and_is_swept() {
    let d = tmpdir("stale");
    std::fs::write(d.join("in"), content(10)).unwrap();
    // Left by a killed process.
    std::fs::write(
        d.join(format!("{STAGING_PREFIX}deadbeef")),
        b"partial plaintext",
    )
    .unwrap();
    std::fs::write(d.join("keepme"), b"x").unwrap();
    let s = seal_file(&d.join("in"), &d.join("a.oqa")).unwrap();
    open_file(
        &d.join("a.oqa"),
        &d.join("o"),
        s.file_key.as_ref(),
        &s.chash,
        s.plain_size,
    )
    .unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(d.join("keepme"), d.join(format!("{STAGING_PREFIX}link"))).unwrap();
    assert_eq!(sweep_staging(&d).unwrap(), 1);
    assert!(d.join("keepme").exists() && d.join("o").exists() && d.join("a.oqa").exists());
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn open_file_refuses_wrong_length_file() {
    let d = tmpdir("len");
    std::fs::write(d.join("in"), content(1000)).unwrap();
    let s = seal_file(&d.join("in"), &d.join("a.oqa")).unwrap();
    let mut ct = std::fs::read(d.join("a.oqa")).unwrap();
    ct.push(0);
    std::fs::write(d.join("long.oqa"), &ct).unwrap();
    ct.truncate(ct.len() - 2);
    std::fs::write(d.join("short.oqa"), &ct).unwrap();
    for f in ["long.oqa", "short.oqa"] {
        let r = open_file(
            &d.join(f),
            &d.join("o"),
            s.file_key.as_ref(),
            &s.chash,
            s.plain_size,
        );
        assert_eq!(r, Err(AttachmentError::SizeMismatch), "{f}");
    }
    assert!(!d.join("o").exists());
    assert_eq!(staging_files(&d), 0);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn open_with_refuses_bytes_after_the_end() {
    // The stream-level check behind the file-length pre-check.
    let pt = content(500);
    let (mut ct, h) = seal_vec(&pt);
    ct.push(0);
    assert_eq!(
        open_vec(&ct, &KEY, &h, 500).map(|v| v.len()),
        Err(AttachmentError::SizeMismatch)
    );
}

// ---- Property-style randomized tests (seeded, no extra dependency) ----

struct XorShift(u64);
impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn property_round_trip_and_any_single_mutation_fails() {
    let mut rng = XorShift(0x9e37_79b9_7f4a_7c15);
    for case in 0..400 {
        let len = 1 + rng.below(if case % 10 == 0 { 300_000 } else { 3_000 }) as usize;
        let pt: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let mut key = [0u8; KEY_BYTES];
        key.iter_mut().for_each(|b| *b = rng.next() as u8);
        let mut prefix = [0u8; NONCE_PREFIX_BYTES];
        prefix.iter_mut().for_each(|b| *b = rng.next() as u8);
        let mut ct = Vec::new();
        let h = seal_with(&pt[..], len as u64, &mut ct, &key, &prefix).unwrap();
        let mut out = Vec::new();
        open_with(&ct[..], &mut out, &key, &h, len as u64).unwrap();
        assert_eq!(out, pt, "case {case}");

        // One random bit flip, hash recomputed so the AEAD/structure checks
        // are exercised on their own.
        let mut m = ct.clone();
        let pos = rng.below(m.len() as u64) as usize;
        m[pos] ^= 1 << rng.below(8);
        let mut sink = Vec::new();
        assert!(
            open_with(&m[..], &mut sink, &key, &sha(&m), len as u64).is_err(),
            "case {case} pos {pos}"
        );

        // Random truncation.
        let cut = rng.below(ct.len() as u64) as usize;
        let mut sink = Vec::new();
        assert!(open_with(&ct[..cut], &mut sink, &key, &sha(&ct[..cut]), len as u64).is_err());
    }
}

// ---- More known-answer vectors (full bytes, for the Kotlin/Swift ports) ----

#[test]
fn known_answer_one_byte_full_ciphertext() {
    let (ct, _) = seal_vec(&[0x61]);
    assert_eq!(ct, reference_seal(&[0x61]));
    assert_eq!(hex(&ct), KAT_1_CIPHERTEXT.trim());
}

#[test]
fn known_answer_multi_chunk_hash() {
    let pt = content(65_537);
    let (ct, h) = seal_vec(&pt);
    assert_eq!(ct, reference_seal(&pt));
    assert_eq!(hex(&h), KAT_65537_CHASH.trim());
}

const KAT_1_CIPHERTEXT: &str = include_str!("kat_1_ciphertext.txt");
const KAT_65537_CHASH: &str = include_str!("kat_65537_chash.txt");

#[test]
fn publish_never_replaces() {
    // The rename itself, without the pre-checks in seal_file/open_file
    // (which race with other writers): an existing file or symlink at the
    // destination is refused and left as it was.
    let d = tmpdir("publish");
    std::fs::write(d.join("staged"), b"new").unwrap();
    std::fs::write(d.join("dst"), b"old").unwrap();
    assert_eq!(
        publish(&d.join("staged"), &d.join("dst")),
        Err(AttachmentError::DestinationExists)
    );
    assert_eq!(std::fs::read(d.join("dst")).unwrap(), b"old");
    assert!(d.join("staged").exists());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(d.join("nowhere"), d.join("link")).unwrap();
        assert_eq!(
            publish(&d.join("staged"), &d.join("link")),
            Err(AttachmentError::DestinationExists)
        );
        assert!(!d.join("nowhere").exists());
    }
    assert_eq!(publish(&d.join("staged"), &d.join("fresh")), Ok(()));
    assert_eq!(std::fs::read(d.join("fresh")).unwrap(), b"new");
    assert!(!d.join("staged").exists());
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn rename_checked_never_replaces() {
    // The Android publish path, exercised on the host.
    let d = tmpdir("checked");
    std::fs::write(d.join("staged"), b"new").unwrap();
    std::fs::write(d.join("dst"), b"old").unwrap();
    assert_eq!(
        rename_checked(&d.join("staged"), &d.join("dst")),
        Err(AttachmentError::DestinationExists)
    );
    assert_eq!(std::fs::read(d.join("dst")).unwrap(), b"old");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(d.join("nowhere"), d.join("link")).unwrap();
        assert_eq!(
            rename_checked(&d.join("staged"), &d.join("link")),
            Err(AttachmentError::DestinationExists)
        );
    }
    assert_eq!(rename_checked(&d.join("staged"), &d.join("fresh")), Ok(()));
    assert_eq!(std::fs::read(d.join("fresh")).unwrap(), b"new");
    std::fs::remove_dir_all(&d).unwrap();
}
