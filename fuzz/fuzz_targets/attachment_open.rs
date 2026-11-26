//! SecureCore attachment `open_with`: every ciphertext a device downloads from the blob store goes
//! through it, with a key, hash and size from the MLS descriptor. For any input it must return an
//! error (or, for a genuine ciphertext, the plaintext), never panic, abort or allocate without
//! bound. The hash is computed over the input so the AEAD, header and padding checks are reached
//! rather than stopping at the hash pin; the declared size comes from the first four bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use securecore_core::attachment::{open_with, seal_with, KEY_BYTES};
use sha2::{Digest, Sha256};

const KEY: [u8; KEY_BYTES] = [7; KEY_BYTES];

fuzz_target!(|data: &[u8]| {
    let (size_bytes, rest) = data.split_at(data.len().min(4));
    let mut b = [0u8; 4];
    b[..size_bytes.len()].copy_from_slice(size_bytes);
    let size = u64::from(u32::from_le_bytes(b) % 300_000);
    let hash: [u8; 32] = Sha256::digest(rest).into();
    let mut out = Vec::new();
    let _ = open_with(rest, &mut out, &KEY, &hash, size);

    // Round trip on the same bytes as plaintext: seal then open must return them exactly.
    if !rest.is_empty() {
        let mut ct = Vec::new();
        let h = seal_with(rest, rest.len() as u64, &mut ct, &KEY, &[1; 7]).expect("seal");
        let mut pt = Vec::new();
        open_with(&ct[..], &mut pt, &KEY, &h, rest.len() as u64).expect("open");
        assert_eq!(pt, rest);
    }
});
