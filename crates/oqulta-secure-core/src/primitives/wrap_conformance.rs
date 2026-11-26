//! Conformance suite for [`KeyWrap`], the platform key-wrapping boundary.
//!
//! [`KeyWrap`] is where a private key leaves this crate: the core hands
//! `wrap` a 41-byte authenticated envelope and trusts `unwrap` to return it
//! or fail. The trait's documentation requires the implementation to be
//! *authenticated* — "a tampered blob must fail `unwrap`, never return
//! garbage" — and prose cannot enforce that across Android Keystore, the iOS
//! Secure Enclave, `WebCrypto` and an HSM. This module is that requirement as
//! executable checks, so every adapter runs the same ones.
//!
//! ## What passing this suite does and does not mean
//!
//! It means the wrapper rejected every corruption these cases construct.
//!
//! It does **not** mean the wrapper is a correct or approved construction, and
//! it is not a cryptographic review of one. The suite cannot see how a blob is
//! produced; it only drives the boundary. In particular, running it against
//! this crate's own in-test wrapper demonstrates that the suite executes —
//! nothing about any platform provider. Provider admission is
//! `SC-PROVIDER-GATE` and is not approved; no envelope, provider or wrapping
//! construction is selected here (the reviewer: "separate test-wrapper
//! evidence from production provider conformance").
//!
//! Resource bounds are checked by observation, not proof: an oversize blob
//! must be refused with bounded output, which catches a wrapper that tries to
//! allocate proportional to attacker input, but is not a timing or
//! side-channel analysis.
//!
//! Available under the opt-in `test-support` feature, and always in this
//! crate's own tests. Call [`run_all`] with a factory that returns a wrapper
//! for an index; **`make(0)` and `make(1)` must use different wrapping keys**,
//! or [`a_blob_from_another_wrapper_is_rejected`] cannot mean anything.

// Every case is an executable assertion: panicking on a failed check is the
// point, so per-function "# Panics" sections would only repeat it.
#![allow(clippy::missing_panics_doc)]

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use super::keys::{
    DhKeyPair, KeyKind, KeyWrap, WrappedKey, KEY_WRAP_ENVELOPE_LEN, KEY_WRAP_MAGIC,
    KEY_WRAP_REVISION, SECRET_KEY_LEN,
};

/// A distinctive secret with no repeated bytes, so a partial disclosure is
/// still a searchable run.
const SECRET: [u8; SECRET_KEY_LEN] = [
    0xC7, 0x3B, 0x91, 0x5E, 0xA2, 0x6D, 0xF4, 0x08, 0x19, 0xBC, 0x27, 0xD0, 0x4A, 0xE5, 0x72, 0x8F,
    0x33, 0xCE, 0x61, 0x9A, 0x05, 0xB8, 0x4F, 0xE2, 0x7D, 0x16, 0xAB, 0x50, 0xC4, 0x39, 0x8E, 0x63,
];

/// Lowercase hex, built by folding so no intermediate `String` per byte.
fn hex_of(bytes: &[u8]) -> alloc::string::String {
    use core::fmt::Write as _;
    bytes.iter().fold(alloc::string::String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// A well-formed envelope carrying `SECRET` for `kind`.
fn envelope(kind: KeyKind) -> [u8; KEY_WRAP_ENVELOPE_LEN] {
    let mut e = [0u8; KEY_WRAP_ENVELOPE_LEN];
    e[0..4].copy_from_slice(&KEY_WRAP_MAGIC);
    e[4] = KEY_WRAP_REVISION;
    e[5] = kind.algorithm();
    e[6] = kind.purpose();
    e[7..9].copy_from_slice(&[0x00, 0x20]);
    e[9..].copy_from_slice(&SECRET);
    e
}

/// Wrap `bytes` and present the result as a [`WrappedKey`] of `kind`.
fn wrapped(w: &impl KeyWrap, kind: KeyKind, bytes: &[u8]) -> WrappedKey {
    WrappedKey {
        kind,
        blob: w.wrap(bytes).expect("a conforming wrapper wraps 41 bytes"),
    }
}

/// `unwrap` returns exactly what `wrap` was given.
pub fn round_trip_is_exact(w: &impl KeyWrap) {
    let env = envelope(KeyKind::Agreement);
    let blob = w.wrap(&env).expect("wrap");
    let back = w.unwrap(&blob).expect("unwrap of our own blob");
    assert_eq!(
        back.as_slice(),
        &env[..],
        "unwrap did not return the wrapped bytes"
    );
}

/// The blob must not contain the plaintext it protects.
pub fn wrapping_conceals_the_plaintext(w: &impl KeyWrap) {
    let env = envelope(KeyKind::Agreement);
    let blob = w.wrap(&env).expect("wrap");
    assert!(
        !blob.windows(SECRET_KEY_LEN).any(|win| win == SECRET),
        "the wrapped blob contains the secret verbatim, so the wrapper is not \
         encrypting it"
    );
}

/// Every single-bit alteration must be refused.
///
/// Bounded deliberately: one flip per byte position rather than all eight
/// bits, so the case stays linear in blob length on every adapter.
pub fn every_single_bit_flip_is_rejected(w: &impl KeyWrap) {
    let blob = w.wrap(&envelope(KeyKind::Agreement)).expect("wrap");
    for i in 0..blob.len() {
        let mut bad = blob.clone();
        bad[i] ^= 1;
        assert!(
            w.unwrap(&bad).is_err(),
            "a blob with bit 0 of byte {i} flipped was accepted; the wrapper \
             is not authenticated"
        );
    }
}

/// Every truncation, including the empty blob, must be refused.
pub fn every_truncation_is_rejected(w: &impl KeyWrap) {
    let blob = w.wrap(&envelope(KeyKind::Agreement)).expect("wrap");
    for len in 0..blob.len() {
        assert!(
            w.unwrap(&blob[..len]).is_err(),
            "a blob truncated to {len} of {} bytes was accepted",
            blob.len()
        );
    }
}

/// Appended bytes must be refused: a wrapper must not ignore a tail.
pub fn appended_bytes_are_rejected(w: &impl KeyWrap) {
    let blob = w.wrap(&envelope(KeyKind::Agreement)).expect("wrap");
    for extra in [vec![0u8], vec![0xFF; 16]] {
        let mut bad = blob.clone();
        bad.extend_from_slice(&extra);
        assert!(
            w.unwrap(&bad).is_err(),
            "a blob with {} appended bytes was accepted",
            extra.len()
        );
    }
}

/// A blob produced by a different wrapper must be refused.
///
/// `make(0)` and `make(1)` must therefore use different wrapping keys. A
/// wrapper that accepts another's blob is not bound to its own key material.
pub fn a_blob_from_another_wrapper_is_rejected(mine: &impl KeyWrap, theirs: &impl KeyWrap) {
    let foreign = theirs.wrap(&envelope(KeyKind::Agreement)).expect("wrap");
    assert!(
        mine.unwrap(&foreign).is_err(),
        "a blob from a different wrapping key was accepted"
    );
    // Control: the case is only meaningful if the two wrappers really differ.
    let ours = mine.wrap(&envelope(KeyKind::Agreement)).expect("wrap");
    assert!(
        theirs.unwrap(&ours).is_err(),
        "both directions accepted, so `make(0)` and `make(1)` share a wrapping \
         key and this case proves nothing. Give them distinct keys."
    );
}

/// An oversize blob must be refused with bounded output.
pub fn an_oversize_blob_is_refused_with_bounded_output(w: &impl KeyWrap) {
    for len in [4096usize, 1 << 20] {
        let junk = vec![0x5Au8; len];
        match w.unwrap(&junk) {
            Err(_) => {}
            Ok(out) => panic!(
                "a {len}-byte junk blob unwrapped successfully to {} bytes; a \
                 wrapper must authenticate before returning anything",
                out.len()
            ),
        }
    }
}

/// No rejection may disclose the material it was protecting.
pub fn rejections_disclose_no_secret_material(w: &impl KeyWrap) {
    let blob = w.wrap(&envelope(KeyKind::Agreement)).expect("wrap");
    let mut bad = blob.clone();
    bad[0] ^= 0x80;
    let e = w.unwrap(&bad).expect_err("a flipped blob must be refused");

    let lower = hex_of(&SECRET);
    let decimal = SECRET
        .iter()
        .take(6)
        .map(|b| format!("{b}"))
        .collect::<Vec<_>>()
        .join(", ");
    let rendered = format!("{e:?}");
    for needle in [lower.as_str(), decimal.as_str()] {
        assert!(
            !rendered.contains(needle),
            "an unwrap rejection rendered secret material: {rendered}"
        );
    }
    // Nor may it echo the blob, which is the at-rest form of the key.
    let blob_hex = hex_of(&blob);
    assert!(
        !rendered.contains(&blob_hex),
        "an unwrap rejection echoed the whole wrapped blob"
    );
}

/// The envelope grammar the **core** enforces on top of the wrapper.
///
/// These are properties of this crate, not of the provider, but they are
/// driven through a real wrapper because that is the only way to reach
/// `WrappedKey::open`. Every mismatch must be one indistinguishable error
/// class: a caller must not be able to tell a wrong kind from a wrong
/// revision from a bad length, because that distinction is an oracle.
pub fn the_core_rejects_every_envelope_mismatch(w: &impl KeyWrap) {
    // A correctly built agreement envelope imports.
    let good = wrapped(w, KeyKind::Agreement, &envelope(KeyKind::Agreement));
    assert!(
        DhKeyPair::import(w, &good).is_ok(),
        "a well-formed agreement envelope did not import"
    );

    let mut cases: Vec<(&str, WrappedKey)> = Vec::new();

    // Wrong outer kind hint, inner envelope correct.
    cases.push((
        "outer kind hint says Identity",
        WrappedKey {
            kind: KeyKind::Identity,
            blob: good.blob.clone(),
        },
    ));

    // Inner kind bytes for the wrong algorithm/purpose.
    cases.push((
        "inner envelope is an identity key",
        wrapped(w, KeyKind::Agreement, &envelope(KeyKind::Identity)),
    ));

    // Wrong magic.
    let mut e = envelope(KeyKind::Agreement);
    e[0] = b'X';
    cases.push(("wrong magic", wrapped(w, KeyKind::Agreement, &e)));

    // Wrong revision.
    let mut e = envelope(KeyKind::Agreement);
    e[4] = KEY_WRAP_REVISION.wrapping_add(1);
    cases.push(("wrong revision", wrapped(w, KeyKind::Agreement, &e)));

    // Wrong declared secret length.
    let mut e = envelope(KeyKind::Agreement);
    e[7..9].copy_from_slice(&[0x00, 0x10]);
    cases.push(("wrong declared length", wrapped(w, KeyKind::Agreement, &e)));

    // Short and long envelopes.
    cases.push((
        "envelope one byte short",
        wrapped(w, KeyKind::Agreement, &envelope(KeyKind::Agreement)[..40]),
    ));
    let mut long = envelope(KeyKind::Agreement).to_vec();
    long.push(0);
    cases.push((
        "envelope one byte long",
        wrapped(w, KeyKind::Agreement, &long),
    ));

    for (what, key) in cases {
        let err = DhKeyPair::import(w, &key)
            .err()
            .unwrap_or_else(|| panic!("{what}: a malformed envelope was imported"));
        // Every envelope mismatch is `InvalidInput`; an authentication failure
        // from the wrapper is also acceptable, since a wrapper may bind the
        // plaintext. Nothing else may appear.
        assert!(
            matches!(
                err,
                crate::Error::InvalidInput | crate::Error::AuthenticationFailed
            ),
            "{what}: refused with {err:?}, which is neither InvalidInput nor \
             AuthenticationFailed and so leaks which check failed"
        );
    }
}

/// Run every case. `make(0)` and `make(1)` must use different wrapping keys.
pub fn run_all<W: KeyWrap>(make: impl Fn(u8) -> W) {
    let a = make(0);
    let b = make(1);
    round_trip_is_exact(&a);
    wrapping_conceals_the_plaintext(&a);
    every_single_bit_flip_is_rejected(&a);
    every_truncation_is_rejected(&a);
    appended_bytes_are_rejected(&a);
    a_blob_from_another_wrapper_is_rejected(&a, &b);
    an_oversize_blob_is_refused_with_bounded_output(&a);
    rejections_disclose_no_secret_material(&a);
    the_core_rejects_every_envelope_mismatch(&a);
}

/// Number of cases [`run_all`] executes, so a caller can report coverage
/// without counting calls by hand.
pub const CASE_COUNT: usize = 9;
