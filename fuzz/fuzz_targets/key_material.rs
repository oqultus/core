#![no_main]
//! Key material: length validation, fail-closed import, and the redaction
//! invariant, fuzzed.
//!
//! `tests/secret_boundary.rs` asserts redaction over one hand-picked marker.
//! That is enough to catch a derived `Debug`, but not enough to catch a
//! `Debug` that redacts most inputs and leaks a particular one -- a prefix
//! printed for "short" values, say, or a branch that only triggers on a byte
//! pattern. Here the secret itself is fuzzer-controlled, so the property is
//! checked against inputs nobody chose.
//!
//! Every assertion below is an invariant that must hold for *all* input:
//!
//! * 32 bytes in, or a precise `InvalidLength` out. No truncation, no
//!   zero-padding, no silent acceptance of a short seed as a low-entropy key.
//! * A shared secret is never all zero -- that is what a small-order public
//!   key produces, and it must be refused as `InvalidPublicKey` instead.
//! * No `Debug` rendering of a key pair, a wrapped key or a shared secret
//!   ever contains the secret, in hex or as a decimal byte list, in either
//!   `{:?}` or `{:#?}`.
//! * An arbitrary blob never panics `import`, and a valid blob with any one
//!   byte altered never imports.

use libfuzzer_sys::fuzz_target;
use oqulta_secure_core::primitives::aead::{self, AeadKey, Nonce};
use oqulta_secure_core::primitives::keys::{
    DhKeyPair, DhPublicKey, IdentityKeyPair, KeyKind, KeyWrap, WrappedKey, SECRET_KEY_LEN,
};
use oqulta_secure_core::Error;
use zeroize::Zeroizing;

/// Fixed-key authenticated wrapper. Not a key store: it exists so the import
/// path can be driven without a platform.
struct FuzzWrap;

impl KeyWrap for FuzzWrap {
    fn wrap(&self, secret: &[u8]) -> Result<Vec<u8>, Error> {
        aead::seal(
            &AeadKey::new([0x77u8; 32]),
            &Nonce::new([0x11u8; 12]),
            b"wrap",
            secret,
        )
    }
    fn unwrap(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        Ok(Zeroizing::new(aead::open(
            &AeadKey::new([0x77u8; 32]),
            &Nonce::new([0x11u8; 12]),
            b"wrap",
            blob,
        )?))
    }
}

/// Collapse whitespace so a one-element-per-line `{:#?}` rendering is
/// searchable as a contiguous decimal run.
fn normalize(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Panic if `rendered` contains `secret` as hex (either case) or as a decimal
/// byte list.
fn assert_no_leak(what: &str, rendered: &str, secret: &[u8]) {
    let lower: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let upper: String = secret.iter().map(|b| format!("{b:02X}")).collect();
    let decimal = secret
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    for (encoding, needle) in [
        ("lowercase hex", lower),
        ("uppercase hex", upper),
        ("decimal byte list", decimal),
    ] {
        assert!(
            !rendered.contains(&needle),
            "{what} leaked its secret as {encoding}: {rendered}"
        );
    }
}

/// Render through both `Debug` forms and require redaction in each.
fn assert_redacted<T: core::fmt::Debug>(what: &str, value: &T, secret: &[u8]) {
    assert_no_leak(what, &normalize(&format!("{value:?}")), secret);
    assert_no_leak(what, &normalize(&format!("{value:#?}")), secret);
}

fuzz_target!(|data: &[u8]| {
    // ---- length validation is exact, in both directions.
    match IdentityKeyPair::from_seed(data) {
        Ok(_) => assert_eq!(data.len(), SECRET_KEY_LEN),
        Err(Error::InvalidLength { expected, actual }) => {
            assert_eq!(expected, SECRET_KEY_LEN);
            assert_eq!(actual, data.len());
            assert_ne!(data.len(), SECRET_KEY_LEN);
        }
        Err(e) => panic!("unexpected error class from from_seed: {e:?}"),
    }
    match DhPublicKey::from_bytes(data) {
        Ok(_) => assert_eq!(data.len(), SECRET_KEY_LEN),
        Err(Error::InvalidLength { expected, actual }) => {
            assert_eq!(expected, SECRET_KEY_LEN);
            assert_eq!(actual, data.len());
        }
        Err(e) => panic!("unexpected error class from DhPublicKey: {e:?}"),
    }

    let Ok(scalar) = <[u8; SECRET_KEY_LEN]>::try_from(&data[..data.len().min(SECRET_KEY_LEN)])
    else {
        // Fewer than 32 bytes: the length checks above are the whole test.
        return;
    };
    let dh = DhKeyPair::from_bytes(&scalar).expect("32 bytes is always accepted");
    let identity = IdentityKeyPair::from_seed(&scalar).expect("32 bytes is always accepted");

    // ---- redaction, with a fuzzer-chosen secret.
    assert_redacted("DhKeyPair", &dh, &scalar);
    assert_redacted("IdentityKeyPair", &identity, &scalar);

    // ---- agreement never yields an all-zero shared secret.
    let peer_bytes = if data.len() >= 2 * SECRET_KEY_LEN {
        <[u8; SECRET_KEY_LEN]>::try_from(&data[SECRET_KEY_LEN..2 * SECRET_KEY_LEN])
            .expect("exactly 32 bytes")
    } else {
        scalar
    };
    let peer_public = DhPublicKey::from_bytes(&peer_bytes).expect("32 bytes parses");
    match dh.agree(&peer_public) {
        Ok(shared) => {
            assert_ne!(
                shared.expose(),
                &[0u8; 32],
                "an all-zero shared secret was accepted"
            );
            let bytes = *shared.expose();
            assert_redacted("SharedSecret", &shared, &bytes);
        }
        Err(Error::InvalidPublicKey) => {}
        Err(e) => panic!("unexpected error class from agree: {e:?}"),
    }

    // ---- wrapped keys: redaction, and fail-closed on any alteration.
    let exported = dh.export(&FuzzWrap).expect("export of a valid key pair");
    assert_redacted("WrappedKey", &exported, &exported.blob);
    assert_redacted("WrappedKey", &exported, &scalar);
    assert!(
        DhKeyPair::import(&FuzzWrap, &exported).is_ok(),
        "a key this crate just exported did not import"
    );

    // The outer kind hint is not trusted: it must match what is inside.
    assert!(DhKeyPair::import(
        &FuzzWrap,
        &WrappedKey {
            kind: KeyKind::Identity,
            blob: exported.blob.clone(),
        }
    )
    .is_err());

    // Any single-byte alteration must be refused. One position per input,
    // chosen by the fuzzer, so the corpus sweeps the blob over many runs
    // without making each run quadratic.
    let position = usize::from(data[0]) % exported.blob.len();
    let mut altered = exported.blob.clone();
    altered[position] ^= 1 | (data[data.len() - 1] & 0xFE);
    if altered[position] != exported.blob[position] {
        assert!(
            DhKeyPair::import(
                &FuzzWrap,
                &WrappedKey {
                    kind: exported.kind,
                    blob: altered,
                }
            )
            .is_err(),
            "a wrapped key altered at byte {position} still imported"
        );
    }

    // An arbitrary blob must fail closed, never panic, and never be mistaken
    // for key material.
    let _ = DhKeyPair::import(
        &FuzzWrap,
        &WrappedKey {
            kind: KeyKind::Agreement,
            blob: data.to_vec(),
        },
    );
});
