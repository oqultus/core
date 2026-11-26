//! The rule "a new parameter-set code whenever a profile parameter changes" as a
//! test: the SHA-256 of the profile descriptor (every parameter that affects acceptance) must equal the hash pinned
//! for the CURRENT parameter-set capability code, and no code or hash may appear twice in the history.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    missing_docs
)]

use securecore_core::group::PARAMS_CAPABILITY;
use securecore_core::profile::{descriptor, PARAMETER_SETS};
use sha2::{Digest, Sha256};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn the_current_parameter_set_code_pins_the_current_parameters() {
    let now = hex(&Sha256::digest(descriptor().as_bytes()));
    let pinned = PARAMETER_SETS
        .iter()
        .find(|(code, _)| *code == PARAMS_CAPABILITY)
        .map(|(_, h)| *h)
        .expect("the current code is in PARAMETER_SETS");
    assert_eq!(
        now,
        pinned,
        "profile parameters changed (descriptor: {}): define a NEW parameter-set capability code, \
         append (code, hash) to PARAMETER_SETS and keep the old pairs",
        descriptor()
    );
    assert_eq!(
        PARAMETER_SETS.last().map(|(c, _)| *c),
        Some(PARAMS_CAPABILITY)
    );
}

#[test]
fn no_parameter_set_code_or_hash_is_reused() {
    for (i, (c, h)) in PARAMETER_SETS.iter().enumerate() {
        for (c2, h2) in &PARAMETER_SETS[i + 1..] {
            assert_ne!(c, c2, "code 0x{c:04x} reused");
            assert_ne!(h, h2, "parameter hash reused");
        }
    }
}
