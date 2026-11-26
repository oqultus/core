//! The gate: this crate must stay incapable of cryptography.
//!
//! R0 (provider selection, independent byte vectors) and R1 (build admission)
//! are open per design record 97, and doc 23 forbids both a
//! new AES/CBC dependency and a local substitution of an available AEAD. A
//! comment saying so is not a control; these tests are.
//!
//! They are deliberately structural — they read the crate's own source and
//! manifest — because the property being defended is "no implementation
//! exists", which no amount of calling the API can demonstrate.

use std::path::{Path, PathBuf};

use oqulta_dr_lab1::profile::{
    CIPHER_KEY_LEN, ENCRYPTION_KDF_OUTPUT_LEN, IV_LEN, KDF_RK_OUTPUT_LEN, MAC_KEY_LEN,
};
use oqulta_dr_lab1::provider::KdfProvider;
use oqulta_dr_lab1::{LabResult, ANY_PROVIDER_WIRED, PROFILE_SOURCE};

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("readable source directory") {
        let path = entry.expect("readable entry").path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn no_provider_trait_is_implemented_anywhere_in_src() {
    let mut files = Vec::new();
    rust_sources(&crate_root().join("src"), &mut files);
    assert!(
        !files.is_empty(),
        "no sources found; the scan proves nothing"
    );

    let mut offenders = Vec::new();
    for path in &files {
        let text = std::fs::read_to_string(path).expect("readable source");
        for (number, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            // `impl <Something>Provider for X` or `impl Providers for X`.
            if trimmed.starts_with("impl")
                && (trimmed.contains("Provider for") || trimmed.contains("Providers for"))
            {
                offenders.push(format!(
                    "{}:{}: {}",
                    path.file_name().unwrap().to_string_lossy(),
                    number + 1,
                    trimmed
                ));
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "a cryptographic provider is implemented in this crate:\n  {}\n\n\
         R0 and R1 are open (design record 97). Doc 23: \"No new \
         AES/CBC implementation or dependency is authorized before provenance \
         review\" and \"An alternative AEAD requires a separate reviewed profile, \
         not a local shortcut to fit available scaffold primitives.\" If the \
         gates have since closed, delete this test in the same commit that \
         records the acceptance.",
        offenders.join("\n  ")
    );
}

#[test]
fn the_manifest_admits_no_cryptographic_dependency() {
    let manifest =
        std::fs::read_to_string(crate_root().join("Cargo.toml")).expect("readable manifest");
    let dependencies = manifest
        .split("[dependencies]")
        .nth(1)
        .expect("a dependencies section")
        .split("\n[")
        .next()
        .expect("the section body");

    // Erasure only. Anything that could encrypt, MAC or agree is barred until
    // the providers are selected and admitted.
    for barred in [
        "aes",
        "cbc",
        "block-padding",
        "hmac",
        "sha2",
        "chacha",
        "poly1305",
        "x25519",
        "ed25519",
        "hkdf",
        "curve25519",
        "rand",
        "subtle",
    ] {
        assert!(
            !dependencies.contains(barred),
            "the lab manifest depends on `{barred}`; no cryptographic provider \
             is admitted before R0/R1"
        );
    }
    assert!(
        dependencies.contains("zeroize"),
        "zeroize is the one dependency this crate should have"
    );
}

// Compile-time gate: flipping ANY_PROVIDER_WIRED fails the build, which is
// where that change should be stopped rather than in a test run.
const _: () = assert!(
    !ANY_PROVIDER_WIRED,
    "ANY_PROVIDER_WIRED is true: a provider was wired in. That needs R0, R1 \
     and two non-author reviewers accepting the doc 23 parameters."
);

#[test]
fn the_crate_reports_that_nothing_is_wired() {
    // Reported as data so a failure names what disagreed, and so the
    // expectation is visible in a test run and not only at compile time.
    let observed = [("any_provider_wired", ANY_PROVIDER_WIRED)];
    assert_eq!(observed, [("any_provider_wired", false)]);
    assert!(PROFILE_SOURCE.contains("design record 23"));
    assert!(PROFILE_SOURCE.contains("review candidate"));
}

#[test]
fn the_trait_constants_a_provider_author_reads_match_the_frozen_table() {
    // Declaring a provider type is allowed; this one cannot do anything, and
    // it lives outside `src/` so the scan above stays a zero-count check.
    struct ConstantsProbe;
    impl KdfProvider for ConstantsProbe {
        fn hkdf_sha256(&self, _: &[u8], _: &[u8], _: &[u8], _: &mut [u8]) -> LabResult<()> {
            unreachable!("the probe exists only to read associated constants")
        }
    }

    assert_eq!(<ConstantsProbe as KdfProvider>::ROOT_OUTPUT_LEN, 64);
    assert_eq!(<ConstantsProbe as KdfProvider>::ENCRYPTION_OUTPUT_LEN, 80);
    assert_eq!(
        <ConstantsProbe as KdfProvider>::ROOT_OUTPUT_LEN,
        KDF_RK_OUTPUT_LEN
    );
    assert_eq!(
        <ConstantsProbe as KdfProvider>::ENCRYPTION_OUTPUT_LEN,
        ENCRYPTION_KDF_OUTPUT_LEN
    );
    assert_eq!(
        CIPHER_KEY_LEN + MAC_KEY_LEN + IV_LEN,
        ENCRYPTION_KDF_OUTPUT_LEN
    );
}

/// Public functions whose names contain a cryptographic verb but which
/// perform no cryptography. Each is listed deliberately so that adding one is
/// a reviewed decision rather than a silent pass, and
/// `every_reviewed_name_still_exists` stops the list rotting as the API moves.
const REVIEWED_VERB_NAMES: &[(&str, &str)] = &[
    // A getter for the public ratchet key a chain's headers carry. Returns a
    // public value it was given; derives nothing.
    ("ratchet_public", "src/send.rs"),
    // Also a getter, on the receiving half.
    ("ratchet_public", "src/receive.rs"),
    // Accepts a message key a provider ALREADY derived, for retention in the
    // skipped-key store. The verb describes where the argument came from, not
    // what this function does: it derives nothing and inspects nothing.
    ("retain_derived", "src/receive.rs"),
    // Splits the 80-byte buffer the encryption KDF returned into cipher key,
    // MAC key and IV. The verb is in "encryption KDF", the name of the step
    // whose OUTPUT this divides up; it encrypts nothing and calls nothing.
    ("split_encryption_output", "src/kdf.rs"),
];

#[test]
fn the_public_api_offers_no_way_to_encrypt_or_derive() {
    // No public function in this crate may *perform* a cryptographic
    // operation. A name scan cannot know intent, so every name that trips it
    // must be on REVIEWED_VERB_NAMES above.
    let mut files = Vec::new();
    rust_sources(&crate_root().join("src"), &mut files);
    let mut offenders = Vec::new();

    for path in &files {
        let text = std::fs::read_to_string(path).expect("readable source");
        let mut in_trait = false;
        for (number, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            // Trait method declarations are the obligations, not
            // implementations, and are allowed.
            if trimmed.starts_with("pub trait ") {
                in_trait = true;
            } else if trimmed == "}" && in_trait {
                in_trait = false;
            }
            if in_trait || !trimmed.starts_with("pub fn ") {
                continue;
            }
            let name = trimmed
                .trim_start_matches("pub fn ")
                .split(['(', '<'])
                .next()
                .unwrap_or("")
                .trim();
            if REVIEWED_VERB_NAMES
                .iter()
                .any(|(reviewed, _)| *reviewed == name)
            {
                continue;
            }
            for verb in ["encrypt", "decrypt", "seal", "open", "derive", "ratchet"] {
                if name.contains(verb) {
                    offenders.push(format!(
                        "{}:{}: {trimmed}",
                        path.file_name().unwrap().to_string_lossy(),
                        number + 1
                    ));
                }
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "the crate exposes what looks like a cryptographic operation:\n  {}\n\n\
         If it genuinely performs none, add it to REVIEWED_VERB_NAMES with the \
         reason. If it does, R0 and R1 are open and it must not be here.",
        offenders.join("\n  ")
    );
}

/// Structural guarantees the crate's documentation claims but which no call
/// can demonstrate, so they are asserted against the source.
///
/// Both were added after a probe campaign on 2026-10-17 showed the claims
/// were unenforced: making `ChainIndex::from_committed_record` public broke
/// nothing, and `stage`'s shared receiver was only incidentally correct.
#[test]
fn the_committed_index_constructor_stays_crate_private() {
    let text =
        std::fs::read_to_string(crate_root().join("src/counter.rs")).expect("readable counter.rs");
    assert!(
        text.contains("pub(crate) const fn from_committed_record"),
        "`from_committed_record` is no longer `pub(crate)`. It must stay \
         crate-private: the only public route to a positioned chain index is \
         parsing a versioned record through \
         `SendState::restore_from_committed`, which is what stops an index \
         being placed from an arbitrary number. The reviewer ruled the send-side \
         commit rule on 2026-10-17; this is the restore half of it."
    );
    assert!(
        !text.contains("pub const fn from_committed_record"),
        "`from_committed_record` is exposed publicly"
    );
}

#[test]
fn stage_takes_a_shared_reference_so_it_cannot_advance_the_session() {
    // The commit rule depends on staging being side-effect free: a dropped
    // stage must leave the session able to re-issue the same index, which is
    // safe only because nothing was released. A `&mut self` receiver would
    // make a dropped stage burn an index, and worse, make the burn invisible.
    let text = std::fs::read_to_string(crate_root().join("src/send.rs")).expect("readable send.rs");
    assert!(
        text.contains("pub fn stage(&self, next_chain_key: ChainKey)"),
        "`SendState::stage` no longer takes `&self`. Staging must not be able \
         to advance the session; the advance happens on release, against a \
         durability receipt."
    );
}

#[test]
fn every_reviewed_name_still_exists() {
    // An allowlist that names a function nobody wrote any more is an
    // allowlist that has quietly grown a hole.
    for (name, where_declared) in REVIEWED_VERB_NAMES {
        let path = crate_root().join(where_declared);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{where_declared} is not readable: {e}"));
        assert!(
            text.contains(&format!("pub fn {name}")),
            "REVIEWED_VERB_NAMES lists `{name}` in {where_declared}, but no such \
             public function is declared there. Remove the stale entry."
        );
    }
}
