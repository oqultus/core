//! Shared fixture loading for the known-answer tests.
//!
//! Fixtures are JSON files under `tests/fixtures/`, each carrying a `source`
//! field naming the standard it was transcribed from. Tests deserialize into
//! typed structs so a malformed fixture is a compile/parse failure, never a
//! silently skipped vector.

#![allow(dead_code)]

use std::path::PathBuf;

use oqulta_secure_core::primitives::kdf::Hkdf;
use serde::de::DeserializeOwned;

/// Load and parse `tests/fixtures/<name>`.
pub(crate) fn load<T: DeserializeOwned>(name: &str) -> T {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "fixtures", name]
        .iter()
        .collect();
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read fixture {}: {e}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("cannot parse fixture {}: {e}", path.display()))
}

/// Decode a lowercase hex string, panicking with the field name on failure.
pub(crate) fn hex_bytes(field: &str, s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("fixture field {field} is not hex: {e}"))
}

/// Decode hex into a fixed-size array.
pub(crate) fn hex_array<const N: usize>(field: &str, s: &str) -> [u8; N] {
    let v = hex_bytes(field, s);
    v.as_slice()
        .try_into()
        .unwrap_or_else(|_| panic!("fixture field {field}: expected {N} bytes, got {}", v.len()))
}

/// `HKDF-Extract(salt, canonical)` as lowercase hex: HMAC-SHA256 over a
/// fixture's canonical rendering.
pub(crate) fn fixture_digest(salt: &[u8], canonical: &[u8]) -> String {
    hex::encode(Hkdf::extract(salt, canonical).expose())
}

/// Pin a fixture's content against silent alteration, and prove the pin is
/// sensitive rather than merely present.
///
/// `canonical` must be a formatting-independent rendering of the fixture's
/// vectors — field values in a fixed order, one per line — so reindenting the
/// JSON does not move the digest but changing a single hex digit does. Pinned
/// values are computed independently (Python `hmac`/`hashlib`) from the same
/// source data, so the assertion is also a cross-check between two
/// HMAC-SHA256 implementations and not this crate restating its own output.
///
/// This is the only defence a vector gets when the crate cannot execute it:
/// without it, an unexecutable vector is inert data no test can protect.
pub(crate) fn assert_fixture_digest(salt: &[u8], canonical: &[u8], pinned: &str, fixture: &str) {
    assert_eq!(
        fixture_digest(salt, canonical),
        pinned,
        "{fixture}: the pinned digest no longer matches, so a vector was \
         altered, reordered, added or removed. Re-derive the vectors from the \
         standard rather than updating this constant to whatever the file now \
         hashes to."
    );

    // Sensitivity: a guard that cannot fail is not a guard. Nudge one byte at
    // three positions and require the digest to move each time.
    assert!(
        canonical.len() > 4,
        "{fixture}: canonical form is too short"
    );
    for position in [0, canonical.len() / 2, canonical.len() - 2] {
        let mut altered = canonical.to_vec();
        altered[position] = if altered[position] == b'0' {
            b'1'
        } else {
            b'0'
        };
        if altered == canonical {
            continue;
        }
        assert_ne!(
            fixture_digest(salt, &altered),
            pinned,
            "{fixture}: altering byte {position} left the digest unchanged"
        );
    }
}

// ------------------------------------------------- reachable error classes
//
// DSC-A1 found the previous inventory asserted against
// the wrong thing. Both tests read the golden transcript and decoded
// `Outcome`s out of a JSON fixture, so the claim "everything else in `Error`
// is unreachable through the envelope" was a claim about a *file*. Edit the
// fixture and the tests followed it; make a new class genuinely reachable in
// `Core::execute` and nothing failed unless the fixture happened to contain
// it. Her words: enumerate reachable **execution** errors, not fabricated
// Outcomes.
//
// The inventory lives here so one list serves both the execution sweep that
// derives the truth (`tests/reachable_errors.rs`) and the fixture check that
// depends on it (`tests/transcript_replay.rs`). Two copies would be two
// inventories.

/// Every reachable **path** to an error code in this build: one row per
/// distinct way `Core::execute` can produce one.
///
/// The reviewer asked for a reachable-*path* inventory and the first version of this
/// list was a reachable-*class* inventory, one row per code. A probe caught
/// the difference: `InvalidInput` has two independent paths — a recognised
/// kind refusing its payload, and an unrecognised kind byte rejected by
/// `Command::decode` — so disabling either left the class still reachable and
/// the class-level comparison still passing. A class with two paths and one
/// probe is one path tested and one path assumed.
///
/// Rows may therefore share a code. `tests/reachable_errors.rs` asserts that
/// the distinct codes here are exactly what execution produces, and that
/// every row has its own probe.
pub(crate) const REACHABLE_ERROR_PATHS: &[(u8, &str, &str)] = &[
    (
        1,
        "InvalidInput",
        "a recognised kind refusing its payload (Capabilities takes none)",
    ),
    (
        1,
        "InvalidInput",
        "an unrecognised kind byte, refused by CommandKind::from_byte",
    ),
    (
        9,
        "UnsupportedProtocolVersion",
        "any envelope version byte but 0x01",
    ),
    (10, "Malformed", "a buffer shorter than the two-byte header"),
    (14, "UnsupportedCapability", "any ratified-protocol command"),
    (15, "LimitExceeded", "a command over MAX_COMMAND_LEN"),
];

/// Error codes that exist in `Error` but cannot be reached through
/// `Core::execute` in this build.
///
/// Not aspirational: each becomes reachable only once a command actually
/// touches the store, a key or an AEAD, and dispatch refuses before any of
/// that happens. The execution sweep asserts their absence by running the
/// core, not by reading a fixture.
pub(crate) const UNREACHABLE_ERROR_CLASSES: &[(u8, &str)] = &[
    (2, "AuthenticationFailed"),
    (3, "InvalidSignature"),
    (4, "InvalidPublicKey"),
    (5, "InvalidSecretKey"),
    (6, "InvalidLength"),
    (7, "KdfOutputTooLong"),
    (8, "InputTooLong"),
    (11, "Replay"),
    (12, "StaleState"),
    (13, "StorageFailure"),
    (16, "RequestConflict"),
    (17, "Indeterminate"),
];

/// Total number of `Error` codes. The two lists above must partition it.
pub(crate) const ERROR_CLASS_COUNT: usize = 17;

/// The distinct reachable codes, sorted.
pub(crate) fn reachable_codes() -> Vec<u8> {
    let mut v: Vec<u8> = REACHABLE_ERROR_PATHS.iter().map(|(c, _, _)| *c).collect();
    v.sort_unstable();
    v.dedup();
    v
}

// ------------------------------------------- vector source provenance

/// Reviewed source digests: document → SHA-256 of its `.txt` as recorded at
/// extraction time.
///
/// Changing a value here is a review action, which is the point. A fixture
/// whose embedded digest disagrees with this table fails
/// `every_fixture_agrees_with_the_reviewed_source_digest`.
pub(crate) const REVIEWED_SOURCE_DIGESTS: &[(&str, &str)] = &[
    (
        "RFC 7748",
        "279ca0ecc5e92e2962e27b846986aeb74729d9dd34bd4a04a362f80dcb596ad3",
    ),
    (
        "RFC 8032",
        "ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3",
    ),
    (
        "RFC 8439",
        "25bef70fbf7a07ff45c2fe4cb7c6ce954eac687413d8610603268b4e4415324c",
    ),
];

/// Fixtures whose source digest was never recorded, with the reason.
///
/// Listed so the gap is part of the reviewed inventory rather than an
/// omission a reader has to notice.
pub(crate) const UNPINNED_SOURCES: &[(&str, &str)] = &[(
    "rfc5869_hkdf_sha256.json",
    "committed before the 2026-10-17 scripted extraction run",
)];

/// The reviewed source digest for `document`, or `None` if unpinned.
pub(crate) fn reviewed_source_digest(document: &str) -> Option<&'static str> {
    REVIEWED_SOURCE_DIGESTS
        .iter()
        .find(|(d, _)| *d == document)
        .map(|(_, h)| *h)
}
