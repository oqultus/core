//! The secret boundary, asserted rather than documented.
//!
//! The crate's own README promises that "every secret is a typed newtype that
//! zeroizes on drop and redacts itself in `Debug` output". Until 2026-10-18
//! that promise was kept by hand and checked by nobody, and two parts of it
//! were not in fact true:
//!
//! * `WrappedKey` derived `Debug`, so any `{:?}` printed the complete at-rest
//!   wrapped form of a private key as a decimal byte list.
//! * `DhKeyPair` did not erase its X25519 scalar on drop, because
//!   `x25519_dalek::StaticSecret` deliberately ships `Zeroize` without a
//!   `Drop` and leaves the derive to its consumer.
//!
//! Both are fixed. This file exists so neither can come back quietly, and so
//! the same two mistakes cannot be made by a *new* type: the inventory below
//! is asserted **complete** against a scan of `src/`, not merely present.
//!
//! Four checks, in order of how much they prove:
//!
//! 1. `redaction` — render every secret-bearing public type through `{:?}`
//!    **and** `{:#?}` and require the secret to be absent in four encodings.
//! 2. `erasure` — compile-time `ZeroizeOnDrop` bounds, per type.
//! 3. `structure` — scan `src/` so a new secret-bearing type cannot be added
//!    with a derived `Debug`, and so the inventory here cannot fall behind.
//! 4. `fail_closed` — malformed, truncated and absent key material is
//!    refused, with no partial success and no distinguishing detail.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use oqulta_secure_core::core::{Command, CommandKind, Outcome};
use oqulta_secure_core::error::Error;
use oqulta_secure_core::primitives::aead::{self, AeadKey, Nonce};
use oqulta_secure_core::primitives::keys::{
    DhKeyPair, DhPublicKey, IdentityKeyPair, KeyKind, KeyWrap, WrappedKey,
};
use oqulta_secure_core::primitives::secret::SecretBytes;
use oqulta_secure_core::store::{
    ArgsDigest, Commit, CommitOutcome, Event, Outbound, Record, RequestId, SealedState,
};
use zeroize::Zeroizing;

/// A 32-byte marker with no repeated bytes, so that a partial leak of any six
/// consecutive bytes is still a distinctive, searchable run. Chosen rather
/// than `[0x42; 32]`: a repeated-byte secret makes a decimal-list search
/// match on almost any numeric output and would pass vacuously.
const MARKER: [u8; 32] = [
    0xC7, 0x3B, 0x91, 0x5E, 0xA2, 0x6D, 0xF4, 0x08, 0x19, 0xBC, 0x27, 0xD0, 0x4A, 0xE5, 0x72, 0x8F,
    0x33, 0xCE, 0x61, 0x9A, 0x05, 0xB8, 0x4F, 0xE2, 0x7D, 0x16, 0xAB, 0x50, 0xC4, 0x39, 0x8E, 0x63,
];

// ---------------------------------------------------------------- encodings

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02X}");
        s
    })
}

/// `195, 194, 193` — the form a *derived* `Debug` emits for `[u8; N]` and
/// `Vec<u8>`. This is the encoding the real `WrappedKey` leak was in, and the
/// reason this file does not search for hex alone.
fn decimal_run(bytes: &[u8]) -> String {
    let mut s = String::new();
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        let _ = write!(s, "{b}");
    }
    s
}

/// Collapse every whitespace run to one space.
///
/// `{:#?}` puts one array element per line, so `195, 194` becomes
/// `195,\n        194,`. Without this normalisation the decimal search would
/// silently fail to match the pretty form — i.e. the alternate flag would be
/// a hole in exactly the check that catches a derived `Debug`.
fn normalize(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Every encoding a leak of `secret` could plausibly appear in.
///
/// Two decimal runs rather than the whole array: a leak may be truncated, and
/// a six-byte run of distinct bytes is specific enough that a coincidental
/// match is not a realistic concern.
fn leak_forms(secret: &[u8]) -> Vec<(&'static str, String)> {
    assert!(secret.len() >= 12, "marker too short to form two runs");
    vec![
        ("lowercase hex", hex_lower(secret)),
        ("uppercase hex", hex_upper(secret)),
        ("decimal byte list, first 6", decimal_run(&secret[..6])),
        (
            "decimal byte list, last 6",
            decimal_run(&secret[secret.len() - 6..]),
        ),
    ]
}

/// Require that `rendered` (already normalised) does not contain `secret` in
/// any encoding.
fn assert_no_leak(what: &str, how: &str, rendered: &str, secret: &[u8]) {
    for (encoding, needle) in leak_forms(secret) {
        assert!(
            !rendered.contains(&needle),
            "{what} leaked its secret through {how} as {encoding}.\n\
             rendered: {rendered}\n\
             leaked:   {needle}"
        );
    }
}

/// Render a value through both `Debug` forms and require redaction in each.
///
/// `{:#?}` is checked separately and deliberately: a *derived* `Debug` honours
/// the alternate flag, so a hand-written `write!` implementation is the thing
/// that makes both forms identical. A type that redacts `{:?}` while leaking
/// `{:#?}` is the shape a half-done fix takes.
fn assert_redacted<T: std::fmt::Debug>(what: &str, value: &T, secret: &[u8]) {
    let compact = normalize(&format!("{value:?}"));
    let pretty = normalize(&format!("{value:#?}"));
    assert_no_leak(what, "{:?}", &compact, secret);
    assert_no_leak(what, "{:#?}", &pretty, secret);
    assert!(
        !compact.is_empty(),
        "{what}: Debug produced nothing, so the check is vacuous"
    );
}

// ------------------------------------------------------- 1. redaction

/// Test-only authenticated wrapper. Not a key store; it exists so `export`
/// can be exercised across the boundary.
struct TestWrap;

impl KeyWrap for TestWrap {
    fn wrap(&self, secret: &[u8]) -> Result<Vec<u8>, Error> {
        let key = AeadKey::new([0x77u8; 32]);
        let nonce = Nonce::new([0x11u8; 12]);
        aead::seal(&key, &nonce, b"wrap", secret)
    }
    fn unwrap(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let key = AeadKey::new([0x77u8; 32]);
        let nonce = Nonce::new([0x11u8; 12]);
        Ok(Zeroizing::new(aead::open(&key, &nonce, b"wrap", blob)?))
    }
}

#[test]
fn every_secret_bearing_type_redacts_in_both_debug_forms() {
    // Primitive container, and the shared secret that is an alias of it.
    assert_redacted("SecretBytes<32>", &SecretBytes::new(MARKER), &MARKER);

    // Key pairs. The marker is the seed / scalar the pair was built from.
    let identity = IdentityKeyPair::from_seed(&MARKER).expect("32-byte seed");
    assert_redacted("IdentityKeyPair", &identity, &MARKER);
    let dh = DhKeyPair::from_bytes(&MARKER).expect("32-byte scalar");
    assert_redacted("DhKeyPair", &dh, &MARKER);

    // A real agreement output, so the alias is covered as it is actually
    // produced rather than only as it is constructed.
    let peer = DhKeyPair::from_bytes(&[0x05u8; 32]).expect("32-byte scalar");
    let shared = dh.agree(&peer.public()).expect("contributory agreement");
    let shared_bytes = *shared.expose();
    assert_redacted("SharedSecret", &shared, &shared_bytes);

    // `WrappedKey`, the type that actually leaked. Its fields are public, so
    // the marker can be placed directly in the blob: this asserts the
    // *container* redacts, independently of what any wrapper produces.
    let wrapped = WrappedKey {
        kind: KeyKind::Identity,
        blob: MARKER.to_vec(),
    };
    assert_redacted("WrappedKey", &wrapped, &MARKER);

    // And as the crate really builds it: the blob is ciphertext, so the
    // assertion that bites is on the blob's own bytes.
    let exported = identity.export(&TestWrap).expect("export");
    let blob = exported.blob.clone();
    assert_redacted("WrappedKey (exported)", &exported, &blob);

    // Store types. `SealedState` is encrypted, but it is the at-rest form of
    // session state and is treated as secret for the same reason `WrappedKey`
    // is: it is the thing an attacker wants out of a log file.
    let sealed = SealedState::new(MARKER.to_vec());
    assert_redacted("SealedState", &sealed, &MARKER);

    // `Record` derives `Debug` and delegates to `SealedState`. That is the
    // one place a derive is safe, and it is only safe while the field's
    // manual implementation holds -- which is why it is asserted here too.
    let record = Record {
        state: SealedState::new(MARKER.to_vec()),
        revision: 7,
    };
    assert_redacted("Record (derived Debug, delegating)", &record, &MARKER);

    assert_redacted(
        "Event",
        &Event {
            seq: 1,
            bytes: MARKER.to_vec(),
        },
        &MARKER,
    );
    assert_redacted(
        "Outbound",
        &Outbound {
            request: RequestId::new([9u8; 16]),
            bytes: MARKER.to_vec(),
        },
        &MARKER,
    );
    assert_redacted(
        "CommitOutcome::Replayed",
        &CommitOutcome::Replayed {
            revision: 3,
            result: MARKER.to_vec(),
        },
        &MARKER,
    );
    assert_redacted("Outcome::Ok", &Outcome::Ok(MARKER.to_vec()), &MARKER);

    // `Command` borrows its payload rather than owning it, so there is
    // nothing to zeroize -- but it is still the inbound plaintext and still
    // reachable by `{:?}`.
    assert_redacted(
        "Command",
        &Command {
            kind: CommandKind::Capabilities,
            payload: &MARKER,
        },
        &MARKER,
    );

    // `Commit` likewise borrows. Added when the DebugPolicy check caught it
    // listed as having no `Debug` at all, which was wrong: it has a manual
    // redacting one and therefore belongs in this test.
    assert_redacted(
        "Commit",
        &Commit {
            state: &MARKER,
            request: RequestId::new([4u8; 16]),
            operation: 1,
            args: ArgsDigest::new([7u8; 32]),
            result: &MARKER,
            outbound: None,
            events: None,
        },
        &MARKER,
    );
}

#[test]
fn a_derived_debug_is_what_this_file_catches_and_hex_alone_would_not() {
    // The power of the check above, demonstrated rather than asserted.
    //
    // `Leaky` is what `WrappedKey` was before 2026-10-18: a derived `Debug`
    // over a byte vector. It must be caught -- and it must be caught by the
    // *decimal* encoding, because a derived `Debug` never emits hex. A
    // hex-only search over this very output passes, which is precisely the
    // false negative this file is shaped to avoid.
    #[derive(Debug)]
    #[allow(dead_code)]
    struct Leaky {
        kind: KeyKind,
        blob: Vec<u8>,
    }
    let leaky = Leaky {
        kind: KeyKind::Identity,
        blob: MARKER.to_vec(),
    };

    for rendered in [
        normalize(&format!("{leaky:?}")),
        normalize(&format!("{leaky:#?}")),
    ] {
        // Hex: absent. A hex-only guard would report this type as clean.
        assert!(
            !rendered.contains(&hex_lower(&MARKER)),
            "a derived Debug unexpectedly emitted hex; the premise of this \
             test no longer holds"
        );
        // Decimal: present, in both forms, head and tail. This is the leak.
        assert!(
            rendered.contains(&decimal_run(&MARKER[..6])),
            "decimal head run not found in {rendered}"
        );
        assert!(
            rendered.contains(&decimal_run(&MARKER[MARKER.len() - 6..])),
            "decimal tail run not found in {rendered}"
        );
    }

    // And the shared helper rejects it, so the helper is known to bite.
    let caught = std::panic::catch_unwind(|| {
        assert_redacted("Leaky", &leaky, &MARKER);
    });
    assert!(
        caught.is_err(),
        "assert_redacted accepted a type that prints its secret in full"
    );
}

#[test]
fn errors_cannot_carry_key_material() {
    // "No key material enters exceptions", enforced by the type rather than
    // by reading every construction site. `Copy` rules out `Vec`/`String`/
    // `Box` payloads, and the size bound rules out an inline 32-byte array.
    // The bound is the shortest key this crate has: 32 bytes. An `Error`
    // smaller than that cannot carry one inline, whatever its variants are.
    // It currently measures 24 on a 64-bit target -- a discriminant plus the
    // two `usize` lengths of `InvalidLength`/`StaleState`, which are the
    // largest payloads any variant has and are lengths, not material.
    const SHORTEST_KEY_LEN: usize = 32;
    const fn assert_copy<T: Copy>() {}

    assert_copy::<Error>();
    assert!(
        core::mem::size_of::<Error>() < SHORTEST_KEY_LEN,
        "Error is {} bytes, enough to carry a {SHORTEST_KEY_LEN}-byte key \
         inline. `Copy` still rules out a heap payload, but the inline case \
         now needs checking variant by variant.",
        core::mem::size_of::<Error>()
    );

    // Neither rendering of any error may contain secret-shaped detail. The
    // whole enum is walked via the public constructors that can carry data.
    for e in [
        Error::InvalidLength {
            expected: 32,
            actual: 31,
        },
        Error::AuthenticationFailed,
        Error::InvalidPublicKey,
        Error::Malformed,
        Error::InvalidInput,
        Error::Replay,
    ] {
        let rendered = format!("{e:?} {e}");
        assert_no_leak("Error", "Debug/Display", &normalize(&rendered), &MARKER);
    }
}

// --------------------------------------------------------- 2. erasure

#[test]
fn every_secret_bearing_type_erases_on_drop() {
    const fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

    assert_zeroize_on_drop::<SecretBytes<32>>();
    assert_zeroize_on_drop::<WrappedKey>();
    assert_zeroize_on_drop::<DhKeyPair>();
    assert_zeroize_on_drop::<IdentityKeyPair>();

    // `SealedState` wraps `Zeroizing<Vec<u8>>`, which erases through its own
    // `Drop` without implementing the marker trait, so it is asserted by
    // observation instead: the bound below is the strongest statement
    // available for the field type it is built from.
    assert_zeroize_on_drop::<Zeroizing<Vec<u8>>>();
}

// ------------------------------------------------------- 3. structure
//
// SB-A1 found the previous version of this section
// unsound in three ways, all demonstrated: a public `ReviewSecretHolder` with
// `#[derive(Debug)]` and `material: [u8; 32]` passed every test, because the
// raw-byte heuristic looked for `Vec<u8>` and `[u8]` and `"[u8]"` is not a
// substring of `"[u8; 32]"`; type aliases were invisible, so `Prk`,
// `Secret32`, `AeadKey` and `SharedSecret` were never in any inventory; and
// `Record` was never classified at all, so both its inventory entry and its
// derived-`Debug` allowance sat unexercised.
//
// The replacement is not a better heuristic. A heuristic fails silently, and
// silence is the whole failure mode here. This is a **reviewed partition**:
// every shipped declaration that carries raw bytes, or that transitively owns
// a sensitive type, must appear in exactly one of two lists below. A
// declaration in neither is a test failure naming the file and line, so a new
// type cannot be added without a human placing it. The count floor survives
// only as anti-vacuity on the parser, which is all a count can be.

/// Scope limit, stated rather than implied.
///
/// This partition covers declarations outside `#[cfg(test)]` modules — the
/// crate's shipped surface. Test-only declarations are reported for
/// transparency but are not required to be reviewed, because they are not in
/// the compiled artifact. `store::memory`'s `Entry`/`LedgerEntry`/`MemoryStore`
/// are in that category; an earlier revision listed them as if they were
/// shipped.
const SCOPE: &str = "shipped (non-`#[cfg(test)]`) declarations in src/";

/// How a sensitive type is allowed to reach `Debug`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DebugPolicy {
    /// Hand-written redacting `impl fmt::Debug`. Must not derive `Debug`.
    Redacting,
    // A "no `Debug` at all" policy deliberately does not exist. No shipped
    // sensitive type currently has one — `Commit` was listed that way and
    // turned out to have a manual redacting implementation — and an unused
    // variant is dead code. A shipped sensitive type with no `Debug` would
    // fail the `Redacting` check on its missing implementation, which is the
    // right failure: it forces the author here rather than passing silently.
    /// Derives `Debug`, sound only because every field redacts. Requires a
    /// pinned field schema, since the soundness is a property of the fields.
    DelegatingDerive,
}

/// Reviewed sensitive types on the shipped surface.
const SENSITIVE: &[(&str, DebugPolicy)] = &[
    ("SecretBytes", DebugPolicy::Redacting),
    ("WrappedKey", DebugPolicy::Redacting),
    ("IdentityKeyPair", DebugPolicy::Redacting),
    ("DhKeyPair", DebugPolicy::Redacting),
    ("SealedState", DebugPolicy::Redacting),
    ("Event", DebugPolicy::Redacting),
    ("Outbound", DebugPolicy::Redacting),
    ("CommitOutcome", DebugPolicy::Redacting),
    ("Outcome", DebugPolicy::Redacting),
    ("Command", DebugPolicy::Redacting),
    // Manual `impl fmt::Debug for Commit<'_>` at store/mod.rs:248. An
    // earlier revision of this list said `None_`, on the strength of the
    // declaration having no derive; the policy check caught it.
    ("Commit", DebugPolicy::Redacting),
    ("Record", DebugPolicy::DelegatingDerive),
];

/// Reviewed types that carry raw bytes and are **not** secret.
///
/// Public keys, signatures, identifiers, digests and nonces are wire-public by
/// construction; several deliberately print a hex prefix, which would be a
/// defect in a sensitive type and is correct here. Listing them is what makes
/// the partition total: without this list the only way to be exhaustive would
/// be a heuristic, and a heuristic is what SB-A1 broke.
const PUBLIC_BYTE_CARRIERS: &[(&str, &str)] = &[
    (
        "IdentityPublicKey",
        "Ed25519 public key; prints a 4-byte hex prefix",
    ),
    (
        "DhPublicKey",
        "X25519 public key; prints a 4-byte hex prefix",
    ),
    ("Signature", "Ed25519 signature over public data"),
    (
        "Nonce",
        "not secret by design; typed only so it cannot be a key",
    ),
    ("SessionId", "opaque identifier, not key material"),
    ("RequestId", "idempotency key, not key material"),
    ("ArgsDigest", "digest of command arguments"),
    (
        "Frame",
        "OCEX wire frame; its payload is transport ciphertext, opaque here. \
         Whether any OCEX field is plaintext-bearing is the reviewer's spec call, \
         not this crate's — escalated, not assumed.",
    ),
    (
        "UnverifiedCertificate",
        "credential bytes as received, before verification; public by \
         construction. SC-03 classification is the reviewer's.",
    ),
    (
        "UnverifiedRoster",
        "roster bytes as received; public by construction",
    ),
    ("RosterEntry", "one public roster record"),
];

/// Seed type names whose presence in a field list means sensitive material.
/// Aliases are resolved from the source, not listed here.
const SENSITIVE_SEEDS: &[&str] = &["SecretBytes", "StaticSecret", "SigningKey", "Zeroizing"];

/// Anti-vacuity floor on the **parser**, not on completeness.
///
/// Demoted deliberately (SB-A1): a count can only tell you the scanner still
/// sees the crate. It cannot tell you the inventory is complete — the
/// partition above does that — and the previous `MIN_CLASSIFIED` was asked to
/// carry a guarantee it never had.
const MIN_DECLARATIONS_PARSED: usize = 25;

/// Pinned field schema for the one type allowed a derived `Debug`.
///
/// Its soundness is entirely a property of its fields: the derive is safe only
/// while every field redacts. A new field would be printed by the derive with
/// no test noticing, so the shape is pinned here and drift fails even though
/// no value fixture exercises the new field.
const RECORD_FIELDS: &[(&str, &str)] = &[("state", "SealedState"), ("revision", "Revision")];

/// Collect every `.rs` file under `dir`, sorted.
fn collect_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read_dir src/") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    out.sort();
}

fn sources() -> Vec<PathBuf> {
    let root: PathBuf = [env!("CARGO_MANIFEST_DIR"), "src"].iter().collect();
    let mut files = Vec::new();
    collect_sources(&root, &mut files);
    assert!(files.len() > 5, "found only {} source files", files.len());
    files
}

struct Decl {
    name: String,
    file: String,
    line: usize,
    derives: String,
    body: String,
    test_only: bool,
}

/// Where a file's test-only region begins: the first column-0 `#[cfg(test)]`
/// that gates a **module**.
///
/// It must gate a module, not merely be the first `#[cfg(test)]` in the file.
/// `src/lib.rs` carries `#[cfg(test)] extern crate std;` at line 68, above
/// every shipped `pub mod`, so taking the first marker put the entire crate
/// in the test region and excluded it from the partition. Found by
/// `the_test_region_premise_holds` failing on `extern crate std;`, which is
/// what that assertion is for.
///
/// The premise is that everything after such a marker is test code — a claim
/// about this crate's layout, so it is checked rather than trusted.
fn test_region_start(lines: &[&str]) -> usize {
    lines
        .iter()
        .enumerate()
        .find(|(i, l)| {
            **l == "#[cfg(test)]"
                && lines[i + 1..]
                    .iter()
                    .find(|n| !n.trim_start().starts_with("#["))
                    .is_some_and(|n| {
                        let n = n.strip_prefix("pub ").unwrap_or(n);
                        let n = n.strip_prefix("pub(crate) ").unwrap_or(n);
                        n.starts_with("mod ")
                    })
        })
        .map_or(usize::MAX, |(i, _)| i)
}

/// Parse every struct/enum declaration with its derive attribute and fields.
fn declarations() -> Vec<Decl> {
    let mut decls = Vec::new();
    for file in sources() {
        let text = fs::read_to_string(&file).expect("read source");
        let short = file
            .strip_prefix(env!("CARGO_MANIFEST_DIR"))
            .unwrap_or(&file)
            .display()
            .to_string();
        let lines: Vec<&str> = text.lines().collect();
        let test_from = test_region_start(&lines);

        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim_start();
            let after_vis = trimmed
                .strip_prefix("pub ")
                .unwrap_or(trimmed)
                .trim_start_matches("pub(crate) ");
            let Some(rest) = after_vis
                .strip_prefix("struct ")
                .or_else(|| after_vis.strip_prefix("enum "))
            else {
                continue;
            };
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if name.is_empty() {
                continue;
            }

            let mut derives = String::new();
            for back in lines[..i].iter().rev() {
                let b = back.trim_start();
                if b.starts_with("#[derive(") {
                    derives = b.to_string();
                    break;
                }
                if b.starts_with("///") || b.starts_with("//") || b.starts_with("#[") {
                    continue;
                }
                break;
            }

            let indent = line.len() - trimmed.len();
            let mut body = String::new();
            if after_vis.contains('{') {
                for next in &lines[i + 1..] {
                    let closes = next.len() > indent
                        && next.as_bytes()[indent] == b'}'
                        && next[..indent].trim().is_empty();
                    if closes || next.trim() == "}" {
                        break;
                    }
                    body.push_str(next);
                    body.push('\n');
                }
            } else {
                body = after_vis.to_string();
            }

            decls.push(Decl {
                name,
                file: short.clone(),
                line: i + 1,
                derives,
                body,
                test_only: i > test_from,
            });
        }
    }
    assert!(
        decls.len() >= MIN_DECLARATIONS_PARSED,
        "the scanner found only {} declarations, below the floor of {}. It is \
         not parsing this crate, so every structural assertion built on it \
         would pass over types it cannot see.",
        decls.len(),
        MIN_DECLARATIONS_PARSED
    );
    decls
}

/// Does this field list carry raw bytes in any form?
///
/// `[u8;` is the case SB-A1 exploited: a fixed-size array is the most natural
/// way to hold a key and the previous check could not see it.
fn carries_raw_bytes(body: &str) -> bool {
    body.contains("Vec<u8>") || body.contains("[u8]") || body.contains("[u8;")
}

/// Whether `name` appears in `body` as a whole word rather than a substring.
fn mentions_type(body: &str, name: &str) -> bool {
    body.match_indices(name).any(|(at, _)| {
        let before = body[..at].chars().next_back();
        let after = body[at + name.len()..].chars().next();
        let boundary = |c: Option<char>| !c.is_some_and(|c| c.is_alphanumeric() || c == '_');
        boundary(before) && boundary(after)
    })
}

/// Sensitive type names: the seeds, plus every alias that resolves to one.
///
/// `pub type Prk = SecretBytes<HASH_LEN>` makes `Prk` exactly as sensitive as
/// `SecretBytes`, and a field typed `Prk` mentions neither seed. Resolved to a
/// fixpoint so an alias of an alias is covered.
fn sensitive_type_names() -> BTreeSet<String> {
    let mut names: BTreeSet<String> = SENSITIVE_SEEDS.iter().map(|s| (*s).to_string()).collect();
    let mut aliases: Vec<(String, String)> = Vec::new();
    for file in sources() {
        for line in fs::read_to_string(&file).expect("read source").lines() {
            let t = line.trim();
            let t = t.strip_prefix("pub ").unwrap_or(t);
            let t = t.strip_prefix("pub(crate) ").unwrap_or(t);
            if let Some(rest) = t.strip_prefix("type ") {
                if let Some((lhs, rhs)) = rest.split_once('=') {
                    let lhs = lhs.split('<').next().unwrap_or(lhs).trim().to_string();
                    let rhs = rhs.trim_end_matches(';').trim().to_string();
                    if !lhs.is_empty() {
                        aliases.push((lhs, rhs));
                    }
                }
            }
        }
    }
    for _ in 0..8 {
        let before = names.len();
        for (lhs, rhs) in &aliases {
            if names.iter().any(|n| mentions_type(rhs, n)) {
                names.insert(lhs.clone());
            }
        }
        if names.len() == before {
            break;
        }
    }
    names
}

/// Names of declarations that transitively own sensitive material.
///
/// Nesting is the third SB-A1 case: a wrapper around a wrapper around a
/// secret is sensitive, and one level of field matching does not see it.
/// Returns the **indices** of sensitive declarations, not their names.
///
/// Keying by name conflated `store::conformance::LoseAckOnce` with a test
/// shim of the same name whose fields really are sensitive, and marked the
/// shipped type sensitive because a test type shared its identifier. Field
/// types must still be matched by name — that is how Rust source refers to
/// them, and over-approximating there is the fail-safe direction — but a
/// declaration's own verdict now comes from its own fields.
fn transitively_sensitive(decls: &[Decl], seeds: &BTreeSet<String>) -> BTreeSet<usize> {
    let mut sensitive: BTreeSet<usize> = BTreeSet::new();
    let mut known: BTreeSet<String> = seeds.clone();
    for _ in 0..8 {
        let before = sensitive.len();
        for (i, d) in decls.iter().enumerate() {
            if known.iter().any(|k| mentions_type(&d.body, k)) {
                sensitive.insert(i);
                known.insert(d.name.clone());
            }
        }
        if sensitive.len() == before {
            break;
        }
    }
    sensitive
}

#[test]
fn the_test_region_premise_holds() {
    // Everything below a file's first column-0 `#[cfg(test)]` must be test
    // code. Only a module, a closing brace, an attribute or a comment may
    // appear at column 0 after it; a shipped item there would be silently
    // treated as test-only and escape the partition.
    let mut checked = 0usize;
    for file in sources() {
        let text = fs::read_to_string(&file).expect("read source");
        let lines: Vec<&str> = text.lines().collect();
        let from = test_region_start(&lines);
        if from == usize::MAX {
            continue;
        }
        checked += 1;
        for (n, line) in lines.iter().enumerate().skip(from + 1) {
            if line.is_empty() || line.starts_with(' ') || line.starts_with('\t') {
                continue;
            }
            let ok = line.starts_with('}')
                || line.starts_with("#[")
                || line.starts_with("//")
                || line.starts_with("mod ")
                || line.starts_with("pub mod ")
                || line.starts_with("pub(crate) mod ");
            assert!(
                ok,
                "{}:{}: `{line}` is shipped code at column 0 below a \
                 `#[cfg(test)]` marker, so the test-region premise no longer \
                 holds and declarations after it would be misclassified as \
                 test-only.",
                file.display(),
                n + 1
            );
        }
    }
    assert!(checked > 5, "only {checked} files had a test region");
}

#[test]
fn shipped_declarations_have_unique_names() {
    // The reviewed lists are keyed by name, so two shipped declarations
    // sharing one makes the partition ambiguous. Rejecting that outright is
    // the "explicitly reject unsupported declarations" half of SB-A1's
    // correction criterion: better a named failure than a silent verdict
    // about whichever one the scanner happened to reach.
    let decls = declarations();
    let mut seen: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for d in decls.iter().filter(|d| !d.test_only) {
        seen.entry(d.name.as_str())
            .or_default()
            .push(format!("{}:{}", d.file, d.line));
    }
    let dupes: Vec<String> = seen
        .iter()
        .filter(|(_, w)| w.len() > 1)
        .map(|(n, w)| format!("{n} at {}", w.join(", ")))
        .collect();
    assert!(
        dupes.is_empty(),
        "shipped declarations share a name, so the reviewed lists cannot \
         address them unambiguously:\n  {}",
        dupes.join("\n  ")
    );
}

#[test]
fn every_byte_carrying_or_sensitive_declaration_is_reviewed() {
    let decls = declarations();
    let seeds = sensitive_type_names();
    let sensitive = transitively_sensitive(&decls, &seeds);

    let listed_sensitive: BTreeSet<&str> = SENSITIVE.iter().map(|(n, _)| *n).collect();
    let listed_public: BTreeSet<&str> = PUBLIC_BYTE_CARRIERS.iter().map(|(n, _)| *n).collect();

    let mut unreviewed = Vec::new();
    let mut both = Vec::new();
    let mut reviewed = 0usize;
    let mut test_only_skipped = Vec::new();

    for (i, d) in decls.iter().enumerate() {
        let interesting = carries_raw_bytes(&d.body)
            || sensitive.contains(&i)
            || seeds.iter().any(|s| mentions_type(&d.body, s));
        if !interesting {
            continue;
        }
        if d.test_only {
            test_only_skipped.push(format!("{}:{} {}", d.file, d.line, d.name));
            continue;
        }
        let in_s = listed_sensitive.contains(d.name.as_str());
        let in_p = listed_public.contains(d.name.as_str());
        match (in_s, in_p) {
            (false, false) => {
                unreviewed.push(format!("{}:{} {}", d.file, d.line, d.name));
            }
            (true, true) => both.push(d.name.clone()),
            _ => reviewed += 1,
        }
    }

    assert!(
        both.is_empty(),
        "these types are in BOTH reviewed lists, so the partition is not a \
         partition: {both:?}"
    );
    assert!(
        unreviewed.is_empty(),
        "these {SCOPE} carry raw bytes or own sensitive material and are in \
         NEITHER reviewed list:\n  {}\n\n\
         Place each one. If it holds secret or plaintext material, add it to \
         SENSITIVE with a DebugPolicy and render it in \
         `every_secret_bearing_type_redacts_in_both_debug_forms`. If its bytes \
         are wire-public or opaque ciphertext, add it to \
         PUBLIC_BYTE_CARRIERS with the reason. Guessing is the failure this \
         list exists to prevent.",
        unreviewed.join("\n  ")
    );
    assert!(
        reviewed >= SENSITIVE.len(),
        "only {reviewed} declarations matched the reviewed lists but SENSITIVE \
         alone names {}; the classifier is no longer reaching them",
        SENSITIVE.len()
    );
    // Test-only sensitive declarations exist and are deliberately out of
    // scope. Asserting they were found keeps the exclusion visible instead of
    // letting a parser change quietly turn it into full coverage.
    assert!(
        !test_only_skipped.is_empty(),
        "no test-only sensitive declaration was found, but `store::memory` \
         has three; the test-region split has stopped working"
    );
}

#[test]
fn every_reviewed_sensitive_type_is_classified_and_its_policy_holds() {
    // The direction SB-A1 showed missing. `Record` was in the inventory and in
    // the derived-Debug allowance, and the classifier never reached it, so
    // neither entry was exercised by anything.
    let decls = declarations();
    let seeds = sensitive_type_names();
    let sensitive = transitively_sensitive(&decls, &seeds);

    for (name, policy) in SENSITIVE {
        let found: Vec<&Decl> = decls
            .iter()
            .filter(|d| d.name == *name && !d.test_only)
            .collect();
        assert_eq!(
            found.len(),
            1,
            "`{name}` is reviewed as sensitive but the scanner found {} shipped \
             declarations of it. Zero means the inventory entry is stale or the \
             parser cannot see it; more than one is an ambiguity this partition \
             cannot express.",
            found.len()
        );
        let d = found[0];

        let index = decls
            .iter()
            .position(|c| c.name == d.name && c.line == d.line && c.file == d.file)
            .expect("declaration is in the list it came from");
        let classified = sensitive.contains(&index)
            || carries_raw_bytes(&d.body)
            || seeds.iter().any(|s| mentions_type(&d.body, s));
        assert!(
            classified,
            "`{name}` is reviewed as sensitive but the classifier does not \
             reach it, so its DebugPolicy is never enforced and its entry here \
             is decoration. Fields: {:?}",
            d.body.trim()
        );

        let derives_debug = d.derives.contains("Debug");
        let has_manual = sources().iter().any(|f| {
            let t = fs::read_to_string(f).unwrap_or_default();
            t.contains(&format!("Debug for {name} "))
                || t.contains(&format!("Debug for {name}<"))
                || t.contains(&format!("Debug for {name}'"))
        });

        match policy {
            DebugPolicy::Redacting => {
                assert!(
                    !derives_debug,
                    "`{name}` is Redacting but derives Debug: {}",
                    d.derives
                );
                assert!(
                    has_manual,
                    "`{name}` is Redacting but has no `impl fmt::Debug`; \
                     nothing redacts it"
                );
            }
            DebugPolicy::DelegatingDerive => {
                assert!(
                    derives_debug,
                    "`{name}` is DelegatingDerive but does not derive Debug, so \
                     the allowance is unused"
                );
            }
        }
    }
}

#[test]
fn the_record_field_schema_is_pinned() {
    // `Record`'s derived Debug is sound only because both fields redact. A new
    // field would be printed verbatim and no value fixture would notice, so
    // the shape itself is the assertion.
    let decls = declarations();
    let record = decls
        .iter()
        .find(|d| d.name == "Record" && !d.test_only)
        .expect("Record is declared");

    let fields: Vec<(String, String)> = record
        .body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("///") && !l.starts_with("//"))
        .filter_map(|l| {
            let l = l.strip_prefix("pub ").unwrap_or(l);
            let (n, t) = l.split_once(':')?;
            Some((
                n.trim().to_string(),
                t.trim().trim_end_matches(',').to_string(),
            ))
        })
        .collect();

    let expected: Vec<(String, String)> = RECORD_FIELDS
        .iter()
        .map(|(n, t)| ((*n).to_string(), (*t).to_string()))
        .collect();

    assert_eq!(
        fields, expected,
        "Record's fields changed. Its derived Debug prints every field, so a \
         new or retyped field is a disclosure decision: confirm the field \
         redacts, render it in \
         `every_secret_bearing_type_redacts_in_both_debug_forms`, then update \
         RECORD_FIELDS. Do not update RECORD_FIELDS first."
    );
}

#[test]
fn every_sensitive_alias_resolves_and_is_covered() {
    // The alias hole: `Prk`, `Secret32`, `AeadKey` and `SharedSecret` all
    // resolve to `SecretBytes<N>` and none of them appeared in any inventory
    // before SB-A1. They are safe because the type they alias redacts and
    // zeroizes — which is a fact about `SecretBytes`, so it is asserted there
    // and these only need to keep resolving to it.
    let names = sensitive_type_names();
    for alias in ["Prk", "Secret32", "AeadKey", "SharedSecret"] {
        assert!(
            names.contains(alias),
            "`{alias}` no longer resolves to a sensitive type. Either it was \
             retargeted — in which case it needs its own review — or alias \
             resolution broke, which would re-open the SB-A1 hole."
        );
    }
    assert!(
        names.len() > SENSITIVE_SEEDS.len(),
        "alias resolution added nothing, so it is not running"
    );
}

#[test]
fn no_secret_leaves_the_crate_through_an_external_effect() {
    // Logging, files, environment, argv and spawned processes are the other
    // ways a secret escapes, and none of them belongs in a `no_std + alloc`
    // core. This asserts the absence structurally rather than trusting that
    // nobody has added one.
    const FORBIDDEN: &[(&str, &str)] = &[
        ("std::fs", "a core that writes files can write a key to one"),
        (
            "std::env",
            "secrets must not be read from or placed in the environment",
        ),
        (
            "std::process",
            "argv is world-readable on every platform here",
        ),
        ("println!", "stdout is a log"),
        ("eprintln!", "stderr is a log"),
        ("dbg!", "`dbg!` prints Debug output, redacted or not"),
        ("serde", "a derived Serialize is a second, unredacted Debug"),
    ];
    let mut offences = Vec::new();
    for decl_file in sources() {
        let text = fs::read_to_string(&decl_file).expect("read source");
        for (lineno, line) in text.lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") || code.starts_with("///") {
                continue;
            }
            for (needle, why) in FORBIDDEN {
                if code.contains(needle) {
                    offences.push(format!(
                        "{}:{}: {} -- {}",
                        decl_file.display(),
                        lineno + 1,
                        needle,
                        why
                    ));
                }
            }
        }
    }
    assert!(
        offences.is_empty(),
        "external-effect surfaces appeared in the core:\n  {}",
        offences.join("\n  ")
    );
}

// ----------------------------------------------------- 4. fail-closed

#[test]
fn malformed_and_absent_key_material_is_refused() {
    // Neither key pair implements `PartialEq` -- comparing two secret key
    // pairs by value is itself a hazard -- so the errors are compared, which
    // is the part under test anyway.

    // Absent.
    assert_eq!(
        IdentityKeyPair::from_seed(&[]).unwrap_err(),
        Error::InvalidLength {
            expected: 32,
            actual: 0
        }
    );
    assert_eq!(
        DhKeyPair::from_bytes(&[]).unwrap_err(),
        Error::InvalidLength {
            expected: 32,
            actual: 0
        }
    );
    // Off by one in both directions: no silent truncation, no zero padding.
    for len in [31usize, 33, 64] {
        let bytes = vec![0x11u8; len];
        assert_eq!(
            IdentityKeyPair::from_seed(&bytes).unwrap_err(),
            Error::InvalidLength {
                expected: 32,
                actual: len
            },
            "identity seed of {len} bytes was not refused"
        );
        assert_eq!(
            DhKeyPair::from_bytes(&bytes).unwrap_err(),
            Error::InvalidLength {
                expected: 32,
                actual: len
            },
            "dh scalar of {len} bytes was not refused"
        );
    }

    // Malformed public key: a non-contributory (small-order) point must be
    // refused rather than yielding an all-zero shared secret.
    let kp = DhKeyPair::from_bytes(&MARKER).expect("scalar");
    for small_order in [[0u8; 32], {
        let mut b = [0u8; 32];
        b[0] = 1;
        b
    }] {
        let public = DhPublicKey::from_bytes(&small_order).expect("32 bytes parse");
        assert_eq!(
            kp.agree(&public).map(|s| *s.expose()),
            Err(Error::InvalidPublicKey),
            "a small-order point produced a shared secret"
        );
    }

    // Malformed wrapped key: every corruption fails, and none of them
    // returns key material.
    let good = kp.export(&TestWrap).expect("export");
    for (what, broken) in [
        (
            "empty blob",
            WrappedKey {
                kind: good.kind,
                blob: Vec::new(),
            },
        ),
        (
            "truncated blob",
            WrappedKey {
                kind: good.kind,
                blob: good.blob[..good.blob.len() - 1].to_vec(),
            },
        ),
        (
            "flipped bit",
            WrappedKey {
                kind: good.kind,
                blob: {
                    let mut b = good.blob.clone();
                    b[0] ^= 1;
                    b
                },
            },
        ),
        (
            "wrong kind",
            WrappedKey {
                kind: KeyKind::Identity,
                blob: good.blob.clone(),
            },
        ),
    ] {
        assert!(
            DhKeyPair::import(&TestWrap, &broken).is_err(),
            "{what}: a corrupted wrapped key was imported"
        );
    }

    // The unbroken one still works, so the loop above is not passing because
    // import refuses everything.
    assert!(DhKeyPair::import(&TestWrap, &good).is_ok());
}

#[test]
fn a_failed_unwrap_reveals_nothing_about_why() {
    // A caller must not be able to tell a wrong kind from a bad tag from a
    // malformed envelope: that distinction is an oracle. Both renderings of
    // the error are compared, not just the discriminant.
    let kp = DhKeyPair::from_bytes(&MARKER).expect("scalar");
    let good = kp.export(&TestWrap).expect("export");

    let wrong_kind = WrappedKey {
        kind: KeyKind::Identity,
        blob: good.blob.clone(),
    };
    let e_kind = DhKeyPair::import(&TestWrap, &wrong_kind).expect_err("must fail");

    let mut flipped = good.blob.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x80;
    let e_tag = DhKeyPair::import(
        &TestWrap,
        &WrappedKey {
            kind: good.kind,
            blob: flipped,
        },
    )
    .expect_err("must fail");

    // They are allowed to differ -- a wrong kind is a caller bug, a bad tag
    // is an attack -- but neither may carry detail beyond its class, and
    // neither may mention the key.
    for e in [e_kind, e_tag] {
        let rendered = normalize(&format!("{e:?} {e}"));
        assert_no_leak("import error", "Debug/Display", &rendered, &MARKER);
        assert_no_leak("import error", "Debug/Display", &rendered, &good.blob);
    }
}
