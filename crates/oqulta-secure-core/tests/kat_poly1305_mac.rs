//! RFC 8439 Appendix A.3: the eleven Poly1305 MAC vectors, pinned.
//!
//! **None of these is executed, and that is the point of the guard.** Poly1305
//! has no API on this crate's public surface — the crate exposes the combined
//! ChaCha20-Poly1305 AEAD and no standalone MAC — and A.3 supplies a one-time
//! key plus an arbitrary text, neither of which the AEAD lets a caller choose:
//! the one-time key is derived internally from `(key, nonce)` at block counter
//! 0, and the AEAD authenticates its own padded construction rather than a
//! caller-supplied message. Reaching these vectors needs a raw Poly1305
//! provider, which would be a new dependency and is outside DSC-01.
//!
//! This crate proposed omitting them for exactly that reason and was overruled
//! on 2026-10-17 by the project decision: pin them behind the same digest guard. So
//! they are frozen here, verified against nothing, and explicitly recorded as
//! unverified — a corpus ready for whichever crate eventually exposes the
//! primitive, not coverage this crate may claim.
//!
//! Poly1305 *is* exercised end to end as the AEAD's tag: see
//! `kat_chacha20poly1305.rs`, which verifies RFC 8439 §2.8.2 and Appendix A.5
//! through `aead::seal`/`aead::open`. What is missing is standalone
//! verification against A.3's own triples, including its seven arithmetic
//! edge cases.

mod common;

use serde::Deserialize;

/// Salt for this fixture's digest. Changing it invalidates the pinned value.
const FIXTURE_SALT: &[u8] = b"oqulta-secure-core/rfc8439-poly1305-a3-fixture-v1";

/// `HKDF-Extract(FIXTURE_SALT, canonical)`, computed independently with
/// Python's `hmac`/`hashlib` from the RFC-extracted vectors.
const FIXTURE_DIGEST: &str = "7fd7228cc656d2f45b2561b15008cd01c59972e51ba404fcfeb65451de20f480";

/// The subset of `source_provenance` this KAT cross-checks. The full block
/// is validated in `vector_provenance.rs`.
#[derive(Deserialize)]
struct Provenance {
    document: String,
    txt_sha256: String,
}

#[derive(Deserialize)]
struct Fixture {
    source: String,
    source_provenance: Provenance,
    executable_here: bool,
    why_not_executable: String,
    what_poly1305_coverage_exists: String,
    formats: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    name: String,
    /// `hexdump` for vectors 1–4, `r_s` for 5–11.
    format: String,
    one_time_key: String,
    /// Present only for the `r_s` format, as RFC 8439 wrote it.
    r: Option<String>,
    /// Present only for the `r_s` format.
    s: Option<String>,
    text: String,
    tag: String,
    executable: bool,
}

fn fixture() -> Fixture {
    common::load("rfc8439_poly1305_mac.json")
}

/// Exactly the bytes the Python side digests: every field of every vector, in
/// file order, one per line. A single altered hex digit changes it.
fn canonical(fx: &Fixture) -> Vec<u8> {
    let mut out = String::new();
    for v in &fx.vectors {
        for part in [
            v.name.as_str(),
            v.format.as_str(),
            v.one_time_key.as_str(),
            v.r.as_deref().unwrap_or(""),
            v.s.as_deref().unwrap_or(""),
            v.text.as_str(),
            v.tag.as_str(),
            if v.executable { "true" } else { "false" },
        ] {
            out.push_str(part);
            out.push('\n');
        }
    }
    out.into_bytes()
}

#[test]
fn fixture_is_unaltered() {
    let fx = fixture();
    common::assert_fixture_digest(
        FIXTURE_SALT,
        &canonical(&fx),
        FIXTURE_DIGEST,
        "rfc8439_poly1305_mac.json",
    );
}

#[test]
fn fixture_records_its_source_and_its_own_limits() {
    let fx = fixture();
    assert!(fx.source.contains("RFC 8439"), "source must name the RFC");
    assert!(fx.source.contains("A.3"), "source must name the appendix");
    // The source digest is enforced in `vector_provenance.rs`, against the
    // reviewed table and the README; here it is only cross-checked so this
    // fixture cannot carry a value its own KAT disagrees with (DSC-A2).
    assert_eq!(
        Some(fx.source_provenance.txt_sha256.as_str()),
        common::reviewed_source_digest(&fx.source_provenance.document),
        "this fixture's source digest disagrees with the reviewed table"
    );
    assert!(
        !fx.executable_here,
        "nothing in this crate can execute a standalone Poly1305 vector; if \
         that changes, these vectors must be verified rather than merely pinned"
    );
    assert!(
        fx.why_not_executable.contains("no standalone MAC"),
        "the reason these are unverified must stay recorded"
    );
    assert!(
        fx.what_poly1305_coverage_exists.contains("A.5"),
        "the fixture must keep pointing at the coverage that does exist"
    );
    assert!(
        fx.formats.contains("r || s"),
        "the r_s mapping must be recorded"
    );
    assert_eq!(fx.vectors.len(), 11, "RFC 8439 A.3 publishes 11 vectors");
}

#[test]
fn every_vector_has_rfc_shaped_fields() {
    let fx = fixture();
    for (index, v) in fx.vectors.iter().enumerate() {
        assert_eq!(
            v.name,
            format!("A.3 test vector #{}", index + 1),
            "vectors must stay in RFC order"
        );
        assert_eq!(v.one_time_key.len(), 64, "{}: one-time key", v.name);
        assert_eq!(v.tag.len(), 32, "{}: tag", v.name);
        assert_eq!(v.text.len() % 2, 0, "{}: odd text length", v.name);
        for (field, value) in [
            ("one_time_key", &v.one_time_key),
            ("tag", &v.tag),
            ("text", &v.text),
        ] {
            assert!(
                value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "{}: {field} is not lowercase hex",
                v.name
            );
        }
        assert!(
            !v.executable,
            "{}: marked executable, but this crate has no standalone Poly1305",
            v.name
        );
    }
}

#[test]
fn the_rfc_presents_two_formats_and_both_are_normalised() {
    let fx = fixture();
    let (hexdump, split): (Vec<&Vector>, Vec<&Vector>) =
        fx.vectors.iter().partition(|v| v.format == "hexdump");
    assert_eq!(
        hexdump.iter().map(|v| v.name.as_str()).collect::<Vec<_>>(),
        [
            "A.3 test vector #1",
            "A.3 test vector #2",
            "A.3 test vector #3",
            "A.3 test vector #4"
        ],
        "vectors 1-4 are the offset hex-dump presentation"
    );
    assert_eq!(split.len(), 7, "vectors 5-11 are the R/S presentation");

    for v in &hexdump {
        assert!(v.r.is_none() && v.s.is_none(), "{}: unexpected r/s", v.name);
    }
    for v in &split {
        // RFC 8439 section 2.5: the Poly1305 key is r || s. The concatenation
        // is what a MAC implementation takes, so assert the normalisation
        // rather than trusting the generator that wrote it.
        let (r, s) = (
            v.r.as_deref()
                .unwrap_or_else(|| panic!("{}: missing r", v.name)),
            v.s.as_deref()
                .unwrap_or_else(|| panic!("{}: missing s", v.name)),
        );
        assert_eq!(r.len(), 32, "{}: r", v.name);
        assert_eq!(s.len(), 32, "{}: s", v.name);
        assert_eq!(
            v.one_time_key,
            format!("{r}{s}"),
            "{}: one_time_key is not r || s",
            v.name
        );
    }
}

#[test]
fn the_rfc_internal_consistency_points_still_hold() {
    let fx = fixture();
    let by_name = |n: &str| {
        fx.vectors
            .iter()
            .find(|v| v.name == n)
            .unwrap_or_else(|| panic!("{n} missing"))
    };

    // Vector 1 is the fully degenerate case: zero key, zero text, zero tag.
    let first = by_name("A.3 test vector #1");
    assert_eq!(first.one_time_key, "0".repeat(64));
    assert_eq!(first.tag, "0".repeat(32));
    assert_eq!(first.text, "0".repeat(128));

    // RFC 8439 A.3's own note: in vector 2, r is zero, so the tag equals s
    // whatever the text is. That makes the tag a checkable function of the key.
    let second = by_name("A.3 test vector #2");
    assert_eq!(&second.one_time_key[..32], &"0".repeat(32));
    assert_eq!(
        second.tag,
        second.one_time_key[32..],
        "A.3 #2 should have tag == s, because its r is zero"
    );

    // Vector 3 is vector 2 with r and s exchanged, over the same text.
    let third = by_name("A.3 test vector #3");
    assert_eq!(third.text, second.text, "#2 and #3 MAC the same text");
    assert_eq!(
        third.one_time_key,
        format!(
            "{}{}",
            &second.one_time_key[32..],
            &second.one_time_key[..32]
        ),
        "#3's key should be #2's key with r and s exchanged"
    );
    assert_ne!(third.tag, second.tag);

    // Vector 4's one-time key is the Appendix A.5 / A.4 #3 ChaCha20 key, so a
    // transcription slip in either fixture shows up as a disagreement here.
    assert_eq!(
        by_name("A.3 test vector #4").one_time_key,
        "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0"
    );
}

#[test]
fn the_arithmetic_edge_cases_are_all_present() {
    // The seven R/S vectors are the reason A.3 is worth pinning at all: they
    // are the carry, overflow and reduction cases a Poly1305 implementation
    // gets wrong. Their shapes are asserted so none can be quietly dropped.
    let fx = fixture();
    let edge: Vec<(usize, usize)> = fx
        .vectors
        .iter()
        .filter(|v| v.format == "r_s")
        .map(|v| (v.text.len() / 2, v.tag.len() / 2))
        .collect();
    assert_eq!(
        edge,
        [
            (16, 16),
            (16, 16),
            (48, 16),
            (48, 16),
            (16, 16),
            (64, 16),
            (48, 16)
        ],
        "the text lengths of A.3 vectors 5-11 changed"
    );
}
