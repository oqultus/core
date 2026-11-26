//! DSC-A2: the vector source digests, enforced instead of documented.
//!
//! The reviewer's finding: a zero-digest
//! mutation survived. It survived because the RFC digests lived in a Markdown
//! table in `tests/fixtures/README.md` that **no test read**. Replacing them
//! with zeros, or with each other, or deleting them, changed nothing — the
//! fixture *content* digests were pinned and checked, but the digest of the
//! document the fixture was extracted *from* was prose.
//!
//! Her criterion: pin the exact approved RFC source digest independently of
//! the fixture content digest, with source bytes, digest and extraction
//! provenance independently checked.
//!
//! ## Independent of the content digest
//!
//! The source digest is now a field in each fixture (`source_provenance`),
//! pinned again in the reviewed table below, and pinned a third time in the
//! README. All three must agree, so a mutation to any one of them fails —
//! which is what "source-digest-only mutation rejected" requires. It is
//! independent of the content digest by construction: altering a fixture's
//! vectors moves the content digest and leaves the source digest alone, and
//! altering the source digest does the reverse.
//!
//! ## What cannot be checked here, stated plainly
//!
//! The RFC `.txt` files are not in this repository, so **these tests cannot
//! recompute a source digest from the source bytes**. What they establish is
//! that the pinned value is well-formed, non-degenerate, identical across
//! three independent places, and consistent with the document each fixture
//! claims — not that it is the true digest of the real RFC. Verifying that
//! needs the documents, which means network access or vendoring them, and is
//! a decision outside this crate. Until then the chain of custody runs back to
//! the 2026-10-17 extraction run and no further, and the claim is bounded
//! accordingly.
//!
//! One fixture has no source digest at all: `rfc5869_hkdf_sha256.json` was
//! committed before that run. The gap is declared in its provenance block and
//! asserted below, because a declared gap is reviewable and a silent one is
//! not.

mod common;

use std::collections::BTreeMap;

use serde::Deserialize;

// The reviewed tables live in `common` so every test that touches a
// fixture shares one source of truth; two copies would be two tables.

/// Every RFC fixture in the directory.
const RFC_FIXTURES: &[&str] = &[
    "rfc5869_hkdf_sha256.json",
    "rfc7748_x25519.json",
    "rfc8032_ed25519.json",
    "rfc8439_chacha20_blocks.json",
    "rfc8439_chacha20poly1305.json",
    "rfc8439_poly1305_mac.json",
];

#[derive(Deserialize)]
struct Provenance {
    document: String,
    url: String,
    txt_sha256: Option<String>,
    #[serde(default)]
    txt_sha256_absent_because: Option<String>,
    extracted_at: Option<String>,
    extraction: String,
}

#[derive(Deserialize)]
struct WithProvenance {
    source: String,
    source_provenance: Provenance,
}

fn provenance(name: &str) -> WithProvenance {
    common::load(name)
}

#[test]
fn every_rfc_fixture_carries_a_provenance_block() {
    // The directory and the list must agree, so a new fixture cannot be added
    // without appearing here and being given provenance.
    let dir: std::path::PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "fixtures"]
        .iter()
        .collect();
    let mut on_disk: Vec<String> = std::fs::read_dir(&dir)
        .expect("fixtures directory")
        .filter_map(|e| {
            let n = e.expect("entry").file_name().to_string_lossy().to_string();
            n.starts_with("rfc").then_some(n)
        })
        .collect();
    on_disk.sort();
    let mut listed: Vec<String> = RFC_FIXTURES.iter().map(|s| (*s).to_string()).collect();
    listed.sort();
    assert_eq!(
        on_disk, listed,
        "the RFC fixtures on disk and the reviewed list disagree. A new \
         fixture needs a provenance block and an entry in RFC_FIXTURES."
    );

    for name in RFC_FIXTURES {
        let p = provenance(name);
        assert!(
            !p.source_provenance.document.is_empty(),
            "{name}: no document named"
        );
        assert!(
            !p.source_provenance.extraction.is_empty(),
            "{name}: no extraction method recorded"
        );
    }
}

#[test]
fn every_fixture_agrees_with_the_reviewed_source_digest() {
    // The check that makes a source-digest-only mutation fail: the fixture's
    // embedded value and the reviewed table must match.
    let reviewed: BTreeMap<&str, &str> = common::REVIEWED_SOURCE_DIGESTS.iter().copied().collect();
    let mut checked = 0usize;

    for name in RFC_FIXTURES {
        let p = provenance(name);
        let doc = p.source_provenance.document.as_str();
        if let Some(found) = p.source_provenance.txt_sha256.as_deref() {
            let expected = reviewed.get(doc).unwrap_or_else(|| {
                panic!(
                    "{name} pins a source digest for {doc}, which is not in \
                     REVIEWED_SOURCE_DIGESTS. Add it there after reviewing \
                     where the value came from."
                )
            });
            assert_eq!(
                found, *expected,
                "{name}: the source digest for {doc} disagrees with the \
                 reviewed table. One of the two was changed on its own, which \
                 is exactly the mutation DSC-A2 required to be rejected."
            );
            // A pinned digest without a date is a digest of nothing in
            // particular: the claim is "this was the document on that day".
            let when = p
                .source_provenance
                .extracted_at
                .as_deref()
                .unwrap_or_else(|| panic!("{name}: pins a digest but records no extraction date"));
            assert_eq!(
                when, "2026-10-17",
                "{name}: extracted on {when}, not the reviewed extraction run. \
                 A digest from a different run needs its own review."
            );
            checked += 1;
        } else {
            let (_, why) = common::UNPINNED_SOURCES
                .iter()
                .find(|(f, _)| f == name)
                .unwrap_or_else(|| {
                    panic!(
                        "{name} has no source digest and is not in \
                         UNPINNED_SOURCES. An unpinned source must be declared \
                         with its reason, not left absent."
                    )
                });
            assert!(
                why.len() > 20,
                "{name}: the reason an unpinned source is acceptable must say \
                 something, not merely be present"
            );
            assert!(
                p.source_provenance.txt_sha256_absent_because.is_some(),
                "{name}: the fixture itself must say why its source is \
                 unpinned, so a reader of the data sees the gap too"
            );
            assert!(
                p.source_provenance.extracted_at.is_none(),
                "{name}: an unpinned source must not claim an extraction date, \
                 which would imply a digest was taken"
            );
        }
    }
    assert_eq!(
        checked,
        RFC_FIXTURES.len() - common::UNPINNED_SOURCES.len(),
        "the number of pinned fixtures changed"
    );
}

#[test]
fn a_pinned_source_digest_is_well_formed_and_not_degenerate() {
    // The reviewer's mutation was a zero digest, so degeneracy is checked directly
    // rather than left to the equality above: a table edited to zeros on both
    // sides would otherwise agree with itself.
    for (doc, digest) in common::REVIEWED_SOURCE_DIGESTS {
        assert_eq!(digest.len(), 64, "{doc}: not a 64-character SHA-256");
        assert!(
            digest
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "{doc}: not lowercase hex"
        );
        assert!(
            digest.chars().any(|c| c != '0'),
            "{doc}: an all-zero digest, which is the DSC-A2 mutation"
        );
        let first = digest.chars().next().expect("non-empty");
        assert!(
            digest.chars().any(|c| c != first),
            "{doc}: every character is {first:?}, which is not a real digest"
        );
        // A real SHA-256 over a large text uses most of the alphabet; a
        // hand-typed placeholder usually does not.
        let distinct: std::collections::BTreeSet<char> = digest.chars().collect();
        assert!(
            distinct.len() >= 10,
            "{doc}: only {} distinct characters, which does not look like a \
             digest of a real document",
            distinct.len()
        );
    }
}

#[test]
fn distinct_documents_have_distinct_digests() {
    // Two RFCs cannot share a digest, so a copy-paste between table rows is
    // caught. Fixtures from the *same* RFC must share theirs, which is the
    // other half.
    let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
    for (doc, digest) in common::REVIEWED_SOURCE_DIGESTS {
        if let Some(other) = seen.get(digest) {
            panic!("{doc} and {other} share a source digest");
        }
        seen.insert(digest, doc);
    }

    // The three RFC 8439 fixtures must all carry the one RFC 8439 digest.
    let eight439: Vec<String> = RFC_FIXTURES
        .iter()
        .map(|n| provenance(n))
        .filter(|p| p.source_provenance.document == "RFC 8439")
        .filter_map(|p| p.source_provenance.txt_sha256)
        .collect();
    assert_eq!(eight439.len(), 3, "expected three RFC 8439 fixtures");
    assert!(
        eight439.windows(2).all(|w| w[0] == w[1]),
        "fixtures from one document carry different source digests: {eight439:?}"
    );
}

#[test]
fn the_provenance_url_matches_the_document_it_claims() {
    // A digest attached to the wrong URL is provenance that points somewhere
    // else, so the two are cross-checked rather than trusted separately.
    for name in RFC_FIXTURES {
        let p = provenance(name);
        let doc = &p.source_provenance.document;
        let number = doc
            .strip_prefix("RFC ")
            .unwrap_or_else(|| panic!("{name}: document {doc:?} is not 'RFC <n>'"));
        let expected = format!("https://www.rfc-editor.org/rfc/rfc{number}.txt");
        assert_eq!(
            p.source_provenance.url, expected,
            "{name}: the provenance URL does not point at {doc}"
        );
        // And the fixture's own prose `source` field must name the same RFC,
        // so the three descriptions cannot drift apart.
        assert!(
            p.source.starts_with(&format!("RFC {number},")),
            "{name}: the `source` field names a different document from the \
             provenance block: {:?}",
            p.source
        );
        // The filename must agree too.
        assert!(
            name.starts_with(&format!("rfc{number}")),
            "{name}: the filename does not match the document it claims"
        );
    }
}

#[test]
fn the_readme_table_agrees_with_the_reviewed_digests() {
    // The third independent place. The README is where a human looks, so a
    // divergence there is a divergence in what the project claims — and a
    // README-only mutation was precisely what went undetected before.
    let readme = include_str!("fixtures/README.md");
    for (doc, digest) in common::REVIEWED_SOURCE_DIGESTS {
        assert!(
            readme.contains(digest),
            "{doc}: the reviewed digest does not appear in \
             tests/fixtures/README.md. Either the README was edited alone, or \
             the table was — and the two must move together."
        );
        assert!(
            readme.contains(doc),
            "{doc}: not named in the README digest table"
        );
    }
    // And the README must not pin a digest the reviewed table does not have.
    for line in readme.lines().filter(|l| l.starts_with("| RFC ")) {
        for field in line.split('|').map(str::trim) {
            let hex = field.trim_matches('`');
            if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
                assert!(
                    common::REVIEWED_SOURCE_DIGESTS
                        .iter()
                        .any(|(_, d)| *d == hex),
                    "the README pins {hex}, which is not in \
                     common::REVIEWED_SOURCE_DIGESTS"
                );
            }
        }
    }
}

#[test]
fn the_unpinned_gap_is_recorded_in_the_readme_too() {
    // A declared gap that only the JSON mentions is half-declared.
    let readme = include_str!("fixtures/README.md");
    for (name, _) in common::UNPINNED_SOURCES {
        let doc = name.split('_').next().expect("prefix").to_uppercase();
        let number = doc.strip_prefix("RFC").unwrap_or(&doc);
        assert!(
            readme.contains(&format!("RFC {number}")),
            "{name}: RFC {number} is not mentioned in the README"
        );
        assert!(
            readme.contains("not pinned") || readme.contains("unpinned"),
            "the README does not record that a fixture's source is unpinned; \
             the gap must be visible where a human reads, not only in JSON"
        );
    }
}
