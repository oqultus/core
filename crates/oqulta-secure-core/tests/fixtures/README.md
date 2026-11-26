# Known-answer test fixtures

Every file here is transcribed from a public standard, with the section it
comes from recorded in the JSON `source` field. Fixtures are the only input
the KAT tests accept: a primitive that disagrees with its RFC fails the build.

| file                       | standard                          | what it pins                       |
|----------------------------|-----------------------------------|------------------------------------|
| `rfc7748_x25519.json`      | RFC 7748 §5.2 (vectors 1 and 2, and the iterated vectors) and §6.1 | X25519 scalar mult, iterated scalar mult, DH agreement |
| `rfc8032_ed25519.json`     | RFC 8032 §7.1 (TEST 1, 2, 3, 1024, SHA(abc)) | Ed25519 keygen, sign, verify, including a 1023-byte message |
| `rfc8439_chacha20poly1305.json` | RFC 8439 §2.8.2 and Appendix A.5 | AEAD seal and open             |
| `rfc8439_chacha20_blocks.json` | RFC 8439 Appendix A.1, A.2, A.4 | ChaCha20 keystream and stream encryption; only the three counter-1 vectors are executable here (see below) |
| `rfc8439_poly1305_mac.json` | RFC 8439 Appendix A.3 (all 11 vectors) | Poly1305 MAC key/text/tag triples; **none executable here**, pinned behind a digest guard |
| `rfc5869_hkdf_sha256.json` | RFC 5869 Appendix A (cases 1–3)   | HKDF-Extract and HKDF-Expand       |

| `transcript_v1.json`       | this crate (generated)            | command/outcome bytes for cross-platform replay |
| `transcript_v2.json`       | this crate (generated)            | v1's steps unchanged, then the Capabilities neighbours and every reachable error class |
| `ocex_contract_v1.json`    | an unpublished design-record `vectors/contract-v1.json` (MIT), verbatim | OCEX-1 structural frames and mutations |
| `sc03_draft1.json`         | an unpublished design-record draft `vectors/sc03-draft1.json` (MIT), verbatim; signatures are zero placeholders and INVALID | SC-03 draft-1 certificate/roster structures, signing inputs, commitments, 19 mutations |

All byte strings are lowercase hex. Adding a fixture means adding its source.

## Transcripts

`transcript_v2.json` is generated and append-only: regenerate it with
`UPDATE_TRANSCRIPT=1 cargo test --test transcript_replay`. Its step list
begins with every `transcript_v1.json` step, in order and byte for byte, and
`transcript_v2_begins_with_every_v1_step_unchanged` enforces that; added steps
are namespaced `v2/` so an inherited step can never be shadowed.

**`transcript_v1.json` is frozen.** Every binding replays that exact file, so
`UPDATE_TRANSCRIPT=1` alone no longer rewrites it — that also needs
`UPDATE_TRANSCRIPT_V1=1`, and a reason in the commit. `transcript_v1_is_frozen`
pins an HMAC-SHA256 over its steps, which catches an edit that a matching edit
to the generating script would otherwise hide.

Both files are ~2 MB because one step is a deliberately over-cap 1 MiB
command; they compress to under 3 KB each, so the repository cost is small.

## RFC 8439 Appendix A reachability

The crate exposes only the combined ChaCha20-Poly1305 AEAD. A vector in
`rfc8439_chacha20_blocks.json` is executable here only at **block counter 1**,
the counter the AEAD spends on the first plaintext block (counter 0 goes to
the Poly1305 one-time key): sealing a plaintext of zeros then makes that
keystream block observable as ciphertext. Three of the eleven pinned vectors
qualify (A.1 #2, A.1 #3, A.2 #2) and are verified against the RFC. The other
eight sit at counter 0, 2 or 42 and are pinned as data only — marked
`aead_reachable: false`, never counted as passing, and protected by a pinned
HMAC-SHA256 over the whole vector set.

## RFC 8439 Appendix A.3 — pinned, and verified against nothing

All 11 Poly1305 MAC vectors are pinned in `rfc8439_poly1305_mac.json`, behind
the same digest guard, by a project decision of 2026-10-17. This crate had
proposed omitting them and was overruled.

**None of them is executed, and the fixture says so in a field a test
asserts.** Poly1305 has no API on this crate's public surface: the crate
exposes the combined AEAD and no standalone MAC. A.3 supplies a one-time key
and an arbitrary text, and the AEAD lets a caller choose neither — the one-time
key is derived internally from `(key, nonce)` at block counter 0, and the AEAD
authenticates its own padded construction (`aad || pad || ciphertext || pad ||
len(aad) || len(ciphertext)`), not a caller-supplied message. Executing these
needs a raw Poly1305 provider, which is a new dependency and outside DSC-01.

Poly1305 *is* exercised end to end as the AEAD's tag:
`rfc8439_chacha20poly1305.json` pins RFC 8439 §2.8.2 and Appendix A.5 and
`kat_chacha20poly1305.rs` verifies both tags through `aead::seal`/`open`. What
is absent is standalone verification against A.3's own triples, including its
seven arithmetic edge cases (carry, overflow, and 130/131-bit reduction).

RFC 8439 presents A.3 in two ways and both are normalised in the fixture:
vectors 1–4 give the full 32-byte one-time key as an offset hex dump
(`format: "hexdump"`), while vectors 5–11 give `R` and `S` separately
(`format: "r_s"`). The Poly1305 key is `r || s` per RFC 8439 §2.5, so
`one_time_key` is that concatenation and `r`/`s` are retained as the RFC wrote
them; a test asserts the concatenation rather than trusting the generator.

Three of the RFC's own internal consistency points are asserted as well, so a
transcription slip shows up as a disagreement rather than as a plausible
number: vector 1 is fully degenerate; vector 2 has `r = 0`, so its tag must
equal `s` (the RFC says so in prose); vector 3 is vector 2 with `r` and `s`
exchanged over the same text; and vector 4's one-time key is the same 32 bytes
as the Appendix A.5 AEAD key.

Every vector in this directory was extracted from the authoritative RFC text
at `https://www.rfc-editor.org/rfc/rfc<n>.txt` by script, not transcribed by
hand, and the extractor was required to reproduce the previously committed
vectors byte for byte before it was allowed to write. The RFC digests at the
time of extraction (2026-10-17):

| document | SHA-256 of the `.txt` |
|---|---|
| RFC 7748 | `279ca0ecc5e92e2962e27b846986aeb74729d9dd34bd4a04a362f80dcb596ad3` |
| RFC 8032 | `ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3` |
| RFC 8439 | `25bef70fbf7a07ff45c2fe4cb7c6ce954eac687413d8610603268b4e4415324c` |

**RFC 5869 is not pinned.** Its vectors were committed before that extraction
run, so no source digest was recorded for them. Recording one now would pin
whatever the document is today while presenting it as the digest at extraction
time, which is a different claim — so the gap is declared instead, in this
table and in that fixture's own `source_provenance` block. Re-extraction under
the script is the fix. Until then `rfc5869_hkdf_sha256.json` has weaker
provenance than its neighbours, and `vector_provenance.rs` asserts that the
gap stays declared rather than quietly closing.

### These digests are enforced, not decorative

Until 2026-10-19 this table was prose that no test read, so replacing a digest
with zeros changed nothing — the reviewer's DSC-A2. Each value now
appears in three independent places that must agree: the fixture's own
`source_provenance.txt_sha256`, the reviewed `REVIEWED_SOURCE_DIGESTS` table in
`tests/vector_provenance.rs`, and this table. Editing any one alone fails that
test, and a degenerate value (all zeros, one repeated character, too few
distinct characters) is rejected on its own terms.

What those tests do **not** establish: that a pinned value is the true digest
of the real RFC. The `.txt` files are not in this repository, so nothing here
recomputes a digest from source bytes. The chain of custody runs back to the
2026-10-17 extraction run and no further; verifying it against the documents
needs network access or vendoring them, which is a decision outside this crate.

Also under `tests/` (not a fixture): `reviewer_key_kind.rs` is the
independent reviewer's R-03 probe file
(kept outside this repository). It is
reviewer-authored; this crate did not write it. **Correction (reviewer note):**
the in-tree copy is *not* byte-identical: `cargo fmt --all` in this crate's
gate run reformatted it after copying. `rustfmt --edition 2021` of the
original equals the in-tree bytes; assertions are unchanged, neither inverted
nor weakened.

| file | SHA-256 |
|---|---|
| original (reviewer directory) | `62d3a1a6c2332c670f1ab48d70de72f3385c361e6a16f7cf05cfe1c803c00f90` |
| in-tree (rustfmt of the original) | `eb43c18f1ee6b85b63e7516136ad6d17f955226e69ed2f0086e5561d531e1ae7` |

KW-01 acceptance evidence rests on executing the
ORIGINAL probe file against the exact SHA, which two independent reviewers did; the
in-tree copy is a convenience that runs in CI.
