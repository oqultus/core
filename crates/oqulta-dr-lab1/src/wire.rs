//! Wire framing: `header48 || ciphertext || tag32`.
//!
//! Doc 23, Output row: *"header48 || ciphertext || tag32; plaintext <= 65536
//! bytes; empty allowed; wire 96..65632 bytes; recheck plaintext limit after
//! authenticated unpadding"*. Decryption row: *"Require nonempty
//! block-aligned ciphertext and 32-byte tag"*.
//!
//! The size window and the block alignment are checked here, before any
//! provider is called, so a malformed frame never reaches a MAC or a cipher.
//! The *unpadded* plaintext limit cannot be checked here — it is only knowable
//! after an authenticated unpadding — so [`recheck_plaintext_limit`] exists
//! for the caller to apply at that point, which is the recheck doc 23 asks
//! for.

use crate::error::{LabError, LabResult};
use crate::header::Header;
use crate::profile::{
    BLOCK_LEN, HEADER_LEN, MAX_PLAINTEXT_LEN, MAX_WIRE_LEN, MIN_WIRE_LEN, TAG_LEN,
};

/// A parsed wire message. The ciphertext and tag are opaque bytes; nothing
/// here authenticates or decrypts them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame<'a> {
    /// The decoded header.
    pub header: Header,
    /// Block-aligned, nonempty CBC ciphertext.
    pub ciphertext: &'a [u8],
    /// The full 32-byte HMAC-SHA256 tag.
    pub tag: &'a [u8; TAG_LEN],
}

/// Encoded wire length for a given plaintext length.
///
/// `None` if the plaintext exceeds [`MAX_PLAINTEXT_LEN`].
#[must_use]
pub fn wire_len_for_plaintext(plaintext_len: usize) -> Option<usize> {
    if plaintext_len > MAX_PLAINTEXT_LEN {
        return None;
    }
    let padded = crate::profile::padded_len(plaintext_len)?;
    Some(HEADER_LEN + padded + TAG_LEN)
}

/// Parse `header48 || ciphertext || tag32`.
///
/// In order: the size window ([`LabError::LimitExceeded`]), then the framing —
/// a nonempty, block-aligned ciphertext ([`LabError::InvalidFraming`]) — then
/// the header itself ([`LabError::InvalidHeader`]). Nothing is authenticated.
pub fn decode(bytes: &[u8]) -> LabResult<Frame<'_>> {
    if bytes.len() < MIN_WIRE_LEN || bytes.len() > MAX_WIRE_LEN {
        return Err(LabError::LimitExceeded);
    }
    // The window guarantees room for both fixed parts, so these cannot wrap.
    let ciphertext_len = bytes.len() - HEADER_LEN - TAG_LEN;
    if ciphertext_len == 0 || ciphertext_len % BLOCK_LEN != 0 {
        return Err(LabError::InvalidFraming);
    }
    let (header_bytes, rest) = bytes.split_at(HEADER_LEN);
    let (ciphertext, tag_bytes) = rest.split_at(ciphertext_len);
    Ok(Frame {
        header: Header::decode(header_bytes)?,
        ciphertext,
        tag: tag_bytes.try_into().map_err(|_| LabError::InvalidFraming)?,
    })
}

/// Assemble `header48 || ciphertext || tag32`.
///
/// The ciphertext must be nonempty and block-aligned, and the result must land
/// inside the frozen window; otherwise this refuses rather than emitting a
/// frame no receiver would accept.
pub fn encode(header: &Header, ciphertext: &[u8], tag: &[u8; TAG_LEN]) -> LabResult<Vec<u8>> {
    if ciphertext.is_empty() || ciphertext.len() % BLOCK_LEN != 0 {
        return Err(LabError::InvalidFraming);
    }
    let total = HEADER_LEN + ciphertext.len() + TAG_LEN;
    if !(MIN_WIRE_LEN..=MAX_WIRE_LEN).contains(&total) {
        return Err(LabError::LimitExceeded);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(ciphertext);
    out.extend_from_slice(tag);
    Ok(out)
}

/// The recheck doc 23 requires *after* authenticated unpadding.
///
/// A frame can sit inside the wire window while its unpadded plaintext still
/// exceeds [`MAX_PLAINTEXT_LEN`], so the limit is applied twice: once on the
/// frame, once on what the padding actually revealed.
pub fn recheck_plaintext_limit(plaintext_len: usize) -> LabResult<()> {
    if plaintext_len > MAX_PLAINTEXT_LEN {
        return Err(LabError::LimitExceeded);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> Header {
        Header::new([0x7E; 32], 2, 3)
    }

    fn frame_of(ciphertext_len: usize) -> Vec<u8> {
        encode(&header(), &vec![0xC1; ciphertext_len], &[0x7A; TAG_LEN]).unwrap()
    }

    #[test]
    fn round_trips_at_the_smallest_and_largest_frames() {
        for ciphertext_len in [BLOCK_LEN, 2 * BLOCK_LEN, MAX_PLAINTEXT_LEN + BLOCK_LEN] {
            let bytes = frame_of(ciphertext_len);
            let frame = decode(&bytes).unwrap();
            assert_eq!(frame.header, header());
            assert_eq!(frame.ciphertext.len(), ciphertext_len);
            assert!(frame.ciphertext.iter().all(|b| *b == 0xC1));
            assert_eq!(frame.tag, &[0x7A; TAG_LEN]);
        }
    }

    #[test]
    fn the_frozen_window_is_accepted_at_both_boundaries() {
        // At-boundary ACCEPTANCE at 96 and 65632, not only the refusals
        // outside them.
        let smallest = frame_of(BLOCK_LEN);
        assert_eq!(smallest.len(), MIN_WIRE_LEN);
        assert!(decode(&smallest).is_ok(), "the 96-byte floor must decode");

        let largest = frame_of(MAX_PLAINTEXT_LEN + BLOCK_LEN);
        assert_eq!(largest.len(), MAX_WIRE_LEN);
        assert!(
            decode(&largest).is_ok(),
            "the 65632-byte ceiling must decode"
        );
    }

    #[test]
    fn frames_outside_the_window_are_limit_failures() {
        let mut short = frame_of(BLOCK_LEN);
        short.pop();
        assert_eq!(short.len(), MIN_WIRE_LEN - 1);
        assert_eq!(decode(&short).unwrap_err(), LabError::LimitExceeded);

        let mut long = frame_of(MAX_PLAINTEXT_LEN + BLOCK_LEN);
        long.push(0);
        assert_eq!(long.len(), MAX_WIRE_LEN + 1);
        assert_eq!(decode(&long).unwrap_err(), LabError::LimitExceeded);

        assert_eq!(decode(&[]).unwrap_err(), LabError::LimitExceeded);
    }

    #[test]
    fn every_length_in_a_sweep_is_classified_consistently() {
        let template = frame_of(MAX_PLAINTEXT_LEN + BLOCK_LEN);
        for len in 0..=(MIN_WIRE_LEN + 4 * BLOCK_LEN) {
            let candidate = &template[..len];
            let result = decode(candidate);
            let ciphertext_len = len.saturating_sub(HEADER_LEN + TAG_LEN);
            if len < MIN_WIRE_LEN {
                assert_eq!(result.unwrap_err(), LabError::LimitExceeded, "len {len}");
            } else if ciphertext_len == 0 || ciphertext_len % BLOCK_LEN != 0 {
                assert_eq!(result.unwrap_err(), LabError::InvalidFraming, "len {len}");
            } else {
                assert!(result.is_ok(), "len {len} should decode");
            }
        }
    }

    #[test]
    fn a_misaligned_ciphertext_is_a_framing_failure_not_a_limit() {
        // 48 + 17 + 32 = 97, inside the window but not block aligned.
        let bytes = [0u8; HEADER_LEN + 17 + TAG_LEN];
        assert_eq!(bytes.len(), 97);
        assert_eq!(decode(&bytes).unwrap_err(), LabError::InvalidFraming);
    }

    #[test]
    fn encode_refuses_what_decode_would_reject() {
        assert_eq!(
            encode(&header(), &[], &[0; TAG_LEN]).unwrap_err(),
            LabError::InvalidFraming,
            "an empty ciphertext must not be framed"
        );
        assert_eq!(
            encode(&header(), &[0xAA; 17], &[0; TAG_LEN]).unwrap_err(),
            LabError::InvalidFraming
        );
        assert_eq!(
            encode(
                &header(),
                &vec![0xAA; MAX_PLAINTEXT_LEN + 2 * BLOCK_LEN],
                &[0; TAG_LEN]
            )
            .unwrap_err(),
            LabError::LimitExceeded
        );
    }

    #[test]
    fn wire_length_for_a_plaintext_matches_the_frozen_window() {
        assert_eq!(wire_len_for_plaintext(0), Some(MIN_WIRE_LEN));
        assert_eq!(wire_len_for_plaintext(1), Some(MIN_WIRE_LEN));
        assert_eq!(
            wire_len_for_plaintext(BLOCK_LEN),
            Some(MIN_WIRE_LEN + BLOCK_LEN)
        );
        assert_eq!(
            wire_len_for_plaintext(MAX_PLAINTEXT_LEN),
            Some(MAX_WIRE_LEN)
        );
        assert_eq!(wire_len_for_plaintext(MAX_PLAINTEXT_LEN + 1), None);
        // Every accepted plaintext frames inside the window.
        for plaintext in [0usize, 1, 15, 16, 17, 4096, 65535, 65536] {
            let len = wire_len_for_plaintext(plaintext).unwrap();
            assert!(
                (MIN_WIRE_LEN..=MAX_WIRE_LEN).contains(&len),
                "plaintext {plaintext} frames to {len}, outside the window"
            );
        }
    }

    #[test]
    fn the_plaintext_limit_is_rechecked_after_unpadding() {
        assert!(recheck_plaintext_limit(0).is_ok());
        assert!(recheck_plaintext_limit(MAX_PLAINTEXT_LEN).is_ok());
        assert_eq!(
            recheck_plaintext_limit(MAX_PLAINTEXT_LEN + 1).unwrap_err(),
            LabError::LimitExceeded
        );
    }

    /// A deterministic xorshift, so a widened content sample is reproducible
    /// without a dependency and without a random seed that makes a failure
    /// unrepeatable.
    fn xorshift(state: &mut u64) -> u8 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        u8::try_from(*state & 0xFF).unwrap_or(0)
    }

    /// Fill patterns the content-independence sample covers.
    ///
    /// DISC-A2: the previous version of this sample had
    /// four patterns and the test was named
    /// `structural_decoding_is_decidable_from_length_alone` — a universal
    /// claim from a four-point sample. A content-dependent check that fired
    /// on a pattern none of the four produced survived it; hers did so at
    /// length 176. The sample is wider now and the claim is bounded to it.
    /// A named fill pattern: a label and a byte-per-position function.
    type FillPattern = (String, Box<dyn Fn(usize) -> u8>);

    fn fill_patterns() -> Vec<FillPattern> {
        let mut v: Vec<FillPattern> = vec![
            ("all zero".into(), Box::new(|_| 0x00)),
            ("all ones".into(), Box::new(|_| 0xFF)),
            (
                "alternating aa/55".into(),
                Box::new(|i| if i % 2 == 0 { 0xAA } else { 0x55 }),
            ),
            (
                "affine over position".into(),
                Box::new(|i| {
                    u8::try_from(i % 256)
                        .unwrap_or(0)
                        .wrapping_mul(31)
                        .wrapping_add(7)
                }),
            ),
            (
                "position mod 256".into(),
                Box::new(|i| u8::try_from(i % 256).unwrap_or(0)),
            ),
            (
                "descending".into(),
                Box::new(|i| 0xFFu8.wrapping_sub(u8::try_from(i % 256).unwrap_or(0))),
            ),
        ];
        // Every single-byte fill. A content check comparing against a
        // constant is caught here whatever constant it picks.
        for b in 0..=255u8 {
            v.push((format!("constant {b:#04x}"), Box::new(move |_| b)));
        }
        // Eight reproducible pseudo-random fills, which cover patterns no
        // hand-written rule happens to produce.
        for seed in 1..=8u64 {
            v.push((
                format!("xorshift seed {seed}"),
                Box::new(move |i| {
                    let mut st = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (i as u64);
                    xorshift(&mut st);
                    xorshift(&mut st)
                }),
            ));
        }
        v
    }

    #[test]
    fn no_sampled_content_difference_changes_the_structural_classification() {
        // The obligation created by the 2026-10-17 disclosure ruling: keeping
        // `InvalidFraming` distinct from `AuthenticationFailed` is justified
        // only while it reveals nothing beyond the frame's length, which is
        // already public.
        //
        // BOUNDED CLAIM, and the bound is the point (DISC-A2). What this
        // establishes: over the patterns in `fill_patterns` and the lengths
        // swept below, two inputs of the same length are classified
        // identically. What it does NOT establish: that no content anywhere
        // changes the classification. That is a universal statement and a
        // finite sample cannot make it —
        // `the_sample_cannot_catch_every_content_dependence` exhibits a
        // mutant this very sample misses, so the limit is demonstrated rather
        // than asserted away.
        //
        // The structural argument, which is what actually carries the
        // property: `decode` branches on `bytes.len()` and on nothing else,
        // and `Header::decode` of exactly 48 bytes is a field split with no
        // comparison. That argument is reviewable by reading `decode`; this
        // test is the regression guard on it.
        let patterns = fill_patterns();
        assert!(
            patterns.len() >= 270,
            "the content sample shrank to {} patterns; the bounded claim is \
             only as wide as this list",
            patterns.len()
        );

        // Model the classification as a pure function of length, stated
        // independently of `decode` so the test cannot agree with a wrong
        // implementation by construction.
        let expected_for = |len: usize| -> Option<LabError> {
            if !(MIN_WIRE_LEN..=MAX_WIRE_LEN).contains(&len) {
                return Some(LabError::LimitExceeded);
            }
            let ct = len - HEADER_LEN - TAG_LEN;
            if ct == 0 || ct % BLOCK_LEN != 0 {
                return Some(LabError::InvalidFraming);
            }
            None
        };

        for len in 0..=(MIN_WIRE_LEN + 4 * BLOCK_LEN) {
            let model = expected_for(len);
            for (name, fill) in &patterns {
                let bytes: Vec<u8> = (0..len).map(&**fill).collect();
                assert_eq!(
                    decode(&bytes).err(),
                    model,
                    "length {len} with pattern {name:?} classified as \
                     something other than the length-only model predicts"
                );
            }
        }
    }

    #[test]
    fn the_sample_cannot_catch_every_content_dependence() {
        // DEMONSTRATES A LIMIT, which is what DISC-A2 asked for: "do not
        // claim universal content independence" and "demonstrate mutant
        // coverage limits".
        //
        // Here is a content-dependent rule the sample above would not catch.
        // It fires only when the frame's 48-byte header is a specific
        // 48-byte string that no pattern in `fill_patterns` produces — the
        // single-byte fills are constant, the positional ones are
        // deterministic functions of the index, and the xorshift fills are
        // fixed. A real `decode` carrying this rule would pass the sample and
        // still be an oracle.
        let needle: Vec<u8> = (0..HEADER_LEN)
            .map(|i| u8::try_from((i * 7 + 3) % 251).unwrap_or(0) ^ 0x5A)
            .collect();
        let leaky = |bytes: &[u8]| -> Option<LabError> {
            if bytes.len() >= HEADER_LEN && bytes[..HEADER_LEN] == needle[..] {
                return Some(LabError::InvalidFraming);
            }
            None
        };

        // No sampled pattern reaches the rule, at any swept length.
        let patterns = fill_patterns();
        let mut triggered = 0usize;
        for len in 0..=(MIN_WIRE_LEN + 4 * BLOCK_LEN) {
            for (_, fill) in &patterns {
                let bytes: Vec<u8> = (0..len).map(&**fill).collect();
                if leaky(&bytes).is_some() {
                    triggered += 1;
                }
            }
        }
        assert_eq!(
            triggered, 0,
            "the sample now reaches this mutant, which is good news: widen \
             the demonstration to a rule it still misses, or state that the \
             sample has become exhaustive over the relevant space and why"
        );

        // And the rule really is reachable — by an input the sample does not
        // contain. So the gap is in the sample, not in the mutant.
        let mut reaching = needle.clone();
        reaching.resize(MIN_WIRE_LEN, 0);
        assert!(
            leaky(&reaching).is_some(),
            "the demonstration mutant is unreachable, so it demonstrates \
             nothing"
        );

        // The real `decode` does not have this behaviour, which is the
        // structural argument restated: it never compares header contents.
        assert_eq!(
            decode(&reaching).err(),
            None,
            "the real decoder is content-dependent on the header"
        );
    }

    #[test]
    fn decoding_never_returns_a_class_that_must_collapse() {
        // Nothing in this module authenticates anything, so nothing here may
        // produce a class that would have to be collapsed. Classified in the
        // framing context explicitly (DISC-A1): the same class can be
        // PublicOnly here and MustCollapse after authentication, so the
        // context has to be named.
        use crate::error::{Context, Disclosure};

        let template = frame_of(MAX_PLAINTEXT_LEN + BLOCK_LEN);
        let mut seen = Vec::new();
        for len in 0..=(MIN_WIRE_LEN + 4 * BLOCK_LEN) {
            if let Err(class) = decode(&template[..len]) {
                assert_eq!(
                    class.disclosure_in(Context::Framing),
                    Disclosure::PublicOnly,
                    "length {len} produced {class:?}, which is not a public \
                     fact in the framing context"
                );
                if !seen.contains(&class) {
                    seen.push(class);
                }
            }
        }
        seen.sort_unstable_by_key(|c| format!("{c:?}"));
        assert_eq!(
            seen,
            vec![LabError::InvalidFraming, LabError::LimitExceeded],
            "the classes a framing failure can report changed; each must stay \
             decidable from the frame's length"
        );
    }

    #[test]
    fn a_header_error_is_unreachable_from_decode_given_the_size_window() {
        // Documented rather than removed: `decode` hands `Header::decode`
        // exactly HEADER_LEN bytes, because the size window already
        // guarantees the frame is long enough, so the `?` on that call cannot
        // fire. The check stays as defence in depth; this test records that
        // it is currently unreachable so a future reader does not mistake its
        // absence from the error set above for a gap.
        let template = frame_of(MAX_PLAINTEXT_LEN + BLOCK_LEN);
        for len in 0..=(MIN_WIRE_LEN + 4 * BLOCK_LEN) {
            assert_ne!(
                decode(&template[..len]).err(),
                Some(LabError::InvalidHeader),
                "length {len} reached the header decoder with a wrong width"
            );
        }
    }

    #[test]
    fn a_header_that_is_in_window_but_malformed_still_fails_as_a_header() {
        // Frame the right size, but hand decode a buffer whose header slice
        // cannot be a header: impossible by length here, so assert the
        // ordering instead — framing is checked before the header is parsed.
        let mut bytes = frame_of(BLOCK_LEN);
        bytes.truncate(bytes.len() - 1);
        assert_eq!(
            decode(&bytes).unwrap_err(),
            LabError::LimitExceeded,
            "the size window is checked before anything is parsed"
        );
    }
}
