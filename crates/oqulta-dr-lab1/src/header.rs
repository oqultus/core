//! The frozen 48-byte header: `dh[32] || pn:u64BE || n:u64BE`.
//!
//! Doc 23: *"exactly 48 bytes; reject trailing or noncanonical structure"*,
//! and then the clarification that matters — *"Header canonicality here means
//! field widths/order only."*
//!
//! So this module rejects a wrong length and nothing else. In particular it
//! does **not** normalise the DH bytes, because doc 23 forbids that: *"Apply
//! RFC 7748 decoding without silently normalizing received public-key bytes:
//! authenticate and use the original bytes consistently for header and
//! skipped-key lookup."* Two curve encodings that denote the same point are
//! therefore two different headers here, and two different skipped-key lookup
//! keys. That is deliberate: the bytes are what was authenticated.

use core::fmt;

use crate::error::{LabError, LabResult};
use crate::profile::{HEADER_COUNTER_LEN, HEADER_DH_LEN, HEADER_LEN};

/// A decoded DR-LAB1 header. All three fields are public values.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Header {
    /// The sender's ratchet public key, **exactly as received**. Never
    /// normalised; see the module documentation.
    pub dh: [u8; HEADER_DH_LEN],
    /// Number of messages in the previous sending chain (`PN`).
    pub pn: u64,
    /// Index of this message in the current sending chain (`N`).
    pub n: u64,
}

impl Header {
    /// Encoded length, always [`HEADER_LEN`].
    pub const LEN: usize = HEADER_LEN;

    /// Build a header from its fields.
    #[must_use]
    pub const fn new(dh: [u8; HEADER_DH_LEN], pn: u64, n: u64) -> Self {
        Self { dh, pn, n }
    }

    /// Encode as `dh || pn_be || n_be`. Infallible: the shape is fixed.
    #[must_use]
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[..HEADER_DH_LEN].copy_from_slice(&self.dh);
        let pn_at = HEADER_DH_LEN;
        let n_at = pn_at + HEADER_COUNTER_LEN;
        out[pn_at..n_at].copy_from_slice(&self.pn.to_be_bytes());
        out[n_at..].copy_from_slice(&self.n.to_be_bytes());
        out
    }

    /// Decode exactly [`HEADER_LEN`] bytes.
    ///
    /// Any other length is [`LabError::InvalidHeader`] — a short buffer and a
    /// buffer with trailing bytes are the same refusal, because doc 23 asks
    /// for both and distinguishes neither.
    pub fn decode(bytes: &[u8]) -> LabResult<Self> {
        let fixed: &[u8; HEADER_LEN] = bytes.try_into().map_err(|_| LabError::InvalidHeader)?;
        // Every conversion below is statically the right width, so none of
        // these branches is reachable; they are written as conversions rather
        // than `expect` so this function has no panic path at all.
        let pn_at = HEADER_DH_LEN;
        let n_at = pn_at + HEADER_COUNTER_LEN;
        let dh: [u8; HEADER_DH_LEN] = fixed[..pn_at]
            .try_into()
            .map_err(|_| LabError::InvalidHeader)?;
        let pn_bytes: [u8; HEADER_COUNTER_LEN] = fixed[pn_at..n_at]
            .try_into()
            .map_err(|_| LabError::InvalidHeader)?;
        let n_bytes: [u8; HEADER_COUNTER_LEN] = fixed[n_at..]
            .try_into()
            .map_err(|_| LabError::InvalidHeader)?;
        Ok(Self {
            dh,
            pn: u64::from_be_bytes(pn_bytes),
            n: u64::from_be_bytes(n_bytes),
        })
    }

    /// The bytes that identify this sender's chain for skipped-key lookup.
    ///
    /// Returns the DH field verbatim. Never canonicalise this value: doc 23
    /// requires the original received bytes be used consistently, so a lookup
    /// must agree byte for byte with what was authenticated.
    #[must_use]
    pub const fn dh_lookup_key(&self) -> &[u8; HEADER_DH_LEN] {
        &self.dh
    }
}

impl fmt::Debug for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The DH key is public, but printing 32 bytes in full is noise; the
        // first four identify a chain in a test failure.
        write!(
            f,
            "Header {{ dh: {:02x}{:02x}{:02x}{:02x}…, pn: {}, n: {} }}",
            self.dh[0], self.dh[1], self.dh[2], self.dh[3], self.pn, self.n
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dh(seed: u8) -> [u8; HEADER_DH_LEN] {
        [seed; HEADER_DH_LEN]
    }

    #[test]
    fn round_trips_and_is_always_exactly_forty_eight_bytes() {
        for (pn, n) in [(0u64, 0u64), (1, 2), (u64::MAX, u64::MAX), (0, u64::MAX)] {
            let header = Header::new(dh(0x5A), pn, n);
            let encoded = header.encode();
            assert_eq!(encoded.len(), HEADER_LEN);
            assert_eq!(Header::decode(&encoded).unwrap(), header);
        }
    }

    #[test]
    fn field_order_and_endianness_are_as_frozen() {
        let header = Header::new(dh(0xAA), 0x0102_0304_0506_0708, 0x1112_1314_1516_1718);
        let encoded = header.encode();
        assert_eq!(&encoded[..32], &dh(0xAA)[..], "dh is the first 32 bytes");
        assert_eq!(
            &encoded[32..40],
            &[1, 2, 3, 4, 5, 6, 7, 8],
            "pn is big-endian and precedes n"
        );
        assert_eq!(
            &encoded[40..48],
            &[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18],
            "n is big-endian and last"
        );
    }

    #[test]
    fn every_length_but_forty_eight_is_refused() {
        let full = Header::new(dh(1), 7, 9).encode();
        for len in 0..=96usize {
            let mut candidate = full.to_vec();
            candidate.resize(len, 0xEE);
            let result = Header::decode(&candidate);
            if len == HEADER_LEN {
                assert!(result.is_ok(), "len {len} should decode");
            } else {
                assert_eq!(
                    result.unwrap_err(),
                    LabError::InvalidHeader,
                    "len {len} should be refused"
                );
            }
        }
    }

    #[test]
    fn a_trailing_byte_is_refused_rather_than_ignored() {
        let mut with_trailer = Header::new(dh(2), 1, 1).encode().to_vec();
        with_trailer.push(0x00);
        assert_eq!(
            Header::decode(&with_trailer).unwrap_err(),
            LabError::InvalidHeader
        );
    }

    #[test]
    fn equivalent_curve_encodings_stay_distinct_headers() {
        // Doc 23 forbids silently normalising received public-key bytes. The
        // X25519 high bit of the last byte is ignored by the curve, so these
        // two encodings denote the same point — and must remain two headers
        // and two distinct skipped-key lookup keys.
        let mut low = dh(0x03);
        low[31] &= 0x7f;
        let mut high = low;
        high[31] |= 0x80;
        assert_ne!(low, high);

        let a = Header::new(low, 4, 5);
        let b = Header::new(high, 4, 5);
        assert_ne!(a, b, "the two encodings were conflated");
        assert_ne!(
            a.dh_lookup_key(),
            b.dh_lookup_key(),
            "skipped-key lookup would conflate two authenticated byte strings"
        );
        // And each survives a round trip as itself.
        assert_eq!(Header::decode(&a.encode()).unwrap().dh, low);
        assert_eq!(Header::decode(&b.encode()).unwrap().dh, high);
    }

    #[test]
    fn decoding_preserves_every_dh_byte_pattern() {
        for pattern in [0x00u8, 0x01, 0x7f, 0x80, 0xff] {
            let header = Header::new([pattern; HEADER_DH_LEN], 0, 0);
            assert_eq!(Header::decode(&header.encode()).unwrap().dh, [pattern; 32]);
        }
    }

    #[test]
    fn debug_shows_a_dh_prefix_and_both_counters() {
        let rendered = format!("{:?}", Header::new(dh(0xAB), 11, 22));
        assert!(rendered.contains("abababab…"), "{rendered}");
        assert!(rendered.contains("pn: 11"), "{rendered}");
        assert!(rendered.contains("n: 22"), "{rendered}");
    }
}
