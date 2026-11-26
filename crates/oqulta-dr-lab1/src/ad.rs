//! The associated-data construction.
//!
//! Doc 23: *"AD: u32BE length of caller AD || caller AD || header; caller AD
//! maximum 4096 bytes"*.
//!
//! The length prefix is what makes the binding unambiguous: without it, a
//! caller AD ending in bytes that look like a header, or a shorter AD plus a
//! longer header, could produce the same authenticated string. With it, the
//! split is determined by the bytes themselves.

use crate::error::{LabError, LabResult};
use crate::header::Header;
use crate::profile::{AD_LENGTH_PREFIX_LEN, HEADER_LEN, MAX_CALLER_AD_LEN};

/// Encoded length of the associated data for a caller AD of `caller_ad_len`.
///
/// `None` if the caller AD exceeds [`MAX_CALLER_AD_LEN`].
#[must_use]
pub fn encoded_len(caller_ad_len: usize) -> Option<usize> {
    if caller_ad_len > MAX_CALLER_AD_LEN {
        return None;
    }
    Some(AD_LENGTH_PREFIX_LEN + caller_ad_len + HEADER_LEN)
}

/// Build `u32BE len(caller_ad) || caller_ad || header`.
///
/// A caller AD longer than [`MAX_CALLER_AD_LEN`] is [`LabError::LimitExceeded`].
/// Exactly [`MAX_CALLER_AD_LEN`] is accepted, and an empty caller AD is too.
pub fn associated_data(caller_ad: &[u8], header: &Header) -> LabResult<Vec<u8>> {
    if caller_ad.len() > MAX_CALLER_AD_LEN {
        return Err(LabError::LimitExceeded);
    }
    // Infallible given the check above, but expressed as a conversion rather
    // than a cast so a future cap change cannot truncate silently.
    let prefix = u32::try_from(caller_ad.len()).map_err(|_| LabError::LimitExceeded)?;

    let mut out = Vec::with_capacity(AD_LENGTH_PREFIX_LEN + caller_ad.len() + HEADER_LEN);
    out.extend_from_slice(&prefix.to_be_bytes());
    out.extend_from_slice(caller_ad);
    out.extend_from_slice(&header.encode());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> Header {
        Header::new([0x11; 32], 3, 4)
    }

    #[test]
    fn layout_is_prefix_then_caller_ad_then_header() {
        let caller = b"caller-chosen";
        let ad = associated_data(caller, &header()).unwrap();
        let declared = u32::try_from(caller.len()).expect("fits");
        assert_eq!(&ad[..4], &declared.to_be_bytes());
        assert_eq!(&ad[4..4 + caller.len()], caller);
        assert_eq!(&ad[4 + caller.len()..], &header().encode());
        assert_eq!(ad.len(), 4 + caller.len() + HEADER_LEN);
        assert_eq!(encoded_len(caller.len()), Some(ad.len()));
    }

    #[test]
    fn the_length_prefix_is_big_endian() {
        let ad = associated_data(&[0u8; 258], &header()).unwrap();
        assert_eq!(&ad[..4], &[0x00, 0x00, 0x01, 0x02]);
    }

    #[test]
    fn an_empty_caller_ad_is_allowed() {
        let ad = associated_data(&[], &header()).unwrap();
        assert_eq!(&ad[..4], &[0, 0, 0, 0]);
        assert_eq!(ad.len(), 4 + HEADER_LEN);
    }

    #[test]
    fn the_cap_is_accepted_at_the_boundary_and_refused_one_byte_over() {
        // At-boundary ACCEPTANCE, not just the refusal above it: a ceiling
        // that is off by one in the refusing direction passes a test suite
        // that only ever checks LIMIT + 1.
        let at = vec![0xAA; MAX_CALLER_AD_LEN];
        let ad = associated_data(&at, &header()).expect("4096 bytes must be accepted");
        assert_eq!(ad.len(), 4 + MAX_CALLER_AD_LEN + HEADER_LEN);
        assert_eq!(&ad[..4], &[0x00, 0x00, 0x10, 0x00]);
        assert_eq!(encoded_len(MAX_CALLER_AD_LEN), Some(ad.len()));

        let over = vec![0xAA; MAX_CALLER_AD_LEN + 1];
        assert_eq!(
            associated_data(&over, &header()).unwrap_err(),
            LabError::LimitExceeded
        );
        assert_eq!(encoded_len(MAX_CALLER_AD_LEN + 1), None);
    }

    #[test]
    fn every_length_up_to_the_cap_is_accepted_and_self_describing() {
        for len in [0usize, 1, 2, 255, 256, 257, 4094, 4095, 4096] {
            let ad = associated_data(&vec![0x5A; len], &header()).unwrap();
            let declared = u32::from_be_bytes(ad[..4].try_into().unwrap()) as usize;
            assert_eq!(declared, len, "declared length disagrees at {len}");
            assert_eq!(ad.len(), 4 + len + HEADER_LEN, "total length at {len}");
        }
    }

    #[test]
    fn the_prefix_makes_the_split_unambiguous() {
        // Two different (caller AD, header) pairs whose concatenations would
        // collide without a length prefix must produce different AD.
        let h = Header::new([0x00; 32], 0, 0);
        let encoded = h.encode();

        // Caller AD that itself ends in a full header's worth of bytes.
        let mut sneaky = b"prefix".to_vec();
        sneaky.extend_from_slice(&encoded);

        let a = associated_data(&sneaky, &h).unwrap();
        let b = associated_data(b"prefix", &h).unwrap();
        assert_ne!(a, b);
        // The declared lengths differ, which is exactly what disambiguates.
        assert_ne!(&a[..4], &b[..4]);
    }

    #[test]
    fn the_header_is_bound_byte_for_byte() {
        let caller = b"same";
        let a = associated_data(caller, &Header::new([0x01; 32], 1, 1)).unwrap();
        let b = associated_data(caller, &Header::new([0x01; 32], 1, 2)).unwrap();
        assert_ne!(a, b, "a different n produced the same associated data");
    }
}
