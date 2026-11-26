//! Wire-level identifiers.
//!
//! Only the identifiers that must be fixed before any other work can proceed
//! live here: the version byte and the opaque suite identifier. The full
//! envelope layout is owned by the wire specification (design record 04,
//! not published) and will be added as typed structures
//! once that document is ratified.
//!
//! ## Namespace
//!
//! The version byte here is **Secure Core's own experimental namespace**. It
//! has no relationship to the carrier format the deployed application uses
//! today (its JSON `v: 2` envelopes carry a different protocol entirely). No
//! value in this namespace is a deployed discriminator; the real one is
//! allocated by the migration decision record, not by this file. The values
//! `0x00` and `0x01` are never assigned, so a zeroed or off-by-one buffer can
//! never decode as a valid version.

use crate::error::{Error, Result};

/// Version byte, first byte of every Secure Core envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ProtocolVersion {
    /// The experimental, pre-ratification format this crate produces. Not a
    /// deployed carrier value.
    Experimental = 0xE0,
}

impl ProtocolVersion {
    /// The version this crate implements.
    pub const CURRENT: Self = Self::Experimental;

    /// Decode a version byte. Only [`Self::CURRENT`] is accepted; everything
    /// else is [`Error::UnsupportedProtocolVersion`].
    pub fn from_byte(b: u8) -> Result<Self> {
        if b == Self::CURRENT as u8 {
            Ok(Self::CURRENT)
        } else {
            Err(Error::UnsupportedProtocolVersion(b))
        }
    }

    /// Encoded byte.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self as u8
    }
}

/// Opaque cipher-suite identifier, two bytes big-endian after the version.
///
/// The crate assigns no meaning to any value yet: which suites exist, and
/// what each one means, is decided by the architecture decision record and
/// ratified there. Until then the identifier is carried, compared and
/// refused, never interpreted. [`crate::core::Core`] reports every suite as
/// [`Error::UnsupportedCapability`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SuiteId(u16);

impl SuiteId {
    /// Wrap a raw identifier.
    #[must_use]
    pub const fn new(id: u16) -> Self {
        Self(id)
    }

    /// Raw identifier.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        self.0
    }

    /// Big-endian encoding.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }
}

/// The fixed three-byte prefix of every Secure Core envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeHeader {
    /// Version byte.
    pub version: ProtocolVersion,
    /// Cipher suite in force for the session. Opaque; see [`SuiteId`].
    pub suite: SuiteId,
}

impl EnvelopeHeader {
    /// Encoded length in bytes.
    pub const LEN: usize = 3;

    /// Encode as `version || suite_be`.
    #[must_use]
    pub const fn encode(self) -> [u8; Self::LEN] {
        let s = self.suite.to_bytes();
        [self.version.to_byte(), s[0], s[1]]
    }

    /// Decode from the start of `bytes`, returning the header and the rest.
    ///
    /// Fails closed on a short buffer or an unsupported version. The suite is
    /// carried through untouched; whether it is usable is the caller's
    /// decision, taken against the ratified suite registry.
    pub fn decode(bytes: &[u8]) -> Result<(Self, &[u8])> {
        let (&[v, s0, s1], rest) = bytes
            .split_first_chunk::<{ Self::LEN }>()
            .ok_or(Error::Malformed)?;
        let version = ProtocolVersion::from_byte(v)?;
        let suite = SuiteId::new(u16::from_be_bytes([s0, s1]));
        Ok((Self { version, suite }, rest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V: u8 = ProtocolVersion::CURRENT.to_byte();

    #[test]
    fn header_round_trip() {
        let h = EnvelopeHeader {
            version: ProtocolVersion::CURRENT,
            suite: SuiteId::new(0x0003),
        };
        assert_eq!(h.encode(), [V, 0x00, 0x03]);
        let (dec, rest) = EnvelopeHeader::decode(&[V, 0x00, 0x03, 0xAA]).unwrap();
        assert_eq!(dec, h);
        assert_eq!(rest, &[0xAA]);
    }

    #[test]
    fn current_version_is_experimental_and_not_a_low_byte() {
        assert_eq!(V, 0xE0);
        assert_eq!(
            ProtocolVersion::from_byte(0x00).unwrap_err(),
            Error::UnsupportedProtocolVersion(0)
        );
        assert_eq!(
            ProtocolVersion::from_byte(0x01).unwrap_err(),
            Error::UnsupportedProtocolVersion(1)
        );
        assert_eq!(
            ProtocolVersion::from_byte(0x02).unwrap_err(),
            Error::UnsupportedProtocolVersion(2)
        );
    }

    #[test]
    fn unknown_version_is_refused() {
        for b in (0..=255u8).filter(|b| *b != V) {
            assert_eq!(
                ProtocolVersion::from_byte(b).unwrap_err(),
                Error::UnsupportedProtocolVersion(b)
            );
        }
    }

    #[test]
    fn suite_is_carried_opaquely() {
        for id in [0u16, 1, 2, 3, 0xFFFF] {
            let [hi, lo] = id.to_be_bytes();
            let (h, _) = EnvelopeHeader::decode(&[V, hi, lo]).unwrap();
            assert_eq!(h.suite.to_u16(), id);
        }
    }

    #[test]
    fn short_buffer_is_malformed() {
        assert_eq!(EnvelopeHeader::decode(&[]).unwrap_err(), Error::Malformed);
        assert_eq!(
            EnvelopeHeader::decode(&[V, 0x00]).unwrap_err(),
            Error::Malformed
        );
    }
}
