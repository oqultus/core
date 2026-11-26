//! OCEX revision 1 structural framing (`oQulta` Core `EXperimental`).
//!
//! A deterministic, strict parser and serialiser for the outer lab frame
//! specified in the project's design records (design record 04, "Outer framing:
//! OCEX revision 1") and frozen in `vectors/contract-v1.json`. This module is
//! **separately named** from the scaffold's own [`crate::wire`] header
//! (`0xE0 || suite`): the two are distinct, non-interoperable encodings and
//! nothing here auto-detects between them.
//!
//! What the parser gives back is **untrusted bytes**. It establishes that a
//! buffer has the shape of a frame and nothing else: no authentication, no
//! sender, no suite semantics, no MLS processing. Every security property
//! comes from the MLS layer binding the first 32 header bytes as
//! authenticated data and checking that the inner group, epoch, suite and
//! content type agree; that layer does not exist in this crate yet.
//!
//! ```text
//! off  size  field
//!   0     4  magic            ASCII "OCEX"
//!   4     1  revision         1
//!   5     1  kind             1 application · 2 handshake · 3 welcome
//!   6     2  suite            u16 BE, lab set {0x0001, 0x0003}
//!   8    16  conversation_id  opaque
//!  24     8  epoch            u64 BE, routing hint, never authoritative
//!  32     4  payload_len      u32 BE, 1 ..= 1 048 576
//!  36   len  payload          exactly len bytes, nothing after
//! ```
//!
//! Checks run in that order, all before any allocation or slice formation:
//! length ≥ 36, magic, revision, kind, suite, payload length range, exact
//! total length (truncation and trailing bytes both refused).

use alloc::vec::Vec;
use core::fmt;

use crate::error::{Error, Result};

/// ASCII magic.
pub const MAGIC: [u8; 4] = *b"OCEX";
/// The only frame revision this module implements.
pub const REVISION: u8 = 1;
/// Fixed header length in bytes.
pub const HEADER_LEN: usize = 36;
/// Length of the prefix the MLS layer binds as authenticated data.
pub const AUTHENTICATED_PREFIX_LEN: usize = 32;
/// Minimum payload length.
pub const MIN_PAYLOAD_LEN: usize = 1;
/// Maximum payload length (1 MiB).
pub const MAX_PAYLOAD_LEN: usize = 1 << 20;

/// Lab cipher suites admitted structurally. Membership here is a parsing
/// rule from the specification, not an endorsement of either suite.
pub const LAB_SUITES: [u16; 2] = [0x0001, 0x0003];

/// Frame kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Kind {
    /// MLS private application message.
    Application = 1,
    /// MLS handshake (proposal / commit).
    Handshake = 2,
    /// MLS Welcome. Carries no application authenticated data; its header is
    /// an untrusted dispatch hint only.
    Welcome = 3,
}

impl Kind {
    /// Decode a kind byte, refusing anything not listed.
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            1 => Ok(Self::Application),
            2 => Ok(Self::Handshake),
            3 => Ok(Self::Welcome),
            _ => Err(Error::InvalidInput),
        }
    }

    /// Encoded byte.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self as u8
    }
}

/// A structurally valid OCEX-1 frame borrowing its payload.
///
/// `Debug` prints header metadata (kind, suite, the first four conversation-id
/// bytes, epoch) and the payload *length*; it never prints payload bytes.
/// Header metadata is routing information, not secret, but it is still
/// metadata: do not describe such logs as metadata-free.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    /// Frame kind.
    pub kind: Kind,
    /// Cipher suite identifier, carried, not interpreted.
    pub suite: u16,
    /// Opaque conversation identifier (MLS group id).
    pub conversation_id: [u8; 16],
    /// Epoch routing hint. Never authoritative.
    pub epoch: u64,
    /// Untrusted payload bytes: an MLS serialisation the parser has not
    /// validated in any way.
    pub payload: &'a [u8],
}

impl<'a> Frame<'a> {
    /// Parse a frame. Fails closed in the documented order; the error class
    /// identifies which rule failed without echoing any input:
    ///
    /// * [`Error::Malformed`]: shorter than the header, bad magic, truncated
    ///   payload, trailing bytes, or declared payload length 0.
    /// * [`Error::UnsupportedProtocolVersion`]: frame revision other than 1.
    /// * [`Error::InvalidInput`]: unknown kind or suite outside the lab set.
    /// * [`Error::LimitExceeded`]: declared payload length above 1 MiB.
    pub fn decode(bytes: &'a [u8]) -> Result<Self> {
        let (header, rest) = bytes.split_at_checked(HEADER_LEN).ok_or(Error::Malformed)?;
        if header[0..4] != MAGIC {
            return Err(Error::Malformed);
        }
        if header[4] != REVISION {
            return Err(Error::UnsupportedProtocolVersion(header[4]));
        }
        let kind = Kind::from_byte(header[5])?;
        let suite = u16::from_be_bytes([header[6], header[7]]);
        if !LAB_SUITES.contains(&suite) {
            return Err(Error::InvalidInput);
        }
        let mut conversation_id = [0u8; 16];
        conversation_id.copy_from_slice(&header[8..24]);
        let mut epoch_bytes = [0u8; 8];
        epoch_bytes.copy_from_slice(&header[24..32]);
        let epoch = u64::from_be_bytes(epoch_bytes);
        let declared = u32::from_be_bytes([header[32], header[33], header[34], header[35]]);
        let declared = usize::try_from(declared).map_err(|_| Error::LimitExceeded)?;
        if declared > MAX_PAYLOAD_LEN {
            return Err(Error::LimitExceeded);
        }
        if declared < MIN_PAYLOAD_LEN {
            return Err(Error::Malformed);
        }
        if rest.len() != declared {
            return Err(Error::Malformed);
        }
        Ok(Self {
            kind,
            suite,
            conversation_id,
            epoch,
            payload: rest,
        })
    }

    /// Serialise. Refuses a suite outside the lab set or a payload outside
    /// `1 ..= 1 MiB`, so every encoded frame decodes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if !LAB_SUITES.contains(&self.suite) {
            return Err(Error::InvalidInput);
        }
        if self.payload.len() > MAX_PAYLOAD_LEN {
            return Err(Error::LimitExceeded);
        }
        if self.payload.len() < MIN_PAYLOAD_LEN {
            return Err(Error::Malformed);
        }
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        out.extend_from_slice(&self.header_prefix());
        // Checked above: payload.len() <= 1 MiB fits u32.
        let len = u32::try_from(self.payload.len()).map_err(|_| Error::LimitExceeded)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(self.payload);
        Ok(out)
    }

    /// The first 32 header bytes: magic, revision, kind, suite, conversation
    /// id and epoch. This is what the MLS layer binds as authenticated data
    /// for application and handshake frames. Returning it is not
    /// authentication; it is the input to it.
    #[must_use]
    pub fn authenticated_prefix(&self) -> [u8; AUTHENTICATED_PREFIX_LEN] {
        self.header_prefix()
    }

    /// Alias of [`Self::authenticated_prefix`] under the MLS field name the
    /// specification uses (`authenticated_data`). Same caveat: this is the
    /// input to authentication, not evidence of it.
    #[must_use]
    pub fn authenticated_data(&self) -> [u8; AUTHENTICATED_PREFIX_LEN] {
        self.header_prefix()
    }

    fn header_prefix(&self) -> [u8; AUTHENTICATED_PREFIX_LEN] {
        let mut h = [0u8; AUTHENTICATED_PREFIX_LEN];
        h[0..4].copy_from_slice(&MAGIC);
        h[4] = REVISION;
        h[5] = self.kind.to_byte();
        h[6..8].copy_from_slice(&self.suite.to_be_bytes());
        h[8..24].copy_from_slice(&self.conversation_id);
        h[24..32].copy_from_slice(&self.epoch.to_be_bytes());
        h
    }
}

impl fmt::Debug for Frame<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Frame {{ kind: {:?}, suite: {:#06x}, conversation_id: {:02x}{:02x}{:02x}{:02x}…, epoch: {}, payload: [{} bytes] }}",
            self.kind,
            self.suite,
            self.conversation_id[0],
            self.conversation_id[1],
            self.conversation_id[2],
            self.conversation_id[3],
            self.epoch,
            self.payload.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    fn frame(payload: &[u8]) -> Frame<'_> {
        Frame {
            kind: Kind::Application,
            suite: 0x0001,
            conversation_id: [0xAB; 16],
            epoch: 7,
            payload,
        }
    }

    #[test]
    fn round_trip() {
        let f = frame(b"\x00");
        let enc = f.encode().unwrap();
        assert_eq!(enc.len(), HEADER_LEN + 1);
        assert_eq!(Frame::decode(&enc).unwrap(), f);
        assert_eq!(&enc[..32], &f.authenticated_prefix());
        assert_eq!(f.authenticated_data(), f.authenticated_prefix());
    }

    #[test]
    fn kind_bytes() {
        for k in [Kind::Application, Kind::Handshake, Kind::Welcome] {
            assert_eq!(Kind::from_byte(k.to_byte()).unwrap(), k);
        }
        for b in [0u8, 4, 0xFF] {
            assert_eq!(Kind::from_byte(b).unwrap_err(), Error::InvalidInput);
        }
    }

    #[test]
    fn revision_sweep_accepts_only_one() {
        let mut enc = frame(b"\x00").encode().unwrap();
        for b in 0..=255u8 {
            enc[4] = b;
            let r = Frame::decode(&enc);
            if b == REVISION {
                assert!(r.is_ok());
            } else {
                assert_eq!(r.unwrap_err(), Error::UnsupportedProtocolVersion(b));
            }
        }
    }

    #[test]
    fn kind_sweep_accepts_exactly_three() {
        let mut enc = frame(b"\x00").encode().unwrap();
        let accepted: Vec<u8> = (0..=255u8)
            .filter(|b| {
                enc[5] = *b;
                Frame::decode(&enc).is_ok()
            })
            .collect();
        assert_eq!(accepted, vec![1, 2, 3]);
    }

    #[test]
    fn suite_sweep_accepts_exactly_the_lab_set() {
        let mut enc = frame(b"\x00").encode().unwrap();
        let mut accepted = Vec::new();
        for s in 0..=u16::MAX {
            enc[6..8].copy_from_slice(&s.to_be_bytes());
            if Frame::decode(&enc).is_ok() {
                accepted.push(s);
            }
        }
        assert_eq!(accepted, LAB_SUITES.to_vec());
    }

    #[test]
    fn payload_length_boundaries() {
        for len in [MAX_PAYLOAD_LEN - 1, MAX_PAYLOAD_LEN] {
            let payload = vec![0x5Au8; len];
            let enc = frame(&payload).encode().unwrap();
            assert_eq!(Frame::decode(&enc).unwrap().payload.len(), len);
        }
        let payload = vec![0u8; MAX_PAYLOAD_LEN + 1];
        assert_eq!(frame(&payload).encode().unwrap_err(), Error::LimitExceeded);
        // Declared length over the cap is refused before the body is examined.
        let mut enc = frame(b"\x00").encode().unwrap();
        enc[32..36].copy_from_slice(&(u32::try_from(MAX_PAYLOAD_LEN).unwrap() + 1).to_be_bytes());
        assert_eq!(Frame::decode(&enc).unwrap_err(), Error::LimitExceeded);
        enc[32..36].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(Frame::decode(&enc).unwrap_err(), Error::LimitExceeded);
        // Zero is malformed, not a limit.
        enc[32..36].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(Frame::decode(&enc).unwrap_err(), Error::Malformed);
        assert_eq!(frame(b"").encode().unwrap_err(), Error::Malformed);
    }

    #[test]
    fn every_truncation_and_any_trailing_byte_is_malformed() {
        let enc = frame(b"\x01\x02\x03").encode().unwrap();
        for n in 0..enc.len() {
            assert_eq!(
                Frame::decode(&enc[..n]).unwrap_err(),
                Error::Malformed,
                "len {n}"
            );
        }
        let mut trailing = enc.clone();
        trailing.push(0);
        assert_eq!(Frame::decode(&trailing).unwrap_err(), Error::Malformed);
    }

    #[test]
    fn bad_magic_is_malformed_before_anything_else() {
        let mut enc = frame(b"\x00").encode().unwrap();
        enc[0] = 0;
        enc[4] = 9; // would be UnsupportedProtocolVersion if magic were checked later
        assert_eq!(Frame::decode(&enc).unwrap_err(), Error::Malformed);
    }

    #[test]
    fn encode_refuses_non_lab_suite() {
        let f = Frame {
            suite: 0x0002,
            ..frame(b"\x00")
        };
        assert_eq!(f.encode().unwrap_err(), Error::InvalidInput);
    }

    #[test]
    fn debug_shows_lengths_not_payload() {
        let f = frame(b"PUBLIC-TEST-PAYLOAD");
        let s = format!("{f:?}");
        assert!(s.contains("payload: [19 bytes]"), "{s}");
        assert!(!s.contains("PUBLIC"), "{s}");
    }
}
