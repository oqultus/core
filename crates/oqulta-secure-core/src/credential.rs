//! SC-03 credential structures, draft 1: **structural parsing only**.
//!
//! Implements the exact byte layouts proposed in the project's design records
//! (design record 19, unpublished), reconciled in
//! an exact-schema re-review and the reviewer's structural-only freeze
//! (design record 20; not published): the
//! field tables, domains, preimages, commitment construction, rejection rules
//! and draft-1 fixtures are frozen for isolated parser interoperability only.
//! Only the committed bytes are implemented. Any change to the frozen format
//! needs a new reviewer commit, new fixtures and a new commit here.
//!
//! What this module does: bounds-check, parse and re-expose the fields of a
//! device certificate and a device roster, enforce every *structural* rule of
//! the draft (magic, revision, profile, usage, zero ids, orderings, intervals,
//! predecessor shape, counts), and compute the unsigned signing input and the
//! SHA-256 commitment as the draft defines them.
//!
//! What it does **not** do, by ruling: verify any signature, consult a clock,
//! touch storage, generate keys, or produce anything named "verified". The
//! types are `UnverifiedCertificate` and `UnverifiedRoster` and there is no
//! conversion out of them. A parsed credential is bytes in a known shape and
//! nothing more. The fixtures carry zeroed, **invalid** signatures on purpose.
//!
//! ```text
//! Certificate (177 bytes)                Roster (161 + 48·N bytes, 1 ≤ N ≤ 16)
//!   0   4  "OQDC"                          0   4  "OQDR"
//!   4   1  revision = 1                    4   1  revision = 1
//!   5   2  profile = 0x0001                5   2  profile = 0x0001
//!   7   2  usage   = 0x0001                7  32  account root public key
//!   9  32  account root public key        39   8  roster revision ≥ 1
//!  41  16  device id (not all zero)       47  32  previous roster commitment
//!  57  32  device public key              79   8  issued_at
//!  89   8  issuance roster revision ≥ 1   87   8  expires_at (> issued_at, ≤ 604 800 later)
//!  97   8  not_before                     95   2  entry count N
//! 105   8  not_after (> not_before,       97 48N  entries: device id[16] ‖ cert commitment[32],
//!            ≤ 2 592 000 later)                   strictly increasing by id, no zero id
//! 113  64  account-root signature      97+48N 64  account-root signature
//! ```

use alloc::vec::Vec;
use core::fmt;

use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// Certificate magic.
pub const CERT_MAGIC: [u8; 4] = *b"OQDC";
/// Roster magic.
pub const ROSTER_MAGIC: [u8; 4] = *b"OQDR";
/// The only encoding revision this module implements.
pub const REVISION: u8 = 1;
/// The only credential profile this module implements. Local to this format;
/// **not** an MLS suite id.
pub const PROFILE: u16 = 0x0001;
/// The only certificate usage this module implements (MLS leaf signing).
pub const USAGE_MLS_LEAF: u16 = 0x0001;
/// Exact encoded certificate length.
pub const CERT_LEN: usize = 177;
/// Length of the certificate's unsigned part.
pub const CERT_UNSIGNED_LEN: usize = 113;
/// Maximum certificate validity interval in seconds (30 days).
pub const CERT_MAX_INTERVAL: u64 = 2_592_000;
/// Roster fixed part before the entries.
pub const ROSTER_HEADER_LEN: usize = 97;
/// One roster entry: device id (16) ‖ certificate commitment (32).
pub const ROSTER_ENTRY_LEN: usize = 48;
/// Minimum and maximum roster entry counts.
pub const ROSTER_MIN_ENTRIES: usize = 1;
/// Maximum roster entry count.
pub const ROSTER_MAX_ENTRIES: usize = 16;
/// Maximum roster validity interval in seconds (7 days).
pub const ROSTER_MAX_INTERVAL: u64 = 604_800;
/// Ed25519 signature length.
pub const SIGNATURE_LEN: usize = 64;

const CERT_SIGN_DOMAIN: &[u8] = b"oQulta-SC03-cert-v1\0";
const CERT_HASH_DOMAIN: &[u8] = b"oQulta-SC03-cert-hash-v1\0";
const ROSTER_SIGN_DOMAIN: &[u8] = b"oQulta-SC03-roster-v1\0";
const ROSTER_HASH_DOMAIN: &[u8] = b"oQulta-SC03-roster-hash-v1\0";

/// Exact roster length for `n` entries, or `None` when `n` is outside
/// `1..=16`. Never overflows: the bound is checked before any arithmetic.
#[must_use]
pub const fn roster_len(n: usize) -> Option<usize> {
    if n < ROSTER_MIN_ENTRIES || n > ROSTER_MAX_ENTRIES {
        return None;
    }
    Some(ROSTER_HEADER_LEN + ROSTER_ENTRY_LEN * n + SIGNATURE_LEN)
}

fn be_u16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn be_u64(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(b);
    u64::from_be_bytes(a)
}

fn arr<const N: usize>(b: &[u8]) -> [u8; N] {
    let mut a = [0u8; N];
    a.copy_from_slice(b);
    a
}

/// `later > earlier` and `later - earlier <= max`, else `Malformed`.
fn check_interval(earlier: u64, later: u64, max: u64) -> Result<()> {
    if later <= earlier || later - earlier > max {
        return Err(Error::Malformed);
    }
    Ok(())
}

// ------------------------------------------------------------ certificate

/// A device certificate that has passed structural checks only.
///
/// Nothing about it is authenticated. `Debug` prints type, encoding
/// revision, profile, usage and length only; every other field (keys, id,
/// revisions, timestamps, signature) is redacted.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UnverifiedCertificate<'a> {
    bytes: &'a [u8],
}

impl<'a> UnverifiedCertificate<'a> {
    /// Parse exactly [`CERT_LEN`] bytes.
    ///
    /// Error classes, per the draft: `Malformed` for wrong length, magic,
    /// zero device id, zero issuance revision or an invalid validity
    /// interval; `UnsupportedProtocolVersion` for a foreign revision;
    /// `InvalidInput` for an unknown profile or usage.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() != CERT_LEN {
            return Err(Error::Malformed);
        }
        if bytes[0..4] != CERT_MAGIC {
            return Err(Error::Malformed);
        }
        if bytes[4] != REVISION {
            return Err(Error::UnsupportedProtocolVersion(bytes[4]));
        }
        if be_u16(&bytes[5..7]) != PROFILE || be_u16(&bytes[7..9]) != USAGE_MLS_LEAF {
            return Err(Error::InvalidInput);
        }
        if bytes[41..57].iter().all(|&b| b == 0) {
            return Err(Error::Malformed);
        }
        if be_u64(&bytes[89..97]) == 0 {
            return Err(Error::Malformed);
        }
        check_interval(
            be_u64(&bytes[97..105]),
            be_u64(&bytes[105..113]),
            CERT_MAX_INTERVAL,
        )?;
        Ok(Self { bytes })
    }

    /// Account root Ed25519 public key bytes (unverified).
    #[must_use]
    pub fn account_root_key(&self) -> [u8; 32] {
        arr(&self.bytes[9..41])
    }
    /// Device id (unverified).
    #[must_use]
    pub fn device_id(&self) -> [u8; 16] {
        arr(&self.bytes[41..57])
    }
    /// Device Ed25519 public key bytes (unverified).
    #[must_use]
    pub fn device_key(&self) -> [u8; 32] {
        arr(&self.bytes[57..89])
    }
    /// Roster revision at issuance (≥ 1).
    #[must_use]
    pub fn issuance_revision(&self) -> u64 {
        be_u64(&self.bytes[89..97])
    }
    /// `not_before`, Unix seconds.
    #[must_use]
    pub fn not_before(&self) -> u64 {
        be_u64(&self.bytes[97..105])
    }
    /// `not_after`, Unix seconds.
    #[must_use]
    pub fn not_after(&self) -> u64 {
        be_u64(&self.bytes[105..113])
    }
    /// The signature bytes as supplied. Not checked.
    #[must_use]
    pub fn unverified_signature(&self) -> [u8; SIGNATURE_LEN] {
        arr(&self.bytes[CERT_UNSIGNED_LEN..CERT_LEN])
    }
    /// The exact bytes a validator would verify the signature over:
    /// `"oQulta-SC03-cert-v1" ‖ 0x00 ‖ certificate[0..113]`.
    #[must_use]
    pub fn unverified_signing_input(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(CERT_SIGN_DOMAIN.len() + CERT_UNSIGNED_LEN);
        v.extend_from_slice(CERT_SIGN_DOMAIN);
        v.extend_from_slice(&self.bytes[..CERT_UNSIGNED_LEN]);
        v
    }
    /// `SHA-256("oQulta-SC03-cert-hash-v1" ‖ 0x00 ‖ certificate[0..177])`,
    /// over the supplied bytes including the (unchecked) signature.
    #[must_use]
    pub fn unverified_commitment(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(CERT_HASH_DOMAIN);
        h.update(self.bytes);
        h.finalize().into()
    }
    /// The exact bytes parsed.
    #[must_use]
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

impl fmt::Debug for UnverifiedCertificate<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "UnverifiedCertificate {{ revision: {}, profile: {:#06x}, usage: {:#06x}, len: {}, fields: [REDACTED] }}",
            self.bytes[4],
            be_u16(&self.bytes[5..7]),
            be_u16(&self.bytes[7..9]),
            self.bytes.len()
        )
    }
}

// ----------------------------------------------------------------- roster

/// One roster entry: a device id and the commitment of its certificate.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RosterEntry {
    /// Device id.
    pub device_id: [u8; 16],
    /// Certificate commitment the roster binds for that device.
    pub certificate_commitment: [u8; 32],
}

impl fmt::Debug for RosterEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RosterEntry { device_id: [REDACTED], certificate_commitment: [REDACTED] }")
    }
}

/// A device roster that has passed structural checks only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UnverifiedRoster<'a> {
    bytes: &'a [u8],
    count: usize,
}

impl<'a> UnverifiedRoster<'a> {
    /// Parse a roster of exactly `161 + 48·N` bytes, `1 ≤ N ≤ 16`.
    ///
    /// Check order: header length, magic, revision, profile, count (0 →
    /// `Malformed`, > 16 → `LimitExceeded`), exact total length, roster
    /// revision ≥ 1, predecessor rule (revision 1 ⇒ zero previous commitment,
    /// otherwise non-zero), validity interval, then entries: no zero id,
    /// strictly increasing ids (so no duplicates).
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() < ROSTER_HEADER_LEN {
            return Err(Error::Malformed);
        }
        if bytes[0..4] != ROSTER_MAGIC {
            return Err(Error::Malformed);
        }
        if bytes[4] != REVISION {
            return Err(Error::UnsupportedProtocolVersion(bytes[4]));
        }
        if be_u16(&bytes[5..7]) != PROFILE {
            return Err(Error::InvalidInput);
        }
        let count = usize::from(be_u16(&bytes[95..97]));
        if count < ROSTER_MIN_ENTRIES {
            return Err(Error::Malformed);
        }
        if count > ROSTER_MAX_ENTRIES {
            return Err(Error::LimitExceeded);
        }
        let Some(expected_len) = roster_len(count) else {
            return Err(Error::LimitExceeded);
        };
        if bytes.len() != expected_len {
            return Err(Error::Malformed);
        }
        let revision = be_u64(&bytes[39..47]);
        if revision == 0 {
            return Err(Error::Malformed);
        }
        let prev_is_zero = bytes[47..79].iter().all(|&b| b == 0);
        if (revision == 1) != prev_is_zero {
            return Err(Error::Malformed);
        }
        check_interval(
            be_u64(&bytes[79..87]),
            be_u64(&bytes[87..95]),
            ROSTER_MAX_INTERVAL,
        )?;
        let mut prev_id: Option<&[u8]> = None;
        for i in 0..count {
            let start = ROSTER_HEADER_LEN + i * ROSTER_ENTRY_LEN;
            let id = &bytes[start..start + 16];
            if id.iter().all(|&b| b == 0) {
                return Err(Error::Malformed);
            }
            if let Some(p) = prev_id {
                if id <= p {
                    return Err(Error::Malformed);
                }
            }
            prev_id = Some(id);
        }
        Ok(Self { bytes, count })
    }

    /// Account root Ed25519 public key bytes (unverified).
    #[must_use]
    pub fn account_root_key(&self) -> [u8; 32] {
        arr(&self.bytes[7..39])
    }
    /// Roster revision (≥ 1).
    #[must_use]
    pub fn revision(&self) -> u64 {
        be_u64(&self.bytes[39..47])
    }
    /// Commitment of the previous signed roster; all zero for revision 1.
    #[must_use]
    pub fn previous_commitment(&self) -> [u8; 32] {
        arr(&self.bytes[47..79])
    }
    /// `issued_at`, Unix seconds.
    #[must_use]
    pub fn issued_at(&self) -> u64 {
        be_u64(&self.bytes[79..87])
    }
    /// `expires_at`, Unix seconds.
    #[must_use]
    pub fn expires_at(&self) -> u64 {
        be_u64(&self.bytes[87..95])
    }
    /// Number of entries, `1..=16`.
    #[must_use]
    pub fn len(&self) -> usize {
        self.count
    }
    /// Always `false`: a parsed roster has at least one entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
    /// Entry `i`, or `None` past the end. Bounded by construction.
    #[must_use]
    pub fn entry(&self, i: usize) -> Option<RosterEntry> {
        if i >= self.count {
            return None;
        }
        let start = ROSTER_HEADER_LEN + i * ROSTER_ENTRY_LEN;
        Some(RosterEntry {
            device_id: arr(&self.bytes[start..start + 16]),
            certificate_commitment: arr(&self.bytes[start + 16..start + 48]),
        })
    }
    /// Iterate the entries in order.
    pub fn entries(&self) -> impl Iterator<Item = RosterEntry> + '_ {
        (0..self.count).filter_map(move |i| self.entry(i))
    }
    /// The signature bytes as supplied. Not checked.
    #[must_use]
    pub fn unverified_signature(&self) -> [u8; SIGNATURE_LEN] {
        let start = ROSTER_HEADER_LEN + ROSTER_ENTRY_LEN * self.count;
        arr(&self.bytes[start..start + SIGNATURE_LEN])
    }
    /// `"oQulta-SC03-roster-v1" ‖ 0x00 ‖ roster[0..97+48N]`.
    #[must_use]
    pub fn unverified_signing_input(&self) -> Vec<u8> {
        let unsigned = ROSTER_HEADER_LEN + ROSTER_ENTRY_LEN * self.count;
        let mut v = Vec::with_capacity(ROSTER_SIGN_DOMAIN.len() + unsigned);
        v.extend_from_slice(ROSTER_SIGN_DOMAIN);
        v.extend_from_slice(&self.bytes[..unsigned]);
        v
    }
    /// `SHA-256("oQulta-SC03-roster-hash-v1" ‖ 0x00 ‖ entire signed roster)`.
    #[must_use]
    pub fn unverified_commitment(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(ROSTER_HASH_DOMAIN);
        h.update(self.bytes);
        h.finalize().into()
    }
    /// The exact bytes parsed.
    #[must_use]
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

impl fmt::Debug for UnverifiedRoster<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "UnverifiedRoster {{ revision: {}, profile: {:#06x}, entries: {}, len: {}, fields: [REDACTED] }}",
            self.bytes[4],
            be_u16(&self.bytes[5..7]),
            self.count,
            self.bytes.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    fn cert() -> Vec<u8> {
        let mut b = vec![0u8; CERT_LEN];
        b[0..4].copy_from_slice(&CERT_MAGIC);
        b[4] = REVISION;
        b[5..7].copy_from_slice(&PROFILE.to_be_bytes());
        b[7..9].copy_from_slice(&USAGE_MLS_LEAF.to_be_bytes());
        b[9..41].fill(0x11);
        b[41..57].fill(0x22);
        b[57..89].fill(0x33);
        b[89..97].copy_from_slice(&1u64.to_be_bytes());
        b[97..105].copy_from_slice(&1_000u64.to_be_bytes());
        b[105..113].copy_from_slice(&2_000u64.to_be_bytes());
        b
    }

    fn roster(n: usize, revision: u64) -> Vec<u8> {
        let mut b = vec![0u8; ROSTER_HEADER_LEN + ROSTER_ENTRY_LEN * n + SIGNATURE_LEN];
        b[0..4].copy_from_slice(&ROSTER_MAGIC);
        b[4] = REVISION;
        b[5..7].copy_from_slice(&PROFILE.to_be_bytes());
        b[7..39].fill(0x11);
        b[39..47].copy_from_slice(&revision.to_be_bytes());
        if revision > 1 {
            b[47..79].fill(0x44);
        }
        b[79..87].copy_from_slice(&1_000u64.to_be_bytes());
        b[87..95].copy_from_slice(&2_000u64.to_be_bytes());
        b[95..97].copy_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
        for i in 0..n {
            let s = ROSTER_HEADER_LEN + i * ROSTER_ENTRY_LEN;
            b[s..s + 16].fill(u8::try_from(i + 1).unwrap());
            b[s + 16..s + 48].fill(0x55);
        }
        b
    }

    #[test]
    fn certificate_parses_and_exposes_fields() {
        let b = cert();
        let c = UnverifiedCertificate::parse(&b).unwrap();
        assert_eq!(c.account_root_key(), [0x11; 32]);
        assert_eq!(c.device_id(), [0x22; 16]);
        assert_eq!(c.device_key(), [0x33; 32]);
        assert_eq!(
            (c.issuance_revision(), c.not_before(), c.not_after()),
            (1, 1_000, 2_000)
        );
        assert_eq!(c.unverified_signature(), [0u8; 64]);
        let si = c.unverified_signing_input();
        assert_eq!(&si[..20], b"oQulta-SC03-cert-v1\0");
        assert_eq!(&si[20..], &b[..CERT_UNSIGNED_LEN]);
        assert_eq!(c.as_bytes(), &b[..]);
    }

    #[test]
    fn certificate_length_must_be_exact() {
        let b = cert();
        for n in 0..CERT_LEN {
            assert_eq!(
                UnverifiedCertificate::parse(&b[..n]).unwrap_err(),
                Error::Malformed,
                "len {n}"
            );
        }
        let mut t = b.clone();
        t.push(0);
        assert_eq!(
            UnverifiedCertificate::parse(&t).unwrap_err(),
            Error::Malformed
        );
    }

    #[test]
    fn certificate_field_sweeps() {
        let mut b = cert();
        for v in 0..=255u8 {
            b[4] = v;
            let r = UnverifiedCertificate::parse(&b);
            if v == REVISION {
                assert!(r.is_ok());
            } else {
                assert_eq!(r.unwrap_err(), Error::UnsupportedProtocolVersion(v));
            }
        }
        b[4] = REVISION;
        for p in [0u16, 2, 0xFFFF] {
            b[5..7].copy_from_slice(&p.to_be_bytes());
            assert_eq!(
                UnverifiedCertificate::parse(&b).unwrap_err(),
                Error::InvalidInput
            );
        }
        b[5..7].copy_from_slice(&PROFILE.to_be_bytes());
        for u in [0u16, 2, 0xFFFF] {
            b[7..9].copy_from_slice(&u.to_be_bytes());
            assert_eq!(
                UnverifiedCertificate::parse(&b).unwrap_err(),
                Error::InvalidInput
            );
        }
        b[7..9].copy_from_slice(&USAGE_MLS_LEAF.to_be_bytes());
        b[0] = b'X';
        assert_eq!(
            UnverifiedCertificate::parse(&b).unwrap_err(),
            Error::Malformed
        );
    }

    #[test]
    fn certificate_zero_id_zero_issuance_and_intervals() {
        let mut b = cert();
        b[41..57].fill(0);
        assert_eq!(
            UnverifiedCertificate::parse(&b).unwrap_err(),
            Error::Malformed
        );
        let mut b = cert();
        b[89..97].fill(0);
        assert_eq!(
            UnverifiedCertificate::parse(&b).unwrap_err(),
            Error::Malformed
        );
        // empty interval, reversed, overlong, exact max, u64 extremes
        let mut b = cert();
        b[105..113].copy_from_slice(&1_000u64.to_be_bytes());
        assert_eq!(
            UnverifiedCertificate::parse(&b).unwrap_err(),
            Error::Malformed
        );
        b[105..113].copy_from_slice(&999u64.to_be_bytes());
        assert_eq!(
            UnverifiedCertificate::parse(&b).unwrap_err(),
            Error::Malformed
        );
        b[105..113].copy_from_slice(&(1_000 + CERT_MAX_INTERVAL + 1).to_be_bytes());
        assert_eq!(
            UnverifiedCertificate::parse(&b).unwrap_err(),
            Error::Malformed
        );
        b[105..113].copy_from_slice(&(1_000 + CERT_MAX_INTERVAL).to_be_bytes());
        assert!(UnverifiedCertificate::parse(&b).is_ok());
        b[97..105].copy_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(
            UnverifiedCertificate::parse(&b).unwrap_err(),
            Error::Malformed
        );
        b[97..105].copy_from_slice(&0u64.to_be_bytes());
        b[105..113].copy_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(
            UnverifiedCertificate::parse(&b).unwrap_err(),
            Error::Malformed
        );
    }

    #[test]
    fn roster_parses_counts_and_entries() {
        for n in [1usize, 2, 16] {
            let b = roster(n, 1);
            let r = UnverifiedRoster::parse(&b).unwrap_or_else(|e| panic!("n={n}: {e}"));
            assert_eq!(r.len(), n);
            assert!(!r.is_empty());
            assert_eq!(r.entries().count(), n);
            assert_eq!(r.entry(0).unwrap().device_id, [1u8; 16]);
            assert!(r.entry(n).is_none());
            assert_eq!(r.revision(), 1);
            assert_eq!(r.previous_commitment(), [0u8; 32]);
            assert_eq!(r.unverified_signature(), [0u8; 64]);
            let si = r.unverified_signing_input();
            assert_eq!(&si[..22], b"oQulta-SC03-roster-v1\0");
            assert_eq!(si.len(), 22 + ROSTER_HEADER_LEN + ROSTER_ENTRY_LEN * n);
        }
    }

    #[test]
    fn roster_len_is_bounded_and_never_overflows() {
        assert_eq!(roster_len(0), None);
        assert_eq!(roster_len(1), Some(209));
        assert_eq!(roster_len(16), Some(929));
        assert_eq!(roster_len(17), None);
        assert_eq!(roster_len(usize::MAX), None);
        assert_eq!(roster_len(usize::MAX / ROSTER_ENTRY_LEN), None);
    }

    #[test]
    fn roster_count_zero_and_seventeen() {
        let mut b = roster(1, 1);
        b[95..97].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(UnverifiedRoster::parse(&b).unwrap_err(), Error::Malformed);
        b[95..97].copy_from_slice(&17u16.to_be_bytes());
        assert_eq!(
            UnverifiedRoster::parse(&b).unwrap_err(),
            Error::LimitExceeded
        );
        b[95..97].copy_from_slice(&0xFFFFu16.to_be_bytes());
        assert_eq!(
            UnverifiedRoster::parse(&b).unwrap_err(),
            Error::LimitExceeded
        );
        // count says 2 but the buffer holds 1: exact length rule
        b[95..97].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(UnverifiedRoster::parse(&b).unwrap_err(), Error::Malformed);
        let full = roster(17, 1);
        assert_eq!(
            UnverifiedRoster::parse(&full).unwrap_err(),
            Error::LimitExceeded
        );
    }

    #[test]
    fn roster_every_truncation_and_trailing_byte() {
        let b = roster(2, 1);
        for n in 0..b.len() {
            let e = UnverifiedRoster::parse(&b[..n]).unwrap_err();
            assert!(matches!(e, Error::Malformed), "len {n}: {e:?}");
        }
        let mut t = b.clone();
        t.push(0);
        assert_eq!(UnverifiedRoster::parse(&t).unwrap_err(), Error::Malformed);
        let mut cat = b.clone();
        cat.extend_from_slice(&b);
        assert_eq!(UnverifiedRoster::parse(&cat).unwrap_err(), Error::Malformed);
    }

    #[test]
    fn roster_predecessor_rule_and_revision() {
        let mut b = roster(1, 1);
        b[47..79].fill(0x44);
        assert_eq!(UnverifiedRoster::parse(&b).unwrap_err(), Error::Malformed);
        let mut b = roster(1, 2);
        assert!(UnverifiedRoster::parse(&b).is_ok());
        b[47..79].fill(0);
        assert_eq!(UnverifiedRoster::parse(&b).unwrap_err(), Error::Malformed);
        let mut b = roster(1, 1);
        b[39..47].fill(0);
        assert_eq!(UnverifiedRoster::parse(&b).unwrap_err(), Error::Malformed);
        let b = roster(1, u64::MAX);
        assert!(UnverifiedRoster::parse(&b).is_ok());
    }

    #[test]
    fn roster_entries_must_be_nonzero_sorted_unique() {
        let mut b = roster(3, 1);
        let s1 = ROSTER_HEADER_LEN + ROSTER_ENTRY_LEN;
        b[s1..s1 + 16].fill(0);
        assert_eq!(UnverifiedRoster::parse(&b).unwrap_err(), Error::Malformed);
        let mut b = roster(3, 1);
        b[s1..s1 + 16].fill(1); // duplicate of entry 0
        assert_eq!(UnverifiedRoster::parse(&b).unwrap_err(), Error::Malformed);
        let mut b = roster(3, 1);
        b[s1..s1 + 16].fill(0); // make entry 1 smaller than entry 0 but nonzero
        b[s1 + 15] = 1;
        assert_eq!(UnverifiedRoster::parse(&b).unwrap_err(), Error::Malformed);
    }

    #[test]
    fn roster_intervals_and_field_sweeps() {
        let mut b = roster(1, 1);
        b[87..95].copy_from_slice(&1_000u64.to_be_bytes());
        assert_eq!(UnverifiedRoster::parse(&b).unwrap_err(), Error::Malformed);
        b[87..95].copy_from_slice(&(1_000 + ROSTER_MAX_INTERVAL + 1).to_be_bytes());
        assert_eq!(UnverifiedRoster::parse(&b).unwrap_err(), Error::Malformed);
        b[87..95].copy_from_slice(&(1_000 + ROSTER_MAX_INTERVAL).to_be_bytes());
        assert!(UnverifiedRoster::parse(&b).is_ok());
        for v in 0..=255u8 {
            b[4] = v;
            let r = UnverifiedRoster::parse(&b);
            if v == REVISION {
                assert!(r.is_ok());
            } else {
                assert_eq!(r.unwrap_err(), Error::UnsupportedProtocolVersion(v));
            }
        }
        b[4] = REVISION;
        b[5..7].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(
            UnverifiedRoster::parse(&b).unwrap_err(),
            Error::InvalidInput
        );
        b[5..7].copy_from_slice(&PROFILE.to_be_bytes());
        b[0] = b'X';
        assert_eq!(UnverifiedRoster::parse(&b).unwrap_err(), Error::Malformed);
    }

    #[test]
    fn debug_redacts_keys_ids_and_signatures() {
        let cb = cert();
        let c = UnverifiedCertificate::parse(&cb).unwrap();
        let s = format!("{c:?}");
        assert_eq!(
            s,
            "UnverifiedCertificate { revision: 1, profile: 0x0001, usage: 0x0001, len: 177, fields: [REDACTED] }"
        );
        assert!(!s.contains("1000") && !s.contains("2000"), "{s}");
        assert!(
            s.contains("[REDACTED]") && !s.contains("111111") && !s.contains("222222"),
            "{s}"
        );
        let rb = roster(2, 1);
        let r = UnverifiedRoster::parse(&rb).unwrap();
        let s = format!("{r:?}");
        assert_eq!(
            s,
            "UnverifiedRoster { revision: 1, profile: 0x0001, entries: 2, len: 257, fields: [REDACTED] }"
        );
        assert!(!s.contains("1000") && !s.contains("2000"), "{s}");
        assert!(s.contains("entries: 2") && !s.contains("555555"), "{s}");
        assert_eq!(
            format!("{:?}", r.entry(0).unwrap()),
            "RosterEntry { device_id: [REDACTED], certificate_commitment: [REDACTED] }"
        );
    }
}
