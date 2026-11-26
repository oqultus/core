//! Key derivation: HKDF-SHA256 (RFC 5869).
//!
//! Two layers are exposed:
//!
//! * [`Hkdf`] is the raw RFC 5869 extract/expand pair. The known-answer tests
//!   in `tests/kat_hkdf.rs` exercise it directly against the RFC vectors.
//! * [`derive()`] is the labelled form the protocol will use. It prefixes every
//!   `info` with [`crate::DOMAIN`] and a label so that two derivations with
//!   different purposes can never produce the same key even from the same
//!   input material.

use alloc::vec::Vec;

use hkdf::Hkdf as RustCryptoHkdf;
use sha2::Sha256;

use crate::error::{Error, Result};
use crate::primitives::secret::SecretBytes;

/// Output size of the underlying hash, in bytes.
pub const HASH_LEN: usize = 32;

/// Maximum HKDF-Expand output per RFC 5869 §2.3: `255 * HashLen`.
pub const MAX_OUTPUT_LEN: usize = 255 * HASH_LEN;

/// A pseudorandom key produced by HKDF-Extract.
pub type Prk = SecretBytes<HASH_LEN>;

/// HKDF with SHA-256, following RFC 5869 exactly.
pub struct Hkdf;

impl Hkdf {
    /// `HKDF-Extract(salt, IKM) -> PRK`.
    ///
    /// An empty `salt` is treated as RFC 5869 specifies: a string of
    /// `HashLen` zero bytes.
    #[must_use]
    pub fn extract(salt: &[u8], ikm: &[u8]) -> Prk {
        let salt_opt = if salt.is_empty() { None } else { Some(salt) };
        let (prk, _) = RustCryptoHkdf::<Sha256>::extract(salt_opt, ikm);
        let mut out = [0u8; HASH_LEN];
        out.copy_from_slice(&prk);
        SecretBytes::new(out)
    }

    /// `HKDF-Expand(PRK, info, L)` into `okm`, where `L = okm.len()`.
    ///
    /// Fails with [`Error::KdfOutputTooLong`] if `okm.len() > 255 * HashLen`.
    pub fn expand(prk: &Prk, info: &[u8], okm: &mut [u8]) -> Result<()> {
        if okm.len() > MAX_OUTPUT_LEN {
            return Err(Error::KdfOutputTooLong);
        }
        let hk =
            RustCryptoHkdf::<Sha256>::from_prk(prk.expose()).map_err(|_| Error::InvalidLength {
                expected: HASH_LEN,
                actual: prk.len(),
            })?;
        hk.expand(info, okm).map_err(|_| Error::KdfOutputTooLong)
    }

    /// Extract then expand in one call.
    pub fn extract_and_expand(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> Result<()> {
        let prk = Self::extract(salt, ikm);
        Self::expand(&prk, info, okm)
    }
}

/// Labelled, domain-separated derivation of a fixed-size secret.
///
/// `info = DOMAIN || 0x00 || label || 0x00 || context`. The zero separators
/// mean `("ab", "c")` and `("a", "bc")` derive different keys; labels and
/// context must not contain `0x00` themselves, which is enforced.
pub fn derive<const N: usize>(
    salt: &[u8],
    ikm: &[u8],
    label: &[u8],
    context: &[u8],
) -> Result<SecretBytes<N>> {
    if label.contains(&0) || context.contains(&0) {
        return Err(Error::Malformed);
    }
    let mut info = Vec::with_capacity(crate::DOMAIN.len() + label.len() + context.len() + 2);
    info.extend_from_slice(crate::DOMAIN);
    info.push(0);
    info.extend_from_slice(label);
    info.push(0);
    info.extend_from_slice(context);

    let mut out = SecretBytes::new([0u8; N]);
    Hkdf::extract_and_expand(salt, ikm, &info, out.expose_mut())?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn expand_rejects_oversized_output() {
        let prk = Hkdf::extract(b"salt", b"ikm");
        let mut too_long = vec![0u8; MAX_OUTPUT_LEN + 1];
        assert_eq!(
            Hkdf::expand(&prk, b"", &mut too_long),
            Err(Error::KdfOutputTooLong)
        );
        let mut max = vec![0u8; MAX_OUTPUT_LEN];
        assert_eq!(Hkdf::expand(&prk, b"", &mut max), Ok(()));
    }

    #[test]
    fn labels_separate_keys() {
        let a: SecretBytes<32> = derive(b"", b"ikm", b"chain", b"").unwrap();
        let b: SecretBytes<32> = derive(b"", b"ikm", b"message", b"").unwrap();
        let c: SecretBytes<32> = derive(b"", b"ikm", b"chain", b"x").unwrap();
        assert_ne!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn label_boundary_is_unambiguous() {
        let ab_c: SecretBytes<32> = derive(b"", b"ikm", b"ab", b"c").unwrap();
        let a_bc: SecretBytes<32> = derive(b"", b"ikm", b"a", b"bc").unwrap();
        assert_ne!(ab_c, a_bc);
    }

    #[test]
    fn nul_in_label_or_context_is_rejected() {
        assert_eq!(
            derive::<32>(b"", b"ikm", b"a\0b", b"").unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            derive::<32>(b"", b"ikm", b"a", b"\0").unwrap_err(),
            Error::Malformed
        );
    }

    #[test]
    fn derivation_is_deterministic() {
        let a: SecretBytes<64> = derive(b"s", b"ikm", b"l", b"c").unwrap();
        let b: SecretBytes<64> = derive(b"s", b"ikm", b"l", b"c").unwrap();
        assert_eq!(a, b);
    }
}
