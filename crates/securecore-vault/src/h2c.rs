//! RFC 9380 P256_XMD:SHA-256_SSWU_RO_ and Secure Enclave step helpers.
use crate::VaultError;
use hkdf::Hkdf;
use p256::elliptic_curve::{
    hash2curve::{ExpandMsgXmd, GroupDigest},
    sec1::ToEncodedPoint,
};
use p256::NistP256;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Vault hash-to-curve domain separation tag.
pub const VAULT_DST: &[u8] = b"oqulta/vault-se-h2c/v1";

/// Hash using the Vault domain and return uncompressed SEC1 bytes.
pub fn hash_to_curve_x963(msg: &[u8]) -> Result<[u8; 65], VaultError> {
    hash_to_curve_x963_dst(msg, VAULT_DST)
}

/// Hash with a caller-selected domain (for RFC vectors).
///
/// Rejects empty domains (RFC 9380 §3.1), suite failures, and the identity.
pub fn hash_to_curve_x963_dst(msg: &[u8], dst: &[u8]) -> Result<[u8; 65], VaultError> {
    if dst.is_empty() {
        return Err(VaultError::Malformed);
    }
    // Long DSTs use RFC 9380's oversize-DST hashing.
    let point = NistP256::hash_from_bytes::<ExpandMsgXmd<Sha256>>(&[msg], &[dst])
        .map_err(|_| VaultError::Malformed)?;
    let encoded = point.to_affine().to_encoded_point(false);
    encoded
        .as_bytes()
        .try_into()
        .map_err(|_| VaultError::Malformed)
}

/// Compute the input point passed to Secure Enclave ECDH.
pub fn se_point(input: &[u8; 36]) -> Result<[u8; 65], VaultError> {
    hash_to_curve_x963(input)
}

/// Complete a Secure Enclave step from its ECDH shared x-coordinate.
///
/// Residual: `drop(Zeroizing::new(prk))` wipes only the PRK copy returned to us; the HMAC state inside the
/// `hkdf` 0.12 object still holds a PRK-equivalent that cannot be erased from here.
pub fn se_finish(shared_x: &[u8; 32], out: &mut [u8; 32]) -> Result<(), VaultError> {
    let (prk, hkdf) = Hkdf::<Sha256>::extract(None, shared_x);
    drop(Zeroizing::new(prk));
    hkdf.expand(b"oqulta/vault-se-h/v1", out)
        .map_err(|_| VaultError::Hardware)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_dst_rejected() {
        assert_eq!(
            hash_to_curve_x963_dst(b"message", b""),
            Err(VaultError::Malformed)
        );
    }
}
