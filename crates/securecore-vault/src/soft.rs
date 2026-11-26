//! Software stand-ins for host tests only.
use crate::{
    h2c::{se_finish, se_point},
    hw::{HardwareStep, HwError, SecurityLevel},
};
use hmac::{Hmac, Mac};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

/// Software HMAC-SHA256 hardware stand-in.
pub struct SoftHmac {
    /// Stable test alias.
    pub alias: Vec<u8>,
    /// Fixed-size test key, erased on drop.
    pub key: [u8; 32],
}
impl Drop for SoftHmac {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}
impl HardwareStep for SoftHmac {
    fn alias_id(&self) -> &[u8] {
        &self.alias
    }
    fn level(&self) -> SecurityLevel {
        SecurityLevel::Software
    }
    fn step(&self, input: &[u8; 36], out: &mut [u8; 32]) -> Result<(), HwError> {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&self.key).map_err(|_| HwError::Failed)?;
        mac.update(input);
        let result = Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()));
        out.copy_from_slice(result.as_ref());
        Ok(())
    }
}

/// Software P-256 Secure Enclave stand-in.
pub struct SoftSe {
    /// Stable test alias.
    pub alias: Vec<u8>,
    /// Nonzero test private scalar.
    pub sk: p256::NonZeroScalar,
}
impl Drop for SoftSe {
    fn drop(&mut self) {
        self.sk.zeroize();
    }
}
impl HardwareStep for SoftSe {
    fn alias_id(&self) -> &[u8] {
        &self.alias
    }
    fn level(&self) -> SecurityLevel {
        SecurityLevel::Software
    }
    fn step(&self, input: &[u8; 36], out: &mut [u8; 32]) -> Result<(), HwError> {
        let point =
            p256::PublicKey::from_sec1_bytes(&se_point(input).map_err(|_| HwError::Failed)?)
                .map_err(|_| HwError::Failed)?;
        // Test-only stand-in (feature soft-hw): scalar multiplication on the curve, written as a method call.
        let shared = Zeroizing::new(
            core::ops::Mul::mul(point.to_projective(), self.sk.as_ref()).to_affine(),
        );
        let encoded = Zeroizing::new(shared.to_encoded_point(false));
        let x = encoded.x().ok_or(HwError::Failed)?;
        let x = Zeroizing::new(<[u8; 32]>::from(*x));
        se_finish(&x, out).map_err(|_| HwError::Failed)
    }
}

/// Stand-in for an alias deleted from the device keystore.
pub struct MissingAlias {
    /// Identifier of the missing alias.
    pub alias: Vec<u8>,
}
impl HardwareStep for MissingAlias {
    fn alias_id(&self) -> &[u8] {
        &self.alias
    }
    fn level(&self) -> SecurityLevel {
        SecurityLevel::Software
    }
    fn step(&self, _: &[u8; 36], _: &mut [u8; 32]) -> Result<(), HwError> {
        Err(HwError::AliasMissing)
    }
}
