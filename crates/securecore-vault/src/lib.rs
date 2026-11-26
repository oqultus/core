//! Device-bound passphrase envelopes, Secure Enclave helpers, and calibration.
pub mod calibrate;
pub mod envelope;
pub mod h2c;
pub mod hw;
#[cfg(feature = "soft-hw")]
pub mod soft;

pub use calibrate::{
    calibrate, calibrated_k, measure_saturated, needs_recalibration, recalibrated_k,
};
#[cfg(feature = "soft-hw")]
pub use envelope::unwrap_with_a;
pub use envelope::{trial_unwrap, unwrap, wrap, Envelope, KdfParams, VaultError};
pub use h2c::{hash_to_curve_x963, hash_to_curve_x963_dst, se_finish, se_point};
pub use hw::{HardwareStep, HwError, SecurityLevel};
