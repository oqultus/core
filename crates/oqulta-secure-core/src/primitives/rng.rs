//! Randomness.
//!
//! All key generation in this crate takes `&mut impl CryptoRngCore`, so tests
//! can supply a deterministic generator and production code supplies
//! [`OsRng`]. There is no fallback entropy source: if the operating system
//! cannot provide randomness, [`OsRng`] panics rather than degrading, which
//! is the fail-closed behaviour the threat model requires.

pub use rand_core::{CryptoRng, CryptoRngCore, OsRng, RngCore};

/// Fill `buf` from OS entropy, failing closed.
///
/// # Panics
///
/// Panics if the OS entropy source is unavailable. A process that cannot get
/// randomness cannot do cryptography and must not pretend to.
pub fn fill_random(buf: &mut [u8]) {
    OsRng.fill_bytes(buf);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_rng_produces_non_constant_output() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        fill_random(&mut a);
        fill_random(&mut b);
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
    }
}
