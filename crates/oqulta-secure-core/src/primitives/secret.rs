//! Zeroizing secret containers.
//!
//! [`SecretBytes`] is the only way secret material is held in this crate. It
//! zeroizes on drop, compares in constant time, and prints as `[REDACTED]`
//! so a stray `{:?}` in a log line cannot leak a key.

use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A fixed-size secret byte array that is erased when dropped.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes<const N: usize>([u8; N]);

impl<const N: usize> SecretBytes<N> {
    /// Wrap existing bytes. The caller's copy should itself be zeroized.
    #[must_use]
    pub const fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Borrow the secret. Named so that every read of secret material is
    /// visible at the call site when auditing.
    #[must_use]
    pub fn expose(&self) -> &[u8; N] {
        &self.0
    }

    /// Mutable borrow, for in-place derivation into a fresh container.
    pub(crate) fn expose_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }

    /// Length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        N
    }

    /// Always `false` for `N > 0`; present to satisfy the `len`/`is_empty` pair.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        N == 0
    }
}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes<{N}>([REDACTED])")
    }
}

impl<const N: usize> PartialEq for SecretBytes<N> {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl<const N: usize> Eq for SecretBytes<N> {}

impl<const N: usize> From<[u8; N]> for SecretBytes<N> {
    fn from(bytes: [u8; N]) -> Self {
        Self(bytes)
    }
}

/// A 32-byte symmetric secret: chain keys, root keys, shared secrets.
pub type Secret32 = SecretBytes<32>;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn debug_is_redacted() {
        let s = SecretBytes::new([0xAAu8; 32]);
        let rendered = format!("{s:?}");
        assert_eq!(rendered, "SecretBytes<32>([REDACTED])");
        assert!(!rendered.contains("aa"));
    }

    #[test]
    fn equality_is_by_value() {
        let a = SecretBytes::new([1u8; 16]);
        let b = SecretBytes::new([1u8; 16]);
        let c = SecretBytes::new([2u8; 16]);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn len_reports_const_size() {
        let s = SecretBytes::new([0u8; 12]);
        assert_eq!(s.len(), 12);
        assert!(!s.is_empty());
    }
}
