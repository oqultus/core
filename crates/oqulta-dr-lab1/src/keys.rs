//! Opaque 32-byte key material.
//!
//! Every value here is produced by a [`crate::provider`] implementation, not
//! derived in this crate. The types exist so the state machine can hold and
//! erase them with the right discipline before any provider is admitted: each
//! zeroizes on drop and redacts itself in `Debug`, as the core crate's secrets
//! do.
//!
//! Doc 23 fixes all of them at 32 bytes: *"Initial SK / RK / CK / message key:
//! 32 bytes each; no externally chosen production SK"*.

use core::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{LabError, LabResult};
use crate::profile::KEY_LEN;

macro_rules! lab_key {
    ($name:ident, $what:literal) => {
        #[doc = concat!("A ", $what, ": ", stringify!($name), ".")]
        ///
        /// Zeroizes on drop and redacts in `Debug`. Construct it only from a
        /// provider's output.
        #[derive(Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
        pub struct $name([u8; KEY_LEN]);

        impl $name {
            #[doc = concat!("Wrap provider output as a ", $what, ".")]
            #[must_use]
            pub const fn new(bytes: [u8; KEY_LEN]) -> Self {
                Self(bytes)
            }

            /// Borrow the bytes, for handing to a provider.
            #[must_use]
            pub const fn expose(&self) -> &[u8; KEY_LEN] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "([REDACTED; 32 bytes])"))
            }
        }
    };
}

lab_key!(RootKey, "root key (RK)");
lab_key!(ChainKey, "chain key (CK)");
lab_key!(MessageKey, "message key (MK)");
lab_key!(InitialSecret, "synthetic initial shared secret (SK)");
lab_key!(CipherKey, "AES-256-CBC key, from the encryption KDF");
lab_key!(MacKey, "HMAC-SHA256 key, from the encryption KDF");

/// An X25519 shared secret, as a DH provider produced it.
///
/// Construction enforces doc 23's DH rule: *"reject all-zero shared secret"*.
/// The check is on provider output, not a cryptographic operation.
#[derive(Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct SharedSecret([u8; KEY_LEN]);

impl SharedSecret {
    /// Accept a DH provider's output, refusing an all-zero result.
    ///
    /// An all-zero X25519 output means the peer contributed a low-order
    /// point, so the "secret" is one both sides and an attacker can predict.
    pub fn from_provider(bytes: [u8; KEY_LEN]) -> LabResult<Self> {
        // Not constant-time, and it does not need to be: the comparison is
        // against a fixed public constant, and the branch is taken only for a
        // value the profile refuses outright.
        if bytes.iter().all(|b| *b == 0) {
            let mut discard = bytes;
            discard.zeroize();
            return Err(LabError::InvalidProviderOutput);
        }
        Ok(Self(bytes))
    }

    /// Borrow the bytes, for handing to the root KDF.
    #[must_use]
    pub const fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret([REDACTED; 32 bytes])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_key_type_redacts_in_debug() {
        assert_eq!(
            format!("{:?}", RootKey::new([0x11; 32])),
            "RootKey([REDACTED; 32 bytes])"
        );
        assert_eq!(
            format!("{:?}", ChainKey::new([0x22; 32])),
            "ChainKey([REDACTED; 32 bytes])"
        );
        assert_eq!(
            format!("{:?}", MessageKey::new([0x33; 32])),
            "MessageKey([REDACTED; 32 bytes])"
        );
        assert_eq!(
            format!("{:?}", InitialSecret::new([0x44; 32])),
            "InitialSecret([REDACTED; 32 bytes])"
        );
        assert_eq!(
            format!("{:?}", SharedSecret::from_provider([0x55; 32]).unwrap()),
            "SharedSecret([REDACTED; 32 bytes])"
        );
    }

    #[test]
    fn debug_never_contains_the_bytes() {
        // A distinctive pattern, so an accidental passthrough is visible.
        let key = ChainKey::new([0xAB; 32]);
        let rendered = format!("{key:?}");
        assert!(!rendered.contains("ab"), "{rendered}");
        assert!(!rendered.contains("171"), "{rendered}");
    }

    #[test]
    fn an_all_zero_shared_secret_is_refused() {
        assert_eq!(
            SharedSecret::from_provider([0u8; 32]).unwrap_err(),
            LabError::InvalidProviderOutput,
            "doc 23 requires an all-zero DH output to be rejected"
        );
    }

    #[test]
    fn a_shared_secret_with_a_single_set_bit_is_accepted() {
        // The check must be "all bytes zero", not "looks small": every
        // non-zero output is a legitimate X25519 result.
        for position in 0..32usize {
            let mut bytes = [0u8; 32];
            bytes[position] = 1;
            assert!(
                SharedSecret::from_provider(bytes).is_ok(),
                "rejected a valid secret with its only bit at byte {position}"
            );
        }
    }

    #[test]
    fn keys_compare_by_value() {
        assert_eq!(RootKey::new([7; 32]), RootKey::new([7; 32]));
        assert_ne!(RootKey::new([7; 32]), RootKey::new([8; 32]));
    }
}
