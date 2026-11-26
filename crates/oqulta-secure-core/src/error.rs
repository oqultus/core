//! The single error type for the crate.
//!
//! Every fallible operation returns [`Result`]. Variants are deliberately
//! coarse: they say *what class* of thing went wrong, never *why* in a way
//! that could become a padding or verification oracle. In particular,
//! [`Error::AuthenticationFailed`] covers every AEAD failure uniformly.

use core::fmt;

/// Errors produced by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Input was syntactically or semantically unusable for the operation.
    InvalidInput,
    /// AEAD authentication failed, or the ciphertext was too short to carry a tag.
    AuthenticationFailed,
    /// A signature did not verify under the given public key.
    InvalidSignature,
    /// A public key was malformed, non-canonical, or of small order.
    InvalidPublicKey,
    /// A secret key or seed was malformed.
    InvalidSecretKey,
    /// A buffer had the wrong length for its role.
    InvalidLength {
        /// Length the caller was required to supply.
        expected: usize,
        /// Length actually supplied.
        actual: usize,
    },
    /// Requested KDF output exceeds the RFC 5869 limit of `255 * HashLen`.
    KdfOutputTooLong,
    /// An input exceeds the limit the underlying primitive is specified for.
    InputTooLong,
    /// The wire carried a protocol version this build does not implement.
    UnsupportedProtocolVersion(u8),
    /// A wire structure was truncated or otherwise malformed.
    Malformed,
    /// A message, commit or counter was already consumed; replay refused.
    Replay,
    /// A compare-and-swap on persisted state failed: the caller's view is stale.
    StaleState {
        /// Revision the caller expected to be current.
        expected: u64,
        /// Revision actually current in the store.
        actual: u64,
    },
    /// The platform store could not load or persist state.
    StorageFailure,
    /// The operation is not available in this build: no protocol has been
    /// selected and ratified for it yet. This is the honest answer, never a
    /// mock result.
    UnsupportedCapability,
    /// An input exceeds a contract limit (envelope size, payload size). Checked
    /// before any allocation.
    LimitExceeded,
    /// A request id was reused with different arguments. Never answered with
    /// the earlier result.
    RequestConflict,
    /// A commit may or may not have become durable; the caller must reload
    /// and query by request id rather than retry the mutation blindly.
    Indeterminate,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput => f.write_str("invalid input"),
            Self::AuthenticationFailed => f.write_str("authentication failed"),
            Self::InvalidSignature => f.write_str("invalid signature"),
            Self::InvalidPublicKey => f.write_str("invalid public key"),
            Self::InvalidSecretKey => f.write_str("invalid secret key"),
            Self::InvalidLength { expected, actual } => {
                write!(f, "invalid length: expected {expected} bytes, got {actual}")
            }
            Self::KdfOutputTooLong => f.write_str("kdf output length exceeds 255 * HashLen"),
            Self::InputTooLong => f.write_str("input exceeds the primitive's specified limit"),
            Self::UnsupportedProtocolVersion(v) => {
                write!(f, "unsupported protocol version 0x{v:02x}")
            }
            Self::Malformed => f.write_str("malformed wire structure"),
            Self::Replay => f.write_str("replay refused"),
            Self::StaleState { expected, actual } => {
                write!(
                    f,
                    "stale state: expected revision {expected}, store has {actual}"
                )
            }
            Self::StorageFailure => f.write_str("storage failure"),
            Self::UnsupportedCapability => f.write_str("unsupported capability in this build"),
            Self::LimitExceeded => f.write_str("input exceeds a contract limit"),
            Self::RequestConflict => f.write_str("request id reused with different arguments"),
            Self::Indeterminate => f.write_str("commit outcome unknown; reload and query"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

impl Error {
    /// Stable numeric code for the `Outcome` wire form. Codes are append-only:
    /// a code is never reused for a different meaning.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::InvalidInput => 1,
            Self::AuthenticationFailed => 2,
            Self::InvalidSignature => 3,
            Self::InvalidPublicKey => 4,
            Self::InvalidSecretKey => 5,
            Self::InvalidLength { .. } => 6,
            Self::KdfOutputTooLong => 7,
            Self::InputTooLong => 8,
            Self::UnsupportedProtocolVersion(_) => 9,
            Self::Malformed => 10,
            Self::Replay => 11,
            Self::StaleState { .. } => 12,
            Self::StorageFailure => 13,
            Self::UnsupportedCapability => 14,
            Self::LimitExceeded => 15,
            Self::RequestConflict => 16,
            Self::Indeterminate => 17,
        }
    }
}

/// Crate-wide result alias.
pub type Result<T> = core::result::Result<T, Error>;

/// Check that `actual == expected`, returning [`Error::InvalidLength`] otherwise.
pub(crate) fn check_len(expected: usize, actual: usize) -> Result<()> {
    if expected == actual {
        Ok(())
    } else {
        Err(Error::InvalidLength { expected, actual })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn display_is_stable_and_free_of_secrets() {
        assert_eq!(
            Error::AuthenticationFailed.to_string(),
            "authentication failed"
        );
        assert_eq!(
            Error::StaleState {
                expected: 3,
                actual: 4
            }
            .to_string(),
            "stale state: expected revision 3, store has 4"
        );
        assert_eq!(
            Error::InvalidLength {
                expected: 32,
                actual: 31
            }
            .to_string(),
            "invalid length: expected 32 bytes, got 31"
        );
        assert_eq!(
            Error::UnsupportedProtocolVersion(0x09).to_string(),
            "unsupported protocol version 0x09"
        );
    }

    #[test]
    fn error_codes_are_distinct_and_nonzero() {
        let all = [
            Error::InvalidInput,
            Error::AuthenticationFailed,
            Error::InvalidSignature,
            Error::InvalidPublicKey,
            Error::InvalidSecretKey,
            Error::InvalidLength {
                expected: 0,
                actual: 0,
            },
            Error::KdfOutputTooLong,
            Error::InputTooLong,
            Error::UnsupportedProtocolVersion(0),
            Error::Malformed,
            Error::Replay,
            Error::StaleState {
                expected: 0,
                actual: 0,
            },
            Error::StorageFailure,
            Error::UnsupportedCapability,
            Error::LimitExceeded,
            Error::RequestConflict,
            Error::Indeterminate,
        ];
        let mut seen = std::collections::HashSet::new();
        for e in all {
            assert_ne!(e.code(), 0, "{e:?}");
            assert!(seen.insert(e.code()), "duplicate code for {e:?}");
        }
    }

    #[test]
    fn check_len_round_trip() {
        assert_eq!(check_len(4, 4), Ok(()));
        assert_eq!(
            check_len(4, 5),
            Err(Error::InvalidLength {
                expected: 4,
                actual: 5
            })
        );
    }
}
