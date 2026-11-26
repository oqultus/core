//! Device hardware chain interface.

/// Hardware protection recorded in the envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SecurityLevel {
    /// Test-only software protection.
    #[cfg(feature = "soft-hw")]
    Software = 0,
    /// Android StrongBox.
    StrongBox = 1,
    /// Android trusted execution environment.
    Tee = 2,
    /// Apple Secure Enclave.
    SecureEnclave = 3,
}

impl SecurityLevel {
    /// Minimum permitted hardware chain length.
    pub const fn floor(self) -> u32 {
        match self {
            #[cfg(feature = "soft-hw")]
            Self::Software => 1,
            Self::StrongBox => 8,
            Self::Tee | Self::SecureEnclave => 60,
        }
    }

    /// Maximum permitted hardware chain length for this protection class.
    pub const fn ceiling(self) -> u32 {
        match self {
            #[cfg(feature = "soft-hw")]
            Self::Software => 4_096,
            Self::StrongBox => 256,
            Self::Tee | Self::SecureEnclave => 2_048,
        }
    }

    pub(crate) const fn byte(self) -> u8 {
        match self {
            #[cfg(feature = "soft-hw")]
            Self::Software => 0,
            Self::StrongBox => 1,
            Self::Tee => 2,
            Self::SecureEnclave => 3,
        }
    }
}

/// Failure reported by a hardware provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HwError {
    /// The device key alias no longer exists.
    AliasMissing,
    /// The hardware operation failed.
    Failed,
}

/// One step of the device-bound chain.
pub trait HardwareStep {
    /// Stable alias identifier, between 1 and 64 bytes.
    fn alias_id(&self) -> &[u8];
    /// Protection provided by this device key.
    fn level(&self) -> SecurityLevel;
    /// Compute HW(input), where input is h_(i-1) followed by be32(i).
    fn step(&self, input: &[u8; 36], out: &mut [u8; 32]) -> Result<(), HwError>;
}
