//! Identity verification values for out-of-band comparison. These are display derivations with SHA-256 over public data; they
//! add no key, protocol or primitive.
//!
//! * [`fingerprint`]: a device's own key, shown so a peer can check it;
//! * [`safety_number`]: one value for a pair of devices, identical on both
//!   sides (keys are sorted), which changes if either device key changes;
//! * the group's epoch authenticator (`group_epoch_authenticator` in the crate
//!   root), which confirms both members hold the same group state.
//!
//! A device whose peer's fingerprint or safety number differs from the value
//! read out of band must treat the conversation as compromised.

use sha2::{Digest, Sha256};

/// Domain label of the safety-number hash.
/// Kept identical across profile versions (it names the derivation, not the
/// profile), so safety numbers do not change when only the profile does.
pub const SAFETY_NUMBER_LABEL: &[u8] = b"oqulta-mls-profile/0.1 safety-number";

/// SHA-256 of a device signature key, first 16 bytes, as 8 groups of 4 hex
/// digits (e.g. `79e4 969f ...`).
pub fn fingerprint(device_key: &[u8]) -> String {
    let d = Sha256::digest(device_key);
    d.iter()
        .take(16)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .chunks(2)
        .map(|c| c.concat())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The pair's safety number: SHA-256 over the label and both keys (sorted,
/// each length-prefixed), rendered as 12 groups of 5 decimal digits (each from
/// 5 hash bytes, mod 100000; 60 digits from 60 bytes of two hash blocks).
pub fn safety_number(key_a: &[u8], key_b: &[u8]) -> String {
    let (lo, hi) = if key_a <= key_b {
        (key_a, key_b)
    } else {
        (key_b, key_a)
    };
    let mut material = Vec::new();
    for part in [lo, hi] {
        let len = u32::try_from(part.len()).unwrap_or(u32::MAX);
        material.extend_from_slice(&len.to_be_bytes());
        material.extend_from_slice(part);
    }
    let mut bytes = Vec::with_capacity(64);
    for block in [0u8, 1u8] {
        let mut h = Sha256::new();
        h.update(SAFETY_NUMBER_LABEL);
        h.update([block]);
        h.update(&material);
        bytes.extend_from_slice(&h.finalize());
    }
    bytes
        .as_chunks::<5>()
        .0
        .iter()
        .take(12)
        .map(|c| {
            let v = c.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
            format!("{:05}", v % 100_000)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safety_number_is_symmetric_and_key_sensitive() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let c = [3u8; 32];
        assert_eq!(safety_number(&a, &b), safety_number(&b, &a));
        assert_ne!(safety_number(&a, &b), safety_number(&a, &c));
        assert_eq!(safety_number(&a, &b).split(' ').count(), 12);
        assert_ne!(fingerprint(&a), fingerprint(&b));
        assert_eq!(fingerprint(&a).len(), 39);
    }
}
