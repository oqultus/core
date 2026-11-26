//! The frozen DR-LAB1 parameter table, transcribed from doc 23.
//!
//! One constant per cell, named after the cell, so a reviewer can diff this
//! module against the table rather than against prose. Nothing here is a
//! choice this crate made; every value is the reviewer's, and changing one is a
//! protocol change, not a refactor.
//!
//! The derived relations between the cells are asserted in this module's
//! tests, because two of them are the kind of arithmetic a table can get
//! wrong: the 96-byte wire floor and the 65632-byte ceiling both follow from
//! the header, block, tag and plaintext limits, and PKCS#7's rule that a
//! block-aligned plaintext gains a **whole** extra block.

/// Published Double Ratchet section 3, no header encryption.
pub const STATE_MACHINE: &str = "Double Ratchet section 3, no header encryption";

// ------------------------------------------------------------------ keys

/// Length of the initial SK, the root key, a chain key and a message key.
pub const KEY_LEN: usize = 32;

// -------------------------------------------------------------- KDF_RK

/// `KDF_RK` info string: exact ASCII, **no terminal zero**, unlike the SC-03
/// domains. Doc 23: "The KDF labels are exact ASCII with NO terminal zero".
pub const KDF_RK_INFO: &[u8] = b"oQulta-DR-LAB1-root";

/// `KDF_RK` output length: first 32 bytes are the new root key, last 32 the
/// new chain key.
pub const KDF_RK_OUTPUT_LEN: usize = 64;

// -------------------------------------------------------------- KDF_CK

/// `KDF_CK` input byte that produces the message key.
pub const KDF_CK_MESSAGE_INPUT: u8 = 0x01;

/// `KDF_CK` input byte that produces the next chain key.
pub const KDF_CK_CHAIN_INPUT: u8 = 0x02;

// -------------------------------------------------------------- header

/// Header length: `dh[32] || pn:u64BE || n:u64BE`, exactly 48 bytes.
pub const HEADER_LEN: usize = 48;

/// Width of the header's DH public key field.
pub const HEADER_DH_LEN: usize = 32;

/// Width of each header counter field (`pn`, then `n`), big-endian.
pub const HEADER_COUNTER_LEN: usize = 8;

// ------------------------------------------------------------------ AD

/// Maximum caller-supplied associated data. Accepted *at* this length.
pub const MAX_CALLER_AD_LEN: usize = 4096;

/// Width of the big-endian caller-AD length prefix.
pub const AD_LENGTH_PREFIX_LEN: usize = 4;

// ------------------------------------------------------ encryption KDF

/// Encryption KDF info string: exact ASCII, no terminal zero.
pub const ENCRYPTION_KDF_INFO: &[u8] = b"oQulta-DR-LAB1-aead";

/// Encryption KDF salt: 32 zero bytes.
pub const ENCRYPTION_KDF_SALT: [u8; 32] = [0u8; 32];

/// Encryption KDF output length: 32 cipher key, 32 MAC key, 16 IV.
pub const ENCRYPTION_KDF_OUTPUT_LEN: usize = 80;

// ------------------------------------------------------------ encryption

/// AES-256-CBC key length.
pub const CIPHER_KEY_LEN: usize = 32;

/// HMAC-SHA256 key length.
pub const MAC_KEY_LEN: usize = 32;

/// CBC initialisation vector length.
pub const IV_LEN: usize = 16;

/// CBC block length; also the PKCS#7 padding block.
pub const BLOCK_LEN: usize = 16;

/// Full HMAC-SHA256 tag length. Not truncated.
pub const TAG_LEN: usize = 32;

// ------------------------------------------------------------------ wire

/// Maximum plaintext. Empty is allowed; this length is accepted.
pub const MAX_PLAINTEXT_LEN: usize = 65536;

/// Smallest possible wire message: header + one padding-only block + tag.
pub const MIN_WIRE_LEN: usize = 96;

/// Largest possible wire message, at `MAX_PLAINTEXT_LEN`.
pub const MAX_WIRE_LEN: usize = 65632;

// --------------------------------------------------------------- limits

/// Combined old-chain plus new-chain skipped derivations allowed per receive.
pub const MAX_SKIP: u64 = 1000;

/// Ceiling on stored skipped message keys per session.
pub const MAX_STORED_SKIPPED: usize = 2000;

/// Live or candidate sessions allowed per remote device.
pub const MAX_SESSIONS_PER_REMOTE_DEVICE: usize = 8;

/// Remote devices allowed per account.
pub const MAX_REMOTE_DEVICES_PER_ACCOUNT: usize = 16;

/// PKCS#7 padded length of `plaintext_len`.
///
/// A block-aligned plaintext gains a **whole** extra block, which is why
/// [`MAX_WIRE_LEN`] sits a full block above [`MAX_PLAINTEXT_LEN`] plus the
/// framing rather than touching it. Returns `None` only on overflow, which
/// cannot happen for an accepted plaintext.
#[must_use]
pub const fn padded_len(plaintext_len: usize) -> Option<usize> {
    match plaintext_len.checked_add(BLOCK_LEN) {
        // integer division then multiply: the next multiple of BLOCK_LEN
        // strictly greater than plaintext_len.
        Some(_) => Some(plaintext_len / BLOCK_LEN * BLOCK_LEN + BLOCK_LEN),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_fields_sum_to_the_frozen_header_length() {
        assert_eq!(
            HEADER_DH_LEN + 2 * HEADER_COUNTER_LEN,
            HEADER_LEN,
            "dh[32] || pn:u64BE || n:u64BE must be exactly 48 bytes"
        );
    }

    #[test]
    fn kdf_rk_output_splits_into_two_keys() {
        assert_eq!(KDF_RK_OUTPUT_LEN, 2 * KEY_LEN);
    }

    #[test]
    fn encryption_kdf_output_splits_into_cipher_key_mac_key_and_iv() {
        assert_eq!(
            CIPHER_KEY_LEN + MAC_KEY_LEN + IV_LEN,
            ENCRYPTION_KDF_OUTPUT_LEN,
            "first32 cipher key, next32 MAC key, last16 IV must be L=80"
        );
    }

    #[test]
    fn kdf_labels_are_ascii_with_no_terminal_zero() {
        for (name, label) in [
            ("KDF_RK_INFO", KDF_RK_INFO),
            ("ENCRYPTION_KDF_INFO", ENCRYPTION_KDF_INFO),
        ] {
            assert!(label.is_ascii(), "{name} is not ASCII");
            assert!(!label.is_empty(), "{name} is empty");
            assert!(
                !label.contains(&0u8),
                "{name} contains a zero byte; doc 23 forbids a terminal zero"
            );
            assert_ne!(*label.last().unwrap(), 0, "{name} ends in a zero byte");
        }
        assert_eq!(KDF_RK_INFO, b"oQulta-DR-LAB1-root");
        assert_eq!(ENCRYPTION_KDF_INFO, b"oQulta-DR-LAB1-aead");
    }

    #[test]
    fn kdf_ck_inputs_are_distinct_and_as_frozen() {
        assert_eq!(KDF_CK_MESSAGE_INPUT, 0x01);
        assert_eq!(KDF_CK_CHAIN_INPUT, 0x02);
        assert_ne!(KDF_CK_MESSAGE_INPUT, KDF_CK_CHAIN_INPUT);
    }

    #[test]
    fn encryption_kdf_salt_is_thirty_two_zero_bytes() {
        assert_eq!(ENCRYPTION_KDF_SALT.len(), 32);
        assert!(ENCRYPTION_KDF_SALT.iter().all(|b| *b == 0));
    }

    #[test]
    fn padded_len_always_adds_at_least_one_byte_and_lands_on_a_block() {
        for plaintext in [0usize, 1, 15, 16, 17, 31, 32, 4095, 65535, 65536] {
            let padded = padded_len(plaintext).expect("no overflow");
            assert_eq!(padded % BLOCK_LEN, 0, "{plaintext}: not block aligned");
            assert!(padded > plaintext, "{plaintext}: padding added nothing");
            assert!(
                padded - plaintext <= BLOCK_LEN,
                "{plaintext}: padded by more than one block"
            );
        }
        // The rule that drives MAX_WIRE_LEN: a block-aligned plaintext gains a
        // whole block, not zero.
        assert_eq!(padded_len(0).unwrap(), BLOCK_LEN);
        assert_eq!(padded_len(16).unwrap(), 32);
        assert_eq!(
            padded_len(MAX_PLAINTEXT_LEN).unwrap(),
            MAX_PLAINTEXT_LEN + BLOCK_LEN
        );
    }

    #[test]
    fn the_frozen_wire_window_follows_from_the_other_cells() {
        // Floor: empty plaintext still costs one padding block.
        assert_eq!(
            HEADER_LEN + padded_len(0).unwrap() + TAG_LEN,
            MIN_WIRE_LEN,
            "doc 23's 96-byte wire floor does not follow from its other cells"
        );
        // Ceiling: the maximum plaintext plus its whole extra padding block.
        assert_eq!(
            HEADER_LEN + padded_len(MAX_PLAINTEXT_LEN).unwrap() + TAG_LEN,
            MAX_WIRE_LEN,
            "doc 23's 65632-byte wire ceiling does not follow from its other cells"
        );
        // Read through a binding so this is a runtime check on the
        // constants, not a tautology clippy can fold away.
        let (floor, ceiling) = (MIN_WIRE_LEN, MAX_WIRE_LEN);
        assert!(floor < ceiling, "the wire window is inverted");
    }

    #[test]
    fn limits_are_as_frozen() {
        assert_eq!(MAX_SKIP, 1000);
        assert_eq!(MAX_STORED_SKIPPED, 2000);
        assert_eq!(MAX_CALLER_AD_LEN, 4096);
        assert_eq!(MAX_PLAINTEXT_LEN, 65536);
        assert_eq!(MAX_SESSIONS_PER_REMOTE_DEVICE, 8);
        assert_eq!(MAX_REMOTE_DEVICES_PER_ACCOUNT, 16);
        assert_eq!(AD_LENGTH_PREFIX_LEN, 4);
        // The stored ceiling is deliberately twice the per-receive budget;
        // they are different limits and must not be conflated.
        assert_eq!(MAX_STORED_SKIPPED as u64, 2 * MAX_SKIP);
    }

    #[test]
    fn a_caller_ad_length_fits_its_prefix() {
        assert!(
            u32::try_from(MAX_CALLER_AD_LEN).is_ok(),
            "the caller-AD cap must be expressible in the u32BE prefix"
        );
    }
}
