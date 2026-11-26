//! The KDF chain structure: what goes into each call, and how the output is
//! split.
//!
//! Doc 23 fixes three derivations exactly:
//!
//! | step | call | split |
//! |---|---|---|
//! | `KDF_RK` | HKDF-SHA256, salt=RK, IKM=DH output, info=`oQulta-DR-LAB1-root`, L=64 | first 32 new RK, last 32 CK |
//! | `KDF_CK` | HMAC-SHA256 keyed CK, input byte `01` then `02` | `01` gives the message key, `02` the next CK |
//! | encryption KDF | HKDF-SHA256, salt=32 zero bytes, IKM=message key, info=`oQulta-DR-LAB1-aead`, L=80 | first 32 cipher key, next 32 MAC key, last 16 IV |
//!
//! **This module performs none of those derivations.** Every one is a call on
//! a [`crate::provider`] trait, and no implementation of those traits exists
//! anywhere in this crate — R0 and R1 are open. What is implemented here is
//! the part that is pure structure and therefore gets no benefit from waiting:
//! building the exact inputs, sequencing the calls, splitting the outputs, and
//! erasing the intermediate buffers.
//!
//! ## Why the structure is worth pinning before the primitives exist
//!
//! Two of these steps have a failure mode that is catastrophic and has nothing
//! to do with the strength of HKDF or HMAC.
//!
//! * **`KDF_CK`'s two calls differ only in one input byte.** Swap `0x01` and
//!   `0x02` and the message key becomes the next chain key: every message key
//!   in the chain is then the chain key an attacker can derive the rest of the
//!   chain from. [`chain_step`] fixes the order, and
//!   `tests/chain_structure.rs` asserts the two calls the provider actually
//!   receives.
//! * **Both wide outputs are split by offset.** Getting the 64-byte or
//!   80-byte split wrong silently reuses bytes across roles — a cipher key
//!   that is also a MAC key, or a root key that is also a chain key. The
//!   splits are one function each, and each refuses a provider output whose
//!   halves came out equal, which is what a provider that ignored its length
//!   or its info string would produce.
//!
//! Neither check is cryptography. Both are the kind of defect that a byte
//! vector would eventually catch, and that costs a review cycle to find once
//! an implementation exists.

use zeroize::Zeroizing;

use crate::error::{LabError, LabResult};
use crate::keys::{ChainKey, CipherKey, MacKey, MessageKey, RootKey, SharedSecret};
use crate::profile::{
    CIPHER_KEY_LEN, ENCRYPTION_KDF_INFO, ENCRYPTION_KDF_OUTPUT_LEN, ENCRYPTION_KDF_SALT, IV_LEN,
    KDF_CK_CHAIN_INPUT, KDF_CK_MESSAGE_INPUT, KDF_RK_INFO, KDF_RK_OUTPUT_LEN, KEY_LEN, MAC_KEY_LEN,
};
use crate::provider::{KdfProvider, MacProvider};

/// A CBC initialisation vector. Not secret, but typed so it cannot be
/// confused with a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Iv([u8; IV_LEN]);

impl Iv {
    /// Wrap IV bytes.
    #[must_use]
    pub const fn new(bytes: [u8; IV_LEN]) -> Self {
        Self(bytes)
    }

    /// Raw bytes, for handing to the cipher provider.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; IV_LEN] {
        &self.0
    }
}

/// Everything the encryption KDF produces for one message.
#[derive(Debug, PartialEq, Eq)]
pub struct MessageKeyMaterial {
    /// AES-256-CBC key, the first 32 bytes.
    pub cipher_key: CipherKey,
    /// HMAC-SHA256 key, the next 32 bytes.
    pub mac_key: MacKey,
    /// CBC IV, the last 16 bytes.
    pub iv: Iv,
}

/// Split `KDF_RK`'s 64-byte output: first 32 the new root key, last 32 the new
/// chain key.
///
/// Refuses with [`LabError::InvalidProviderOutput`] if the two halves are
/// equal. That is not a cryptographic check — it is what a provider that
/// ignored its output length, or expanded with the wrong info string and
/// returned a repeated block, would produce, and the consequence of accepting
/// it is a root key that is also a chain key.
pub fn split_root_output(
    output: &Zeroizing<[u8; KDF_RK_OUTPUT_LEN]>,
) -> LabResult<(RootKey, ChainKey)> {
    let (root_bytes, chain_bytes) = output.split_at(KEY_LEN);
    let root: [u8; KEY_LEN] = root_bytes
        .try_into()
        .map_err(|_| LabError::InvalidProviderOutput)?;
    let chain: [u8; KEY_LEN] = chain_bytes
        .try_into()
        .map_err(|_| LabError::InvalidProviderOutput)?;
    if root == chain {
        return Err(LabError::InvalidProviderOutput);
    }
    Ok((RootKey::new(root), ChainKey::new(chain)))
}

/// Split the encryption KDF's 80-byte output: 32 cipher key, 32 MAC key, 16
/// IV.
///
/// Refuses with [`LabError::InvalidProviderOutput`] if the cipher key and the
/// MAC key are equal, for the same reason as [`split_root_output`]: a single
/// key used for both confidentiality and authentication is the defect the
/// split exists to prevent.
pub fn split_encryption_output(
    output: &Zeroizing<[u8; ENCRYPTION_KDF_OUTPUT_LEN]>,
) -> LabResult<MessageKeyMaterial> {
    let mac_at = CIPHER_KEY_LEN;
    let iv_at = mac_at + MAC_KEY_LEN;

    let to_err = |_| LabError::InvalidProviderOutput;
    let cipher: [u8; CIPHER_KEY_LEN] = output[..mac_at].try_into().map_err(to_err)?;
    let mac: [u8; MAC_KEY_LEN] = output[mac_at..iv_at].try_into().map_err(to_err)?;
    let iv: [u8; IV_LEN] = output[iv_at..].try_into().map_err(to_err)?;
    if cipher == mac {
        return Err(LabError::InvalidProviderOutput);
    }
    Ok(MessageKeyMaterial {
        cipher_key: CipherKey::new(cipher),
        mac_key: MacKey::new(mac),
        iv: Iv::new(iv),
    })
}

/// `KDF_RK`: advance the root chain with a DH output.
///
/// Calls the provider once, with `salt = root`, `ikm = dh`, `info =
/// oQulta-DR-LAB1-root` and `L = 64`, then splits. The 64-byte buffer is
/// zeroizing, so the half that is not kept does not outlive the call.
///
/// The DH output arrives as a [`SharedSecret`], whose constructor has already
/// refused an all-zero agreement — doc 23's DH row.
pub fn root_step<K: KdfProvider>(
    kdf: &K,
    root: &RootKey,
    dh: &SharedSecret,
) -> LabResult<(RootKey, ChainKey)> {
    let mut output = Zeroizing::new([0u8; KDF_RK_OUTPUT_LEN]);
    kdf.hkdf_sha256(
        root.expose(),
        dh.expose(),
        KDF_RK_INFO,
        output.as_mut_slice(),
    )?;
    split_root_output(&output)
}

/// `KDF_CK`: advance a symmetric chain by one message.
///
/// Two HMAC calls keyed by the chain key, differing **only** in their one
/// input byte: `0x01` yields the message key, `0x02` the next chain key. The
/// order is fixed here and asserted in `tests/chain_structure.rs`, because
/// swapping the two makes every message key equal to the chain key that
/// follows it.
///
/// Refuses with [`LabError::InvalidProviderOutput`] if the two outputs are
/// equal, which is what a provider that ignored its input byte would return.
pub fn chain_step<M: MacProvider>(mac: &M, chain: &ChainKey) -> LabResult<(MessageKey, ChainKey)> {
    let message = mac.hmac_sha256(chain.expose(), &[KDF_CK_MESSAGE_INPUT])?;
    let next = mac.hmac_sha256(chain.expose(), &[KDF_CK_CHAIN_INPUT])?;
    if message == next {
        return Err(LabError::InvalidProviderOutput);
    }
    Ok((MessageKey::new(message), ChainKey::new(next)))
}

/// The encryption KDF: expand a message key into cipher key, MAC key and IV.
///
/// Calls the provider once, with `salt = 32 zero bytes`, `ikm = message key`,
/// `info = oQulta-DR-LAB1-aead` and `L = 80`, then splits. The 80-byte buffer
/// is zeroizing.
pub fn message_key_material<K: KdfProvider>(
    kdf: &K,
    message_key: &MessageKey,
) -> LabResult<MessageKeyMaterial> {
    let mut output = Zeroizing::new([0u8; ENCRYPTION_KDF_OUTPUT_LEN]);
    kdf.hkdf_sha256(
        &ENCRYPTION_KDF_SALT,
        message_key.expose(),
        ENCRYPTION_KDF_INFO,
        output.as_mut_slice(),
    )?;
    split_encryption_output(&output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_root_split_is_first_thirty_two_then_last_thirty_two() {
        let mut bytes = [0u8; KDF_RK_OUTPUT_LEN];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::try_from(index).unwrap_or(0);
        }
        let (root, chain) = split_root_output(&Zeroizing::new(bytes)).unwrap();
        assert_eq!(root.expose()[0], 0, "the root key starts at offset 0");
        assert_eq!(root.expose()[31], 31);
        assert_eq!(chain.expose()[0], 32, "the chain key starts at offset 32");
        assert_eq!(chain.expose()[31], 63);
    }

    #[test]
    fn a_root_output_whose_halves_are_equal_is_refused() {
        // What a provider that ignored L, or expanded with the wrong info and
        // returned a repeated block, would produce.
        let mut bytes = [0u8; KDF_RK_OUTPUT_LEN];
        bytes[..KEY_LEN].copy_from_slice(&[0xAB; KEY_LEN]);
        bytes[KEY_LEN..].copy_from_slice(&[0xAB; KEY_LEN]);
        assert_eq!(
            split_root_output(&Zeroizing::new(bytes)).unwrap_err(),
            LabError::InvalidProviderOutput,
            "a root key that is also the chain key was accepted"
        );
    }

    #[test]
    fn the_encryption_split_is_thirty_two_thirty_two_sixteen() {
        let mut bytes = [0u8; ENCRYPTION_KDF_OUTPUT_LEN];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::try_from(index).unwrap_or(0);
        }
        let material = split_encryption_output(&Zeroizing::new(bytes)).unwrap();
        assert_eq!(material.cipher_key.expose()[0], 0);
        assert_eq!(material.cipher_key.expose()[31], 31);
        assert_eq!(material.mac_key.expose()[0], 32);
        assert_eq!(material.mac_key.expose()[31], 63);
        assert_eq!(material.iv.as_bytes()[0], 64);
        assert_eq!(material.iv.as_bytes()[15], 79);
    }

    #[test]
    fn an_encryption_output_reusing_one_key_for_both_roles_is_refused() {
        let mut bytes = [0u8; ENCRYPTION_KDF_OUTPUT_LEN];
        bytes[..CIPHER_KEY_LEN].copy_from_slice(&[0x5A; CIPHER_KEY_LEN]);
        bytes[CIPHER_KEY_LEN..CIPHER_KEY_LEN + MAC_KEY_LEN].copy_from_slice(&[0x5A; MAC_KEY_LEN]);
        assert_eq!(
            split_encryption_output(&Zeroizing::new(bytes)).unwrap_err(),
            LabError::InvalidProviderOutput,
            "one key used for both confidentiality and authentication was accepted"
        );
    }

    #[test]
    fn the_two_chain_inputs_are_distinct_and_as_frozen() {
        // The whole safety of KDF_CK's two calls rests on this.
        assert_eq!(KDF_CK_MESSAGE_INPUT, 0x01);
        assert_eq!(KDF_CK_CHAIN_INPUT, 0x02);
        assert_ne!(KDF_CK_MESSAGE_INPUT, KDF_CK_CHAIN_INPUT);
    }

    #[test]
    fn the_splits_cover_their_whole_output_with_no_gap_or_overlap() {
        assert_eq!(KEY_LEN + KEY_LEN, KDF_RK_OUTPUT_LEN);
        assert_eq!(
            CIPHER_KEY_LEN + MAC_KEY_LEN + IV_LEN,
            ENCRYPTION_KDF_OUTPUT_LEN
        );
    }

    #[test]
    fn an_iv_is_typed_and_round_trips() {
        let iv = Iv::new([0x33; IV_LEN]);
        assert_eq!(iv.as_bytes(), &[0x33; IV_LEN]);
        assert_eq!(iv, Iv::new([0x33; IV_LEN]));
        assert_ne!(iv, Iv::new([0x34; IV_LEN]));
    }

    #[test]
    fn message_key_material_redacts_its_keys() {
        let mut bytes = [0u8; ENCRYPTION_KDF_OUTPUT_LEN];
        bytes[..CIPHER_KEY_LEN].copy_from_slice(&[0xAB; CIPHER_KEY_LEN]);
        bytes[CIPHER_KEY_LEN..CIPHER_KEY_LEN + MAC_KEY_LEN].copy_from_slice(&[0xCD; MAC_KEY_LEN]);
        let material = split_encryption_output(&Zeroizing::new(bytes)).unwrap();
        let rendered = format!("{material:?}");
        assert!(rendered.contains("REDACTED"), "{rendered}");
        assert!(!rendered.contains("171"), "{rendered}");
        assert!(!rendered.contains("205"), "{rendered}");
    }
}
