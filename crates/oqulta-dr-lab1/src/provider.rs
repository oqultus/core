//! The cryptographic obligations of the profile, as traits.
//!
//! **This crate implements none of them, anywhere.** That is the gate, not an
//! omission: design record 97 records R0 as open —
//! the AES/CBC/padding providers are unselected and the independent byte
//! vectors are `PENDING` — and R1 (build admission) with it. Doc 23 is
//! explicit about both halves of the temptation:
//!
//! * *"No new AES/CBC implementation or dependency is authorized before
//!   provenance review."* So no `aes`, `cbc` or `block-padding` dependency is
//!   added here, and `hmac` is not promoted to a direct dependency — doc 97:
//!   *"A transitive HMAC lock entry is not a direct approved API dependency."*
//! * *"An alternative AEAD requires a separate reviewed profile, not a local
//!   shortcut to fit available scaffold primitives."* So the core crate's
//!   ChaCha20-Poly1305 is **not** wired in behind these traits either, even
//!   though it is admitted and sitting next door.
//!
//! What the traits buy now: the obligations are written down in the shape the
//! implementation will take, with the frozen lengths as associated constants,
//! so admitting a provider later is a wiring change rather than a redesign —
//! and so a reviewer can audit the *contract* before any code exists to audit.
//!
//! Each trait records the behavioural obligations an implementation must meet,
//! because several of them are not expressible in a signature: constant-time
//! tag comparison, no padding oracle, and no plaintext released on any error.

use crate::error::LabResult;
use crate::profile::{
    CIPHER_KEY_LEN, ENCRYPTION_KDF_OUTPUT_LEN, IV_LEN, KDF_RK_OUTPUT_LEN, KEY_LEN, MAC_KEY_LEN,
    TAG_LEN,
};

/// X25519 key agreement.
///
/// Doc 23, DH row: *"X25519, fresh OS randomness except injected
/// deterministic test RNG; reject all-zero shared secret"*. The all-zero
/// rejection lives in [`crate::keys::SharedSecret::from_provider`] so it
/// applies whatever the provider does.
///
/// **Obligations.** Decode received public keys per RFC 7748 **without**
/// normalising the caller's bytes — doc 23 requires the original bytes be used
/// consistently for the header and for skipped-key lookup, so a provider must
/// not hand back a canonicalised copy. Secret scalars must be erased after
/// use. Deterministic RNG injection is for tests only; production entropy is
/// the OS CSPRNG.
pub trait DhProvider {
    /// Agree on a shared secret from a local secret scalar and a remote
    /// public key, both 32 bytes.
    fn agree(
        &self,
        local_secret: &[u8; KEY_LEN],
        remote_public: &[u8; KEY_LEN],
    ) -> LabResult<[u8; KEY_LEN]>;
}

/// HKDF-SHA256, used for both the root KDF and the encryption KDF.
///
/// Doc 23: `KDF_RK` is *"HKDF-SHA256, salt=RK, IKM=DH output, info=ASCII
/// `oQulta-DR-LAB1-root`, L=64"*; the encryption KDF is *"HKDF-SHA256,
/// salt=32 zero bytes, IKM=message key, info=ASCII `oQulta-DR-LAB1-aead`,
/// L=80"*.
///
/// **Obligations.** The info strings are exact ASCII with **no terminal
/// zero**, unlike the SC-03 domains; a provider must not append one. `L` is
/// the caller's output length and must be honoured exactly.
pub trait KdfProvider {
    /// Root-KDF output length, 64 bytes: new RK then new CK.
    const ROOT_OUTPUT_LEN: usize = KDF_RK_OUTPUT_LEN;
    /// Encryption-KDF output length, 80 bytes: cipher key, MAC key, IV.
    const ENCRYPTION_OUTPUT_LEN: usize = ENCRYPTION_KDF_OUTPUT_LEN;

    /// `HKDF-SHA256(salt, ikm, info)` into `out`, whose length is `L`.
    fn hkdf_sha256(&self, salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> LabResult<()>;
}

/// HMAC-SHA256, used for the chain KDF and for the message tag.
///
/// Doc 23: `KDF_CK` is *"HMAC-SHA256 keyed CK; input byte 01 produces message
/// key, byte 02 next CK"*; the tag is a *"full 32-byte tag over encoded AD ||
/// ciphertext"*.
///
/// **Obligations.** [`Self::verify`] must compare in constant time and must
/// not short-circuit on the first differing byte. The tag is never truncated.
/// Doc 23 requires the MAC be verified *before* CBC and padding are touched,
/// which is the caller's sequencing duty, not the provider's.
pub trait MacProvider {
    /// Tag length, 32 bytes. Never truncated.
    const TAG_LEN: usize = TAG_LEN;
    /// MAC key length, 32 bytes.
    const KEY_LEN: usize = MAC_KEY_LEN;

    /// `HMAC-SHA256(key, message)`.
    fn hmac_sha256(&self, key: &[u8], message: &[u8]) -> LabResult<[u8; TAG_LEN]>;

    /// Verify a tag in constant time.
    ///
    /// Must return [`crate::LabError::AuthenticationFailed`] on mismatch and
    /// must not reveal where the comparison diverged.
    fn verify(&self, key: &[u8], message: &[u8], tag: &[u8; TAG_LEN]) -> LabResult<()>;
}

/// AES-256-CBC with PKCS#7 padding.
///
/// Doc 23, Encryption row: *"first 32 AES-256-CBC key, next 32 HMAC-SHA256
/// key, last 16 IV; PKCS#7 block 16"*. Decryption row: *"verify MAC before
/// CBC/padding; one `AuthenticationFailed` outward class, no plaintext on any
/// error"*.
///
/// **Obligations.** No padding oracle: an invalid padding and an invalid MAC
/// must be indistinguishable to the caller, and no plaintext — not even a
/// partial buffer — may be released on any error. Constant-time rejection is
/// listed by doc 23 as a gate on provider selection, not something a wrapper
/// can add afterwards. The IV comes from the encryption KDF and is never
/// chosen by the provider.
pub trait BlockCipherProvider {
    /// Cipher key length, 32 bytes.
    const KEY_LEN: usize = CIPHER_KEY_LEN;
    /// IV length, 16 bytes.
    const IV_LEN: usize = IV_LEN;

    /// Encrypt with PKCS#7 padding. Output is block-aligned and nonempty.
    fn cbc_pkcs7_encrypt(
        &self,
        key: &[u8; CIPHER_KEY_LEN],
        iv: &[u8; IV_LEN],
        plaintext: &[u8],
    ) -> LabResult<Vec<u8>>;

    /// Decrypt and unpad. Must release nothing on any failure.
    fn cbc_pkcs7_decrypt(
        &self,
        key: &[u8; CIPHER_KEY_LEN],
        iv: &[u8; IV_LEN],
        ciphertext: &[u8],
    ) -> LabResult<Vec<u8>>;
}

/// The full set of providers a DR-LAB1 session needs.
///
/// Bundled so a session is parameterised by one type rather than four, and so
/// "no provider is admitted" is a single statement rather than four.
pub trait Providers {
    /// X25519.
    type Dh: DhProvider;
    /// HKDF-SHA256.
    type Kdf: KdfProvider;
    /// HMAC-SHA256.
    type Mac: MacProvider;
    /// AES-256-CBC + PKCS#7.
    type Cipher: BlockCipherProvider;

    /// The key-agreement provider.
    fn dh(&self) -> &Self::Dh;
    /// The KDF provider.
    fn kdf(&self) -> &Self::Kdf;
    /// The MAC provider.
    fn mac(&self) -> &Self::Mac;
    /// The block-cipher provider.
    fn cipher(&self) -> &Self::Cipher;
}
