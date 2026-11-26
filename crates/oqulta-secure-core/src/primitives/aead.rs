//! Authenticated encryption: ChaCha20-Poly1305 (RFC 8439).
//!
//! 256-bit key, 96-bit nonce, 128-bit tag appended to the ciphertext. The
//! nonce is a typed value the caller must construct explicitly; this layer
//! never generates one, because nonce discipline (a counter from a ratchet,
//! never a random draw on a long-lived key) belongs to the protocol layer.

use alloc::vec::Vec;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;

use crate::error::{check_len, Error, Result};
use crate::primitives::secret::SecretBytes;

/// Key size in bytes.
pub const KEY_LEN: usize = 32;
/// Nonce size in bytes.
pub const NONCE_LEN: usize = 12;
/// Authentication tag size in bytes.
pub const TAG_LEN: usize = 16;

/// A ChaCha20-Poly1305 key.
pub type AeadKey = SecretBytes<KEY_LEN>;

/// A 96-bit nonce. Not secret, but typed so it cannot be confused with a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nonce([u8; NONCE_LEN]);

impl Nonce {
    /// Wrap raw nonce bytes.
    #[must_use]
    pub const fn new(bytes: [u8; NONCE_LEN]) -> Self {
        Self(bytes)
    }

    /// Build a nonce from a 32-bit prefix and a 64-bit counter, both
    /// big-endian: `prefix || counter`. This is the shape a ratchet uses.
    #[must_use]
    pub fn from_counter(prefix: u32, counter: u64) -> Self {
        let mut n = [0u8; NONCE_LEN];
        n[..4].copy_from_slice(&prefix.to_be_bytes());
        n[4..].copy_from_slice(&counter.to_be_bytes());
        Self(n)
    }

    /// Parse from a slice, rejecting any length other than [`NONCE_LEN`].
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        check_len(NONCE_LEN, bytes.len())?;
        let mut n = [0u8; NONCE_LEN];
        n.copy_from_slice(bytes);
        Ok(Self(n))
    }

    /// Raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; NONCE_LEN] {
        &self.0
    }
}

/// A monotonic nonce source: the disciplined way to drive
/// [`Nonce::from_counter`].
///
/// RFC 8439 makes nonce uniqueness per key an absolute requirement. Two
/// messages sealed under one key and one nonce leak the XOR of their
/// plaintexts and allow the Poly1305 one-time key to be recovered, so a
/// repeat breaks confidentiality *and* authentication. [`Nonce::from_counter`]
/// can express any `(prefix, counter)` pair, including one already used; this
/// type is the discipline around it.
///
/// Guarantees:
///
/// * **Distinct.** The counter advances by exactly one per issue and never
///   rewinds, so no two nonces from one `MessageCounter` are equal.
/// * **Fails closed at exhaustion.** [`Self::checked_next`] refuses at
///   `u64::MAX` with [`Error::Replay`] instead of wrapping to zero, and stays
///   refused for every later call.
/// * **Cannot be duplicated.** `MessageCounter` is deliberately neither
///   `Clone` nor `Copy`: a copied counter is two counters issuing the same
///   nonces, which is precisely the failure this type exists to prevent.
///
/// What it deliberately does **not** do: it selects no ratchet, chain
/// structure, key schedule or retention policy, and it exposes no setter.
/// Restoring a counter across a restart is a protocol-state question — which
/// key, which chain, committed where — owned by the future ratchet and by the
/// [`crate::store`] contract's persist-before-release rule, not by a
/// primitive. No protocol profile is chosen or implied here.
#[derive(Debug)]
pub struct MessageCounter {
    prefix: u32,
    next: u64,
}

impl MessageCounter {
    /// A fresh counter for `prefix`, positioned at 0.
    #[must_use]
    pub const fn new(prefix: u32) -> Self {
        Self { prefix, next: 0 }
    }

    /// Test-only (`test-support` feature): a counter positioned at `next`.
    /// There is no safe general rule for choosing a starting position, so a
    /// default build does not expose one; restoring a counter is the
    /// ratchet's and the store's problem, not a primitive's.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn at(prefix: u32, next: u64) -> Self {
        Self { prefix, next }
    }

    /// The prefix every nonce from this counter carries.
    #[must_use]
    pub const fn prefix(&self) -> u32 {
        self.prefix
    }

    /// The counter value the next [`Self::checked_next`] would issue.
    #[must_use]
    pub const fn position(&self) -> u64 {
        self.next
    }

    /// Whether the counter has no value left to issue.
    #[must_use]
    pub const fn is_exhausted(&self) -> bool {
        self.next == u64::MAX
    }

    /// Issue the nonce for the current position and advance by one.
    ///
    /// Returns [`Error::Replay`] once the counter is exhausted, leaving the
    /// position unchanged; `u64::MAX` is never issued, because issuing it
    /// would leave no room to advance without repeating a nonce.
    pub fn checked_next(&mut self) -> Result<Nonce> {
        if self.is_exhausted() {
            return Err(Error::Replay);
        }
        let nonce = Nonce::from_counter(self.prefix, self.next);
        self.next += 1;
        Ok(nonce)
    }
}

/// Encrypt `plaintext` under `key`/`nonce`, authenticating `aad`.
///
/// Returns `ciphertext || tag`, which is `plaintext.len() + TAG_LEN` bytes.
/// The only failure is [`Error::InputTooLong`], for inputs beyond the RFC 8439
/// limit (`2^32 - 1` blocks of 64 bytes); there is no panic path.
pub fn seal(key: &AeadKey, nonce: &Nonce, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(key.expose().into());
    cipher
        .encrypt(
            nonce.as_bytes().into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::InputTooLong)
}

/// Encrypt under a nonce taken from `counter`, which is advanced.
///
/// The disciplined path, and the reason it exists: [`seal`] takes a [`Nonce`]
/// the caller built, and [`Nonce::from_counter`] can name a pair that has
/// already been used. One repeated `(key, nonce)` pair under
/// ChaCha20-Poly1305 leaks the XOR of the two plaintexts and the Poly1305
/// one-time key, so it breaks confidentiality and authentication together.
/// Here the nonce cannot be chosen: it comes from a [`MessageCounter`], which
/// is not `Clone`, cannot be positioned in a default build, and never issues
/// a value twice.
///
/// Returns the nonce actually used, since the receiver needs it.
///
/// **A failed encryption burns the position.** The counter is advanced before
/// the cipher runs, so a caller that retries after [`Error::InputTooLong`]
/// gets the *next* nonce, never the one that failed. Burning a nonce costs
/// one of 2^64 values; reusing one is catastrophic, so the asymmetry decides
/// it. [`Error::Replay`] at exhaustion leaves the position unchanged.
///
/// What this does **not** provide, explicitly: nothing here survives a
/// restart. A `MessageCounter` cannot be reconstructed at a position in a
/// default build, so a process that dies cannot resume one at all — the
/// absence of a resumption API is what prevents reuse across a restart, not
/// any durability property. Persisting a counter, and the persist-before-
/// release rule that would have to govern it, belong to the session store and
/// the unratified protocol layer (R5), not to a primitive.
pub fn seal_counted(
    key: &AeadKey,
    counter: &mut MessageCounter,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Nonce, Vec<u8>)> {
    let nonce = counter.checked_next()?;
    let ciphertext = seal(key, &nonce, aad, plaintext)?;
    Ok((nonce, ciphertext))
}

/// Decrypt and verify `ciphertext || tag` under `key`/`nonce` with `aad`.
///
/// Every failure, including a ciphertext shorter than one tag, is reported
/// as [`Error::AuthenticationFailed`] so the caller cannot distinguish a bad tag
/// from a truncated message.
pub fn open(key: &AeadKey, nonce: &Nonce, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    if ciphertext.len() < TAG_LEN {
        return Err(Error::AuthenticationFailed);
    }
    let cipher = ChaCha20Poly1305::new(key.expose().into());
    cipher
        .decrypt(
            nonce.as_bytes().into(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::AuthenticationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> AeadKey {
        SecretBytes::new([0x42u8; KEY_LEN])
    }

    #[test]
    fn round_trip() {
        let n = Nonce::from_counter(7, 1);
        let ct = seal(&key(), &n, b"aad", b"hello").unwrap();
        assert_eq!(ct.len(), 5 + TAG_LEN);
        assert_eq!(open(&key(), &n, b"aad", &ct).unwrap(), b"hello");
    }

    #[test]
    fn tamper_detected() {
        let n = Nonce::from_counter(0, 0);
        let mut ct = seal(&key(), &n, b"", b"payload").unwrap();
        ct[0] ^= 1;
        assert_eq!(open(&key(), &n, b"", &ct), Err(Error::AuthenticationFailed));
    }

    #[test]
    fn wrong_aad_detected() {
        let n = Nonce::from_counter(0, 0);
        let ct = seal(&key(), &n, b"a", b"payload").unwrap();
        assert_eq!(
            open(&key(), &n, b"b", &ct),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn wrong_nonce_detected() {
        let ct = seal(&key(), &Nonce::from_counter(0, 1), b"", b"payload").unwrap();
        assert_eq!(
            open(&key(), &Nonce::from_counter(0, 2), b"", &ct),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn short_ciphertext_is_decryption_failure() {
        let n = Nonce::from_counter(0, 0);
        assert_eq!(
            open(&key(), &n, b"", &[0u8; TAG_LEN - 1]),
            Err(Error::AuthenticationFailed)
        );
        assert_eq!(open(&key(), &n, b"", &[]), Err(Error::AuthenticationFailed));
    }

    #[test]
    fn nonce_counter_layout_is_big_endian() {
        let n = Nonce::from_counter(0x0102_0304, 0x0506_0708_090a_0b0c);
        assert_eq!(n.as_bytes(), &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    }

    #[test]
    fn counter_issues_every_value_once_and_advances_by_one() {
        let mut c = MessageCounter::new(0xDEAD_BEEF);
        assert_eq!(c.prefix(), 0xDEAD_BEEF);
        assert_eq!(c.position(), 0);
        for expected in 0u64..1000 {
            let n = c.checked_next().unwrap();
            assert_eq!(n, Nonce::from_counter(0xDEAD_BEEF, expected));
            assert_eq!(c.position(), expected + 1);
        }
    }

    #[test]
    fn counter_wrap_is_replay_error() {
        let mut c = MessageCounter::at(3, u64::MAX);
        assert!(c.is_exhausted());
        assert_eq!(c.checked_next(), Err(Error::Replay));
        // Exhaustion is permanent and does not move the position, so a
        // retrying caller can never be handed nonce zero again.
        assert_eq!(c.checked_next(), Err(Error::Replay));
        assert_eq!(c.position(), u64::MAX);
    }

    #[test]
    fn counter_issues_the_last_usable_value_then_refuses() {
        let mut c = MessageCounter::at(0, u64::MAX - 1);
        assert!(!c.is_exhausted());
        assert_eq!(
            c.checked_next().unwrap(),
            Nonce::from_counter(0, u64::MAX - 1)
        );
        assert!(c.is_exhausted());
        assert_eq!(c.checked_next(), Err(Error::Replay));
    }

    #[test]
    fn reused_nonce_leaks_the_plaintext_xor_which_is_why_the_counter_exists() {
        // Not a test of `seal`: a demonstration of the hazard `MessageCounter`
        // removes. One key, one nonce, two plaintexts -> the ciphertexts' XOR
        // is the plaintexts' XOR, so either plaintext reveals the other.
        let n = Nonce::from_counter(0, 7);
        let a = b"attack at dawn!!";
        let b = b"retreat at dusk?";
        let ca = seal(&key(), &n, b"", a).unwrap();
        let cb = seal(&key(), &n, b"", b).unwrap();
        for i in 0..a.len() {
            assert_eq!(ca[i] ^ cb[i], a[i] ^ b[i], "keystream reuse at byte {i}");
        }
        // Two nonces from one counter never collide, so the same two
        // plaintexts no longer relate.
        let mut c = MessageCounter::new(0);
        let (n0, n1) = (c.checked_next().unwrap(), c.checked_next().unwrap());
        assert_ne!(n0, n1);
        let da = seal(&key(), &n0, b"", a).unwrap();
        let db = seal(&key(), &n1, b"", b).unwrap();
        assert!(
            (0..a.len()).any(|i| da[i] ^ db[i] != a[i] ^ b[i]),
            "distinct nonces still produced a reusable keystream"
        );
    }

    #[test]
    fn seal_counted_never_reuses_a_nonce_and_round_trips() {
        let mut c = MessageCounter::new(9);
        let mut seen = alloc::vec::Vec::new();
        for i in 0..64u8 {
            let pt = [i; 8];
            let (n, ct) = seal_counted(&key(), &mut c, b"ad", &pt).unwrap();
            assert!(!seen.contains(&n), "nonce {n:?} issued twice");
            seen.push(n);
            assert_eq!(open(&key(), &n, b"ad", &ct).unwrap(), pt);
        }
        assert_eq!(c.position(), 64);
    }

    #[test]
    fn seal_counted_refuses_an_exhausted_counter_without_moving_it() {
        let mut c = MessageCounter::at(1, u64::MAX);
        assert_eq!(seal_counted(&key(), &mut c, b"", b"x"), Err(Error::Replay));
        assert_eq!(
            c.position(),
            u64::MAX,
            "a refusal must not move the position"
        );
        // Permanent: a retrying caller is never handed nonce zero.
        assert_eq!(seal_counted(&key(), &mut c, b"", b"x"), Err(Error::Replay));
    }

    #[test]
    fn a_failed_encryption_burns_the_position_rather_than_risking_reuse() {
        // The last usable value is issued, so the counter is exhausted
        // afterwards whether or not the cipher succeeded.
        let mut c = MessageCounter::at(2, u64::MAX - 1);
        let (n, _) = seal_counted(&key(), &mut c, b"", b"ok").unwrap();
        assert_eq!(n, Nonce::from_counter(2, u64::MAX - 1));
        assert!(c.is_exhausted());
        assert_eq!(
            seal_counted(&key(), &mut c, b"", b"again"),
            Err(Error::Replay)
        );
    }

    #[test]
    fn nonce_from_slice_checks_length() {
        assert_eq!(
            Nonce::from_slice(&[0u8; 11]),
            Err(Error::InvalidLength {
                expected: 12,
                actual: 11
            })
        );
        assert!(Nonce::from_slice(&[0u8; 12]).is_ok());
    }
}
