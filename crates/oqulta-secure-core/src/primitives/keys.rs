//! Asymmetric keys.
//!
//! * [`IdentityKeyPair`] / [`IdentityPublicKey`]: Ed25519 (RFC 8032) signing
//!   keys. Long-term device identity; signs prekeys and authorisation records.
//! * [`DhKeyPair`] / [`DhPublicKey`]: X25519 (RFC 7748) agreement keys. Used
//!   for signed prekeys, one-time prekeys, ephemeral handshake keys and the
//!   Diffie-Hellman ratchet.
//!
//! Secret halves zeroize on drop and redact in `Debug`. Public halves are
//! plain 32-byte values with explicit, length-checked encode/decode.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use ed25519_dalek::Signer;
use rand_core::CryptoRngCore;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{check_len, Error, Result};

/// Length of an encoded public key (both algorithms), in bytes.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Length of a secret key seed (both algorithms), in bytes.
pub const SECRET_KEY_LEN: usize = 32;
/// Length of an Ed25519 signature, in bytes.
pub const SIGNATURE_LEN: usize = 64;

// ---------------------------------------------------------------- Ed25519

/// An Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdentityPublicKey([u8; PUBLIC_KEY_LEN]);

impl IdentityPublicKey {
    /// Decode and validate a 32-byte Ed25519 public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        check_len(PUBLIC_KEY_LEN, bytes.len())?;
        let mut arr = [0u8; PUBLIC_KEY_LEN];
        arr.copy_from_slice(bytes);
        // Validate the point decodes; a key that does not is rejected now,
        // not at first verification.
        ed25519_dalek::VerifyingKey::from_bytes(&arr).map_err(|_| Error::InvalidPublicKey)?;
        Ok(Self(arr))
    }

    /// Encoded form.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0
    }

    /// Verify `signature` over `message`.
    ///
    /// Uses strict verification (rejects non-canonical `S` and small-order
    /// `R`), so a signature is either valid or [`Error::InvalidSignature`].
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<()> {
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&self.0)
            .map_err(|_| Error::InvalidPublicKey)?;
        let sig = ed25519_dalek::Signature::from_bytes(&signature.0);
        vk.verify_strict(message, &sig)
            .map_err(|_| Error::InvalidSignature)
    }
}

impl fmt::Debug for IdentityPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdentityPublicKey({})", hex_prefix(&self.0))
    }
}

/// An Ed25519 signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Signature([u8; SIGNATURE_LEN]);

impl Signature {
    /// Decode a 64-byte signature. Validity is only known at `verify` time.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        check_len(SIGNATURE_LEN, bytes.len())?;
        let mut arr = [0u8; SIGNATURE_LEN];
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }

    /// Encoded form.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; SIGNATURE_LEN] {
        self.0
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({})", hex_prefix(&self.0))
    }
}

/// An Ed25519 signing key pair.
///
/// The derive states intent; `ed25519_dalek::SigningKey` already carries its
/// own zeroizing `Drop` and the marker trait. See [`DhKeyPair`] for the
/// X25519 side and for the limits of what either derive proves.
#[derive(ZeroizeOnDrop)]
pub struct IdentityKeyPair {
    signing: ed25519_dalek::SigningKey,
}

impl IdentityKeyPair {
    /// Generate from a CSPRNG.
    pub fn generate(rng: &mut impl CryptoRngCore) -> Self {
        Self {
            signing: ed25519_dalek::SigningKey::generate(rng),
        }
    }

    /// Reconstruct from a 32-byte seed (RFC 8032 "secret key").
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        check_len(SECRET_KEY_LEN, seed.len())?;
        let mut arr = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        arr.copy_from_slice(seed);
        Ok(Self {
            signing: ed25519_dalek::SigningKey::from_bytes(&arr),
        })
    }

    /// The 32-byte seed. Crate-private: secret material leaves the crate only
    /// through [`Self::export`], wrapped by the platform's key store.
    #[must_use]
    pub(crate) fn seed(&self) -> Zeroizing<[u8; SECRET_KEY_LEN]> {
        Zeroizing::new(self.signing.to_bytes())
    }

    /// Public half.
    #[must_use]
    pub fn public(&self) -> IdentityPublicKey {
        IdentityPublicKey(self.signing.verifying_key().to_bytes())
    }

    /// Sign `message`. Deterministic per RFC 8032.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Signature {
        Signature(self.signing.sign(message).to_bytes())
    }

    /// Export for persistence, wrapped by the platform's [`KeyWrap`].
    /// The plaintext seed never leaves this function unwrapped, and the
    /// wrapped plaintext carries the key kind so it is authenticated too.
    pub fn export(&self, wrap: &impl KeyWrap) -> Result<WrappedKey> {
        let seed = self.seed();
        WrappedKey::seal(wrap, KeyKind::Identity, &seed)
    }

    /// Reconstruct from a [`WrappedKey`] produced by [`Self::export`].
    /// Refuses a blob whose authenticated inner kind is not `Identity`,
    /// whatever the outer (unauthenticated) `kind` field says.
    pub fn import(wrap: &impl KeyWrap, key: &WrappedKey) -> Result<Self> {
        let seed = key.open(wrap, KeyKind::Identity)?;
        Self::from_seed(seed.as_ref())
    }
}

impl fmt::Debug for IdentityKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "IdentityKeyPair {{ public: {:?}, secret: [REDACTED] }}",
            self.public()
        )
    }
}

// ---------------------------------------------------------------- X25519

/// An X25519 public key (Montgomery u-coordinate).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DhPublicKey([u8; PUBLIC_KEY_LEN]);

impl DhPublicKey {
    /// Decode a 32-byte X25519 public key.
    ///
    /// Any 32 bytes decode (RFC 7748 masks the high bit); small-order inputs
    /// are caught at agreement time by the all-zero shared-secret check.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        check_len(PUBLIC_KEY_LEN, bytes.len())?;
        let mut arr = [0u8; PUBLIC_KEY_LEN];
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }

    /// Encoded form.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0
    }
}

impl fmt::Debug for DhPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DhPublicKey({})", hex_prefix(&self.0))
    }
}

/// The 32-byte output of an X25519 agreement. Zeroizes on drop.
pub type SharedSecret = crate::primitives::secret::SecretBytes<32>;

/// An X25519 agreement key pair.
///
/// The `ZeroizeOnDrop` derive states intent at the type level. It is **not**
/// what erases the scalar: `x25519_dalek::StaticSecret` carries
/// `#[cfg_attr(feature = "zeroize", zeroize(drop))]`, so `derive(Zeroize)`
/// generates its `Drop`, and that drop glue is transitive — a container
/// owning one acquires it without deriving anything. The scalar was erased
/// before this derive existed and is erased now.
///
/// An earlier revision of this comment claimed the opposite, on the strength
/// of a `grep` for `impl Drop for StaticSecret` that found nothing because
/// the implementation is macro-generated, together with a comment at
/// `x25519.rs:27` that describes `PublicKey` rather than the secret type.
/// Corrected 2026-10-18 after the reviewer's SB-A2.
/// `both_dalek_secrets_have_drop_glue_and_neither_needs_our_derive` pins the
/// real property with `needs_drop`, which answers for generated glue as well
/// as a hand-written `Drop`.
///
/// Scope: that establishes generated cleanup machinery only. It is not
/// evidence of physical erasure and says nothing about swap, crash dumps, or
/// copies the allocator or OS may retain.
#[derive(ZeroizeOnDrop)]
pub struct DhKeyPair {
    secret: x25519_dalek::StaticSecret,
}

impl DhKeyPair {
    /// Generate from a CSPRNG.
    pub fn generate(rng: &mut impl CryptoRngCore) -> Self {
        Self {
            secret: x25519_dalek::StaticSecret::random_from_rng(rng),
        }
    }

    /// Reconstruct from 32 secret bytes. Clamping is applied by the
    /// implementation per RFC 7748 §5.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        check_len(SECRET_KEY_LEN, bytes.len())?;
        let mut arr = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        arr.copy_from_slice(bytes);
        Ok(Self {
            secret: x25519_dalek::StaticSecret::from(*arr),
        })
    }

    /// The secret scalar bytes. Crate-private: see [`Self::export`].
    #[must_use]
    pub(crate) fn to_bytes(&self) -> Zeroizing<[u8; SECRET_KEY_LEN]> {
        Zeroizing::new(self.secret.to_bytes())
    }

    /// Public half.
    #[must_use]
    pub fn public(&self) -> DhPublicKey {
        DhPublicKey(x25519_dalek::PublicKey::from(&self.secret).to_bytes())
    }

    /// X25519 agreement with `their_public`.
    ///
    /// Fails with [`Error::InvalidPublicKey`] when the result is all zero,
    /// which happens exactly when `their_public` is a small-order point.
    /// Protocol layers must treat that as an attack, not a retry.
    pub fn agree(&self, their_public: &DhPublicKey) -> Result<SharedSecret> {
        let pk = x25519_dalek::PublicKey::from(their_public.0);
        let ss = self.secret.diffie_hellman(&pk);
        if !ss.was_contributory() {
            return Err(Error::InvalidPublicKey);
        }
        Ok(SharedSecret::new(ss.to_bytes()))
    }

    /// Export for persistence, wrapped by the platform's [`KeyWrap`]; the
    /// key kind is inside the authenticated plaintext.
    pub fn export(&self, wrap: &impl KeyWrap) -> Result<WrappedKey> {
        let sk = self.to_bytes();
        WrappedKey::seal(wrap, KeyKind::Agreement, &sk)
    }

    /// Reconstruct from a [`WrappedKey`] produced by [`Self::export`].
    /// Refuses a blob whose authenticated inner kind is not `Agreement`.
    pub fn import(wrap: &impl KeyWrap, key: &WrappedKey) -> Result<Self> {
        let sk = key.open(wrap, KeyKind::Agreement)?;
        Self::from_bytes(sk.as_ref())
    }
}

// ---------------------------------------------------------------- wrapping

/// Which secret a [`WrappedKey`] holds.
///
/// KW-01 (design record 26): the kind is bound
/// **inside** the authenticated envelope the platform wraps, as an algorithm
/// tag and a purpose tag that must form an admitted pair. The outer
/// [`WrappedKey::kind`] field is an untrusted routing hint; import requires
/// the authenticated inner tags, the exact envelope grammar and the outer
/// hint to all agree with what the importer expects before any key is built.
/// This closes a reviewed weakness: an Ed25519
/// seed can no longer be imported as an X25519 scalar by relabelling stored
/// metadata. It binds the generic primitive kind only; account, device,
/// key-slot and role binding are a separate, still-blocked platform contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KeyKind {
    /// Ed25519 identity seed (algorithm 1, purpose 1: generic signing).
    Identity = 1,
    /// X25519 agreement scalar (algorithm 2, purpose 2: generic agreement).
    Agreement = 2,
}

impl KeyKind {
    pub(crate) const fn algorithm(self) -> u8 {
        self as u8
    }
    pub(crate) const fn purpose(self) -> u8 {
        self as u8
    }
}

/// KW-01 envelope magic.
pub const KEY_WRAP_MAGIC: [u8; 4] = *b"OQKW";
/// KW-01 envelope revision.
pub const KEY_WRAP_REVISION: u8 = 1;
/// KW-01 envelope length: `OQKW(4) || rev(1) || algorithm(1) || purpose(1) ||
/// secret_len u16 BE (2) || secret(32)`.
pub const KEY_WRAP_ENVELOPE_LEN: usize = 41;
/// Big-endian `secret_len` field: always 32.
const KEY_WRAP_SECRET_LEN_BE: [u8; 2] = [0x00, 0x20];

/// A secret key as it leaves the crate: the platform's authenticated
/// wrapping of a KW-01 envelope. The crate never inspects `blob` except
/// through [`KeyWrap::unwrap`].
///
/// `blob` is not plaintext key material — the platform has wrapped it — but it
/// is the **at-rest form of a private key**, so it is treated as secret here:
/// it redacts in `Debug` and zeroizes on drop. A wrapped blob in a log line
/// becomes the key the moment the wrapping key is compromised, and this crate
/// promises in its own module documentation that "every secret is a typed
/// newtype that zeroizes on drop and redacts itself in `Debug` output".
/// Until 2026-10-18 this type derived `Debug` and met neither half of that:
/// `{:?}` printed the whole 57-byte blob. That blob is the *wrapped* form, so
/// its disclosure is not disclosure of plaintext private-key bytes; it is the
/// at-rest ciphertext, dangerous once the wrapping key is compromised (review
/// finding SB-A2, narrowing an earlier overbroad claim).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct WrappedKey {
    /// Routing hint only. Not trusted on import: the authenticated tags
    /// inside the envelope are what is checked, and they must match this.
    #[zeroize(skip)]
    pub kind: KeyKind,
    /// Platform-wrapped ciphertext of the 41-byte envelope.
    pub blob: Vec<u8>,
}

impl fmt::Debug for WrappedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `write!` ignores the alternate flag, so `{:#?}` cannot route around
        // this the way a derived implementation's field-by-field form would.
        write!(
            f,
            "WrappedKey {{ kind: {:?}, blob: [REDACTED; {} bytes] }}",
            self.kind,
            self.blob.len()
        )
    }
}

impl WrappedKey {
    fn seal(wrap: &impl KeyWrap, kind: KeyKind, secret: &[u8; SECRET_KEY_LEN]) -> Result<Self> {
        let mut env = Zeroizing::new([0u8; KEY_WRAP_ENVELOPE_LEN]);
        env[0..4].copy_from_slice(&KEY_WRAP_MAGIC);
        env[4] = KEY_WRAP_REVISION;
        env[5] = kind.algorithm();
        env[6] = kind.purpose();
        env[7..9].copy_from_slice(&KEY_WRAP_SECRET_LEN_BE);
        env[9..].copy_from_slice(secret);
        Ok(Self {
            kind,
            blob: wrap.wrap(env.as_ref())?,
        })
    }

    /// Authenticated unwrap, then exact-grammar check against `expected`.
    /// Every envelope mismatch is `InvalidInput` (never a detail that could
    /// act as an oracle); an unwrap failure propagates the wrapper's
    /// `AuthenticationFailed`. The outer hint must equal `expected` too.
    fn open(
        &self,
        wrap: &impl KeyWrap,
        expected: KeyKind,
    ) -> Result<Zeroizing<[u8; SECRET_KEY_LEN]>> {
        if self.kind != expected {
            return Err(Error::InvalidInput);
        }
        let env = wrap.unwrap(&self.blob)?;
        if env.len() != KEY_WRAP_ENVELOPE_LEN
            || env[0..4] != KEY_WRAP_MAGIC
            || env[4] != KEY_WRAP_REVISION
            || env[5] != expected.algorithm()
            || env[6] != expected.purpose()
            || env[7..9] != KEY_WRAP_SECRET_LEN_BE
        {
            return Err(Error::InvalidInput);
        }
        let mut secret = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        secret.copy_from_slice(&env[9..]);
        Ok(secret)
    }
}

/// The platform's key-wrapping boundary (Android Keystore, iOS Secure
/// Enclave / Keychain, a `WebCrypto` non-extractable key, or an HSM).
///
/// The core supplies plaintext secrets to `wrap` and expects `unwrap` to
/// return them; it never persists plaintext itself. Implementations must be
/// authenticated: a tampered blob must fail `unwrap`, never return garbage.
/// The core binds the key kind inside the plaintext it hands to `wrap`, so a
/// wrapper that authenticates its plaintext automatically authenticates the
/// kind; a wrapper that only encrypts without authentication is not
/// acceptable.
pub trait KeyWrap {
    /// Wrap `secret` into an opaque, authenticated blob.
    fn wrap(&self, secret: &[u8]) -> Result<Vec<u8>>;
    /// Unwrap a blob produced by [`Self::wrap`]. Returns zeroizing bytes.
    fn unwrap(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
}

impl fmt::Debug for DhKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DhKeyPair {{ public: {:?}, secret: [REDACTED] }}",
            self.public()
        )
    }
}

/// First four bytes as lowercase hex plus an ellipsis, for Debug output of
/// public values only.
fn hex_prefix(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(10);
    for b in bytes.iter().take(4) {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0f)] as char);
    }
    s.push('…');
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::rng::OsRng;
    use alloc::format;
    use alloc::vec::Vec;

    #[test]
    fn identity_sign_verify_round_trip() {
        let kp = IdentityKeyPair::generate(&mut OsRng);
        let sig = kp.sign(b"prekey bundle");
        assert_eq!(kp.public().verify(b"prekey bundle", &sig), Ok(()));
        assert_eq!(
            kp.public().verify(b"prekey bundlf", &sig),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn identity_seed_round_trip() {
        let kp = IdentityKeyPair::generate(&mut OsRng);
        let seed = kp.seed();
        let again = IdentityKeyPair::from_seed(seed.as_ref()).unwrap();
        assert_eq!(kp.public(), again.public());
    }

    #[test]
    fn identity_public_key_length_checked() {
        assert_eq!(
            IdentityPublicKey::from_bytes(&[0u8; 31]).unwrap_err(),
            Error::InvalidLength {
                expected: 32,
                actual: 31
            }
        );
        assert_eq!(
            Signature::from_bytes(&[0u8; 63]).unwrap_err(),
            Error::InvalidLength {
                expected: 64,
                actual: 63
            }
        );
    }

    #[test]
    fn dh_agreement_is_symmetric() {
        let a = DhKeyPair::generate(&mut OsRng);
        let b = DhKeyPair::generate(&mut OsRng);
        let ab = a.agree(&b.public()).unwrap();
        let ba = b.agree(&a.public()).unwrap();
        assert_eq!(ab, ba);
    }

    #[test]
    fn dh_rejects_small_order_point() {
        let a = DhKeyPair::generate(&mut OsRng);
        // The identity point (u = 0) has order 1; agreement yields all zeros.
        let zero = DhPublicKey::from_bytes(&[0u8; 32]).unwrap();
        assert_eq!(a.agree(&zero).unwrap_err(), Error::InvalidPublicKey);
        // u = 1 is also small order.
        let mut one = [0u8; 32];
        one[0] = 1;
        let one = DhPublicKey::from_bytes(&one).unwrap();
        assert_eq!(a.agree(&one).unwrap_err(), Error::InvalidPublicKey);
    }

    #[test]
    fn dh_secret_round_trip() {
        let a = DhKeyPair::generate(&mut OsRng);
        let again = DhKeyPair::from_bytes(a.to_bytes().as_ref()).unwrap();
        assert_eq!(a.public(), again.public());
    }

    /// Test-only wrapper: ChaCha20-Poly1305 under a fixed key with a fixed
    /// nonce prefix and a per-call counter. Exists to exercise the boundary;
    /// it is not a key store and is compiled only for tests.
    struct TestWrap;

    impl KeyWrap for TestWrap {
        fn wrap(&self, secret: &[u8]) -> Result<Vec<u8>> {
            let key = crate::primitives::aead::AeadKey::new([0x77u8; 32]);
            let mut nonce = [0u8; 12];
            crate::primitives::rng::fill_random(&mut nonce);
            let mut out = nonce.to_vec();
            out.extend(crate::primitives::aead::seal(
                &key,
                &crate::primitives::aead::Nonce::new(nonce),
                b"wrap",
                secret,
            )?);
            Ok(out)
        }
        fn unwrap(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
            let key = crate::primitives::aead::AeadKey::new([0x77u8; 32]);
            let (nonce, ct) = blob.split_at_checked(12).ok_or(Error::Malformed)?;
            let nonce = crate::primitives::aead::Nonce::from_slice(nonce)?;
            Ok(Zeroizing::new(crate::primitives::aead::open(
                &key, &nonce, b"wrap", ct,
            )?))
        }
    }

    #[test]
    fn identity_export_import_round_trip() {
        let kp = IdentityKeyPair::generate(&mut OsRng);
        let wrapped = kp.export(&TestWrap).unwrap();
        assert_eq!(wrapped.kind, KeyKind::Identity);
        assert!(!wrapped.blob.windows(32).any(|w| w == kp.seed().as_ref()));
        let again = IdentityKeyPair::import(&TestWrap, &wrapped).unwrap();
        assert_eq!(kp.public(), again.public());
    }

    #[test]
    fn dh_export_import_round_trip() {
        let kp = DhKeyPair::generate(&mut OsRng);
        let wrapped = kp.export(&TestWrap).unwrap();
        assert_eq!(wrapped.kind, KeyKind::Agreement);
        let again = DhKeyPair::import(&TestWrap, &wrapped).unwrap();
        assert_eq!(kp.public(), again.public());
    }

    #[test]
    fn import_refuses_wrong_kind_and_tampered_blob() {
        let id = IdentityKeyPair::generate(&mut OsRng);
        let wrapped = id.export(&TestWrap).unwrap();
        assert_eq!(
            DhKeyPair::import(&TestWrap, &wrapped).unwrap_err(),
            Error::InvalidInput
        );
        let mut tampered = wrapped.clone();
        let last = tampered.blob.len() - 1;
        tampered.blob[last] ^= 1;
        assert_eq!(
            IdentityKeyPair::import(&TestWrap, &tampered).unwrap_err(),
            Error::AuthenticationFailed
        );
    }

    /// Zeroization of the two key pairs is **delegated** to their inner dalek
    /// types rather than implemented here: `IdentityKeyPair` and `DhKeyPair`
    /// cannot derive `Zeroize`, because `ed25519_dalek::SigningKey` does not
    /// implement it. That delegation is only a safe answer if the inner types
    /// really do erase themselves, so it is asserted at compile time here —
    /// the one place in the build where those types can be named.
    ///
    /// A future refactor that replaced either field with a plain `[u8; 32]`
    /// would leave this assertion passing while erasing nothing, so the
    /// integration test `secret_boundary.rs` additionally pins which types
    /// carry their own `ZeroizeOnDrop`.
    #[test]
    fn both_dalek_secrets_have_drop_glue_and_neither_needs_our_derive() {
        use core::mem::needs_drop;

        // Containers with no `Drop` and no derive of their own, used below to
        // show that drop glue is transitive. Declared up front: items must
        // precede statements.
        struct PlainDh(#[allow(dead_code)] x25519_dalek::StaticSecret);
        struct PlainEd(#[allow(dead_code)] ed25519_dalek::SigningKey);
        const fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

        // CORRECTION. An earlier
        // version of this test and its surrounding documentation claimed that
        // `x25519_dalek::StaticSecret` had no `Drop` and that `DhKeyPair`
        // therefore left its scalar intact in freed memory. That was wrong.
        //
        // The error was one of instrument, not of reading: `grep 'impl Drop
        // for StaticSecret'` finds nothing because the implementation is
        // generated by a derive macro. x25519-dalek 2.0.1 carries
        // `#[cfg_attr(feature = "zeroize", zeroize(drop))]` on `StaticSecret`
        // (`src/x25519.rs:196`), and that attribute makes `derive(Zeroize)`
        // emit the `Drop`. The feature is enabled in this build:
        // x25519-dalek pulls `zeroize` with `zeroize_derive`.
        //
        // The misread comment -- "We implement `Zeroize` so that downstream
        // consumers may derive it for `Drop`" -- sits at `x25519.rs:27` and
        // describes `PublicKey`, which really does ship `Zeroize` without
        // `zeroize(drop)`. It is not about the secret type at all.
        //
        // `needs_drop` is the right instrument: it answers for generated drop
        // glue as well as hand-written `Drop`, and a marker trait is not
        // required for either.
        assert!(
            needs_drop::<x25519_dalek::StaticSecret>(),
            "StaticSecret lost its drop glue; re-check `zeroize(drop)` and \
             the `zeroize` feature in the pinned x25519-dalek"
        );
        assert!(
            needs_drop::<ed25519_dalek::SigningKey>(),
            "SigningKey lost its drop glue"
        );

        // Drop glue is transitive: a container owning either secret acquires
        // it without implementing or deriving anything. This is what makes
        // the marker-trait derives on `DhKeyPair` and `IdentityKeyPair`
        // belt-and-braces rather than the thing that provides erasure.
        assert!(needs_drop::<PlainDh>());
        assert!(needs_drop::<PlainEd>());

        // Control: without that glue the assertions above would be vacuous.
        assert!(!needs_drop::<[u8; SECRET_KEY_LEN]>());

        // What the derives on our own types *do* add is the marker trait, so
        // a bound can state the intent at compile time. That is a statement
        // about declared intent, not evidence of physical erasure: these
        // checks establish generated cleanup machinery only, and say nothing
        // about swap, crash dumps, or copies the OS or allocator may retain.
        assert_zeroize_on_drop::<DhKeyPair>();
        assert_zeroize_on_drop::<IdentityKeyPair>();
        assert_zeroize_on_drop::<WrappedKey>();
    }

    /// KW-01 evidence (design record 26), with a
    /// real synthetic AEAD wrapper, not a pass-through. The unchanged original
    /// reviewer probes live in `tests/reviewer_key_kind.rs`.
    fn envelope(kind: KeyKind, secret: u8) -> [u8; KEY_WRAP_ENVELOPE_LEN] {
        let mut e = [0u8; KEY_WRAP_ENVELOPE_LEN];
        e[0..4].copy_from_slice(&KEY_WRAP_MAGIC);
        e[4] = KEY_WRAP_REVISION;
        e[5] = kind as u8;
        e[6] = kind as u8;
        e[7..9].copy_from_slice(&32u16.to_be_bytes());
        e[9..].fill(secret);
        e
    }

    #[test]
    fn kw01_round_trips_both_kinds_and_envelope_is_exactly_41_bytes() {
        let id = IdentityKeyPair::from_seed(&[0x23; 32]).unwrap();
        let w = id.export(&TestWrap).unwrap();
        assert_eq!(w.kind, KeyKind::Identity);
        assert_eq!(
            IdentityKeyPair::import(&TestWrap, &w).unwrap().public(),
            id.public()
        );
        let plain = TestWrap.unwrap(&w.blob).unwrap();
        assert_eq!(plain.len(), KEY_WRAP_ENVELOPE_LEN);
        assert_eq!(&plain[..9], &[b'O', b'Q', b'K', b'W', 1, 1, 1, 0, 32]);
        let dh = DhKeyPair::from_bytes(&[0x45; 32]).unwrap();
        let w = dh.export(&TestWrap).unwrap();
        assert_eq!(
            DhKeyPair::import(&TestWrap, &w).unwrap().public(),
            dh.public()
        );
        assert_eq!(
            &TestWrap.unwrap(&w.blob).unwrap()[..9],
            &[b'O', b'Q', b'K', b'W', 1, 2, 2, 0, 32]
        );
    }

    #[test]
    fn kw01_cross_kind_retag_is_refused_both_directions() {
        let id = IdentityKeyPair::from_seed(&[0x23; 32]).unwrap();
        let mut w = id.export(&TestWrap).unwrap();
        let blob = w.blob.clone();
        w.kind = KeyKind::Agreement;
        assert_eq!(w.blob, blob);
        assert_eq!(
            DhKeyPair::import(&TestWrap, &w).unwrap_err(),
            Error::InvalidInput
        );
        let dh = DhKeyPair::from_bytes(&[0x45; 32]).unwrap();
        let mut w = dh.export(&TestWrap).unwrap();
        w.kind = KeyKind::Identity;
        assert_eq!(
            IdentityKeyPair::import(&TestWrap, &w).unwrap_err(),
            Error::InvalidInput
        );
    }

    #[test]
    fn kw01_forged_authenticated_envelopes_are_refused() {
        // Each forgery is sealed by the real wrapper, so authentication passes
        // and only the envelope grammar stands between it and a key.
        let forge = |env: &[u8]| WrappedKey {
            kind: KeyKind::Identity,
            blob: TestWrap.wrap(env).unwrap(),
        };
        let good = envelope(KeyKind::Identity, 0x23);
        assert!(IdentityKeyPair::import(&TestWrap, &forge(&good)).is_ok());
        // wrong purpose for the algorithm (1,2) and (2,1)
        let mut e = good;
        e[6] = 2;
        assert_eq!(
            IdentityKeyPair::import(&TestWrap, &forge(&e)).unwrap_err(),
            Error::InvalidInput
        );
        let mut e = envelope(KeyKind::Agreement, 0x45);
        e[6] = 1;
        let w = WrappedKey {
            kind: KeyKind::Agreement,
            blob: TestWrap.wrap(&e).unwrap(),
        };
        assert_eq!(
            DhKeyPair::import(&TestWrap, &w).unwrap_err(),
            Error::InvalidInput
        );
        // inner algorithm says agreement while outer and importer say identity
        let mut e = good;
        e[5] = 2;
        assert_eq!(
            IdentityKeyPair::import(&TestWrap, &forge(&e)).unwrap_err(),
            Error::InvalidInput
        );
        // wrong revision, magic, length field, unknown tags
        let mut e = good;
        e[4] = 2;
        assert_eq!(
            IdentityKeyPair::import(&TestWrap, &forge(&e)).unwrap_err(),
            Error::InvalidInput
        );
        let mut e = good;
        e[0] = b'X';
        assert_eq!(
            IdentityKeyPair::import(&TestWrap, &forge(&e)).unwrap_err(),
            Error::InvalidInput
        );
        let mut e = good;
        e[7..9].copy_from_slice(&31u16.to_be_bytes());
        assert_eq!(
            IdentityKeyPair::import(&TestWrap, &forge(&e)).unwrap_err(),
            Error::InvalidInput
        );
        let mut e = good;
        e[5] = 9;
        assert_eq!(
            IdentityKeyPair::import(&TestWrap, &forge(&e)).unwrap_err(),
            Error::InvalidInput
        );
        // truncation and trailing bytes
        assert_eq!(
            IdentityKeyPair::import(&TestWrap, &forge(&good[..40])).unwrap_err(),
            Error::InvalidInput
        );
        let mut long = good.to_vec();
        long.push(0);
        assert_eq!(
            IdentityKeyPair::import(&TestWrap, &forge(&long)).unwrap_err(),
            Error::InvalidInput
        );
        // old raw 32-byte layout
        assert_eq!(
            IdentityKeyPair::import(&TestWrap, &forge(&[0x23u8; 32])).unwrap_err(),
            Error::InvalidInput
        );
    }

    #[test]
    fn kw01_ciphertext_tamper_is_authentication_failure() {
        let id = IdentityKeyPair::from_seed(&[0x23; 32]).unwrap();
        let mut w = id.export(&TestWrap).unwrap();
        for i in [0usize, 12, 20, 40] {
            let mut t = w.clone();
            t.blob[i] ^= 1;
            assert_eq!(
                IdentityKeyPair::import(&TestWrap, &t).unwrap_err(),
                Error::AuthenticationFailed,
                "byte {i}"
            );
        }
        w.blob.truncate(w.blob.len() - 1);
        assert_eq!(
            IdentityKeyPair::import(&TestWrap, &w).unwrap_err(),
            Error::AuthenticationFailed
        );
    }

    #[test]
    fn debug_redacts_secrets() {
        let id = IdentityKeyPair::generate(&mut OsRng);
        let dh = DhKeyPair::generate(&mut OsRng);
        let id_dbg = format!("{id:?}");
        let dh_dbg = format!("{dh:?}");
        assert!(id_dbg.contains("[REDACTED]"));
        assert!(dh_dbg.contains("[REDACTED]"));
        let seed = id.seed();
        let seed_prefix = format!(
            "{:02x}{:02x}{:02x}{:02x}",
            seed[0], seed[1], seed[2], seed[3]
        );
        assert!(!id_dbg.contains(&seed_prefix));
    }
}
