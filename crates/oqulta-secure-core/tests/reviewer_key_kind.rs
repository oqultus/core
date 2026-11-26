//! Independent authenticated-key-kind tampering regression probes.
use oqulta_secure_core::{
    error::Result,
    primitives::{
        aead,
        keys::{DhKeyPair, IdentityKeyPair, KeyKind, KeyWrap},
    },
};
use zeroize::Zeroizing;
// Synthetic authenticated wrapper. Each test seals once under a dedicated test key.
struct AuthenticatedWrap;
impl KeyWrap for AuthenticatedWrap {
    fn wrap(&self, secret: &[u8]) -> Result<Vec<u8>> {
        aead::seal(
            &aead::AeadKey::new([0x91; 32]),
            &aead::Nonce::from_counter(1, 0),
            b"review-keywrap",
            secret,
        )
    }
    fn unwrap(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        aead::open(
            &aead::AeadKey::new([0x91; 32]),
            &aead::Nonce::from_counter(1, 0),
            b"review-keywrap",
            blob,
        )
        .map(Zeroizing::new)
    }
}
#[test]
fn authenticated_identity_blob_must_not_be_retagged_as_agreement() {
    let identity = IdentityKeyPair::from_seed(&[0x23; 32]).unwrap();
    let mut wrapped = identity.export(&AuthenticatedWrap).unwrap();
    assert!(IdentityKeyPair::import(&AuthenticatedWrap, &wrapped).is_ok());
    let original_blob = wrapped.blob.clone();
    wrapped.kind = KeyKind::Agreement;
    assert_eq!(wrapped.blob, original_blob);
    assert!(
        DhKeyPair::import(&AuthenticatedWrap, &wrapped).is_err(),
        "unauthenticated kind accepted: Ed25519 seed imported as X25519 secret"
    );
}
#[test]
fn authenticated_agreement_blob_must_not_be_retagged_as_identity() {
    let agreement = DhKeyPair::from_bytes(&[0x45; 32]).unwrap();
    let mut wrapped = agreement.export(&AuthenticatedWrap).unwrap();
    wrapped.kind = KeyKind::Identity;
    assert!(
        IdentityKeyPair::import(&AuthenticatedWrap, &wrapped).is_err(),
        "unauthenticated kind accepted: X25519 secret imported as Ed25519 seed"
    );
}
