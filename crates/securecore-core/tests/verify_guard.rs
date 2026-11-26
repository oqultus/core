//! Signature-suite hardening: the profile crypto guard refuses every signature scheme but
//! Ed25519 BEFORE the wrapped provider runs. A P-256 signature the plain provider accepts is refused, so ECDSA
//! verification (elliptic-curve 0.13 / crypto-bigint 0.5) is unreachable through the guard; Ed25519 still verifies.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    missing_docs
)]

use openmls_rust_crypto::RustCrypto;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::{CryptoError, SignatureScheme};
use securecore_core::verify_guard::ProfileCrypto;

const DATA: &[u8] = b"verify guard";

fn signed(c: &RustCrypto, alg: SignatureScheme) -> (Vec<u8>, Vec<u8>) {
    let (sk, pk) = c.signature_key_gen(alg).unwrap();
    (c.sign(alg, DATA, &sk).unwrap(), pk)
}

#[test]
fn a_valid_p256_signature_is_refused_before_verification() {
    let inner = RustCrypto::default();
    let alg = SignatureScheme::ECDSA_SECP256R1_SHA256;
    let (sig, pk) = signed(&inner, alg);
    // Control: the plain provider accepts it, so a refusal below can only come from the guard.
    inner.verify_signature(alg, DATA, &pk, &sig).unwrap();
    assert_eq!(
        ProfileCrypto(&inner).verify_signature(alg, DATA, &pk, &sig),
        Err(CryptoError::UnsupportedSignatureScheme)
    );
}

#[test]
fn every_other_scheme_is_refused_for_verify_sign_and_keygen() {
    let inner = RustCrypto::default();
    let guard = ProfileCrypto(&inner);
    for alg in [
        SignatureScheme::ECDSA_SECP256R1_SHA256,
        SignatureScheme::ECDSA_SECP384R1_SHA384,
        SignatureScheme::ECDSA_SECP521R1_SHA512,
        SignatureScheme::ED448,
    ] {
        assert_eq!(
            guard.verify_signature(alg, DATA, &[], &[]),
            Err(CryptoError::UnsupportedSignatureScheme)
        );
        assert_eq!(
            guard.sign(alg, DATA, &[]),
            Err(CryptoError::UnsupportedSignatureScheme)
        );
        assert_eq!(
            guard.signature_key_gen(alg).map(|_| ()),
            Err(CryptoError::UnsupportedSignatureScheme)
        );
    }
}

#[test]
fn ed25519_still_verifies_and_a_bad_signature_still_fails() {
    let inner = RustCrypto::default();
    let alg = SignatureScheme::ED25519;
    let (mut sig, pk) = signed(&inner, alg);
    let guard = ProfileCrypto(&inner);
    guard.verify_signature(alg, DATA, &pk, &sig).unwrap();
    sig[0] ^= 1;
    assert!(guard.verify_signature(alg, DATA, &pk, &sig).is_err());
}

/// Only the profile ciphersuite is supported, and HPKE runs only with the profile's configuration,
/// so the P-256/P-384 DHKEM code (same advisory, secret scalars) is unreachable through the guard.
#[test]
fn only_the_profile_suite_and_its_hpke_are_allowed() {
    use openmls_traits::types::Ciphersuite;
    use securecore_core::CIPHERSUITE;
    let inner = RustCrypto::default();
    let guard = ProfileCrypto(&inner);
    let classical = Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256;
    // Control: the plain provider supports and runs it.
    inner.supports(classical).unwrap();
    inner
        .derive_hpke_keypair(classical.hpke_config(), &[7u8; 32])
        .unwrap();
    assert_eq!(
        guard.supports(classical),
        Err(CryptoError::UnsupportedCiphersuite)
    );
    assert_eq!(guard.supported_ciphersuites(), vec![CIPHERSUITE]);
    assert_eq!(
        guard
            .derive_hpke_keypair(classical.hpke_config(), &[7u8; 32])
            .map(|_| ()),
        Err(CryptoError::UnsupportedCiphersuite)
    );
    guard.supports(CIPHERSUITE).unwrap();
    guard
        .derive_hpke_keypair(CIPHERSUITE.hpke_config(), &[7u8; 64])
        .unwrap();
}
