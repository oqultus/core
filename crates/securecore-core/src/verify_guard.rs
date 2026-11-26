//! Signature-suite hardening: the profile's crypto provider verifies Ed25519 signatures only.
//!
//! Profile 0x004E signs with Ed25519 alone, so no honest message ever needs another signature scheme. OpenMLS,
//! however, verifies a peer-supplied KeyPackage (and an Add proposal's KeyPackage inside a Commit) under the scheme
//! that KeyPackage declares, before any profile check can refuse it. With RustCrypto that reaches ECDSA verification
//! in `elliptic-curve` 0.13 / `crypto-bigint` 0.5 (RUSTSEC-2026-0387). [`ProfileCrypto`] wraps the real provider and
//! refuses every other scheme before the inner provider is called, so that code is unreachable from every path
//! (relay-fetched KeyPackages, Commits, standalone proposals, Welcomes) at one choke point. Defence in depth:
//! it also reports support for the profile ciphersuite only and refuses any HPKE configuration
//! but the profile's (X-Wing), so the P-256/P-384 DHKEM code in `hpke-rs-rust-crypto` (same advisory, secret
//! scalars) is unreachable too. Everything else is delegated unchanged.

use openmls::prelude::tls_codec::SecretVLBytes;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::{
    AeadType, Ciphersuite, CryptoError, ExporterSecret, HashType, HpkeCiphertext, HpkeConfig,
    HpkeKeyPair, KemOutput, SignatureScheme,
};

/// The only signature scheme the profile verifies.
pub const PROFILE_SIGNATURE_SCHEME: SignatureScheme = SignatureScheme::ED25519;

/// The profile's HPKE configuration (KEM, KDF, AEAD of [`crate::CIPHERSUITE`]); any other is refused.
fn profile_hpke(config: &HpkeConfig) -> Result<(), CryptoError> {
    let p = crate::CIPHERSUITE.hpke_config();
    if config.0 == p.0 && config.1 == p.1 && config.2 == p.2 {
        Ok(())
    } else {
        Err(CryptoError::UnsupportedCiphersuite)
    }
}

/// A crypto provider that refuses to verify or produce any signature scheme other than
/// [`PROFILE_SIGNATURE_SCHEME`], and delegates everything else to the wrapped provider.
#[derive(Debug, Clone, Copy)]
pub struct ProfileCrypto<'a, C: OpenMlsCrypto>(pub &'a C);

impl<C: OpenMlsCrypto> OpenMlsCrypto for ProfileCrypto<'_, C> {
    fn supports(&self, ciphersuite: Ciphersuite) -> Result<(), CryptoError> {
        if ciphersuite != crate::CIPHERSUITE {
            return Err(CryptoError::UnsupportedCiphersuite);
        }
        self.0.supports(ciphersuite)
    }

    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
        self.0
            .supported_ciphersuites()
            .into_iter()
            .filter(|c| *c == crate::CIPHERSUITE)
            .collect()
    }

    fn hkdf_extract(
        &self,
        hash_type: HashType,
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        self.0.hkdf_extract(hash_type, salt, ikm)
    }

    fn hmac(
        &self,
        hash_type: HashType,
        key: &[u8],
        message: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        self.0.hmac(hash_type, key, message)
    }

    fn hkdf_expand(
        &self,
        hash_type: HashType,
        prk: &[u8],
        info: &[u8],
        okm_len: usize,
    ) -> Result<SecretVLBytes, CryptoError> {
        self.0.hkdf_expand(hash_type, prk, info, okm_len)
    }

    fn hash(&self, hash_type: HashType, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.0.hash(hash_type, data)
    }

    fn aead_encrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        data: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.0.aead_encrypt(alg, key, data, nonce, aad)
    }

    fn aead_decrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        ct_tag: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.0.aead_decrypt(alg, key, ct_tag, nonce, aad)
    }

    fn signature_key_gen(&self, alg: SignatureScheme) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        if alg != PROFILE_SIGNATURE_SCHEME {
            return Err(CryptoError::UnsupportedSignatureScheme);
        }
        self.0.signature_key_gen(alg)
    }

    fn verify_signature(
        &self,
        alg: SignatureScheme,
        data: &[u8],
        pk: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        if alg != PROFILE_SIGNATURE_SCHEME {
            return Err(CryptoError::UnsupportedSignatureScheme);
        }
        self.0.verify_signature(alg, data, pk, signature)
    }

    fn sign(&self, alg: SignatureScheme, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if alg != PROFILE_SIGNATURE_SCHEME {
            return Err(CryptoError::UnsupportedSignatureScheme);
        }
        self.0.sign(alg, data, key)
    }

    fn hpke_seal(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        aad: &[u8],
        ptxt: &[u8],
    ) -> Result<HpkeCiphertext, CryptoError> {
        profile_hpke(&config)?;
        self.0.hpke_seal(config, pk_r, info, aad, ptxt)
    }

    fn hpke_open(
        &self,
        config: HpkeConfig,
        input: &HpkeCiphertext,
        sk_r: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        profile_hpke(&config)?;
        self.0.hpke_open(config, input, sk_r, info, aad)
    }

    fn hpke_setup_sender_and_export(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<(KemOutput, ExporterSecret), CryptoError> {
        profile_hpke(&config)?;
        self.0
            .hpke_setup_sender_and_export(config, pk_r, info, exporter_context, exporter_length)
    }

    fn hpke_setup_receiver_and_export(
        &self,
        config: HpkeConfig,
        enc: &[u8],
        sk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<ExporterSecret, CryptoError> {
        profile_hpke(&config)?;
        self.0.hpke_setup_receiver_and_export(
            config,
            enc,
            sk_r,
            info,
            exporter_context,
            exporter_length,
        )
    }

    fn derive_hpke_keypair(
        &self,
        config: HpkeConfig,
        ikm: &[u8],
    ) -> Result<HpkeKeyPair, CryptoError> {
        profile_hpke(&config)?;
        self.0.derive_hpke_keypair(config, ikm)
    }
}
