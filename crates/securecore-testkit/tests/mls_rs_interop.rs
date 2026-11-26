//! RFC 9420 interop sanity: OpenMLS 0.9.2 (the implementation SecureCore pins)
//! against mls-rs 0.56 (an independent implementation), both directions, on
//! the classical suite MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519
//! (0x0003).
//!
//! The SecureCore profile suite (0x004E, hybrid ML-KEM-768 + X25519) cannot be
//! tested this way yet: mls-rs implements PQ suites only under private-use
//! code points and through its AWS-LC provider (see
//! docs/security/openmls-selection.md §7). This is a test of the MLS library
//! SecureCore builds on, not of the profile.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use mls_rs::identity::basic::{BasicCredential as RsBasic, BasicIdentityProvider};
use mls_rs::identity::SigningIdentity;
use mls_rs::{CipherSuite, CipherSuiteProvider, CryptoProvider, MlsMessage};
use mls_rs_crypto_rustcrypto::RustCryptoProvider;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;

const OPENMLS_SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
const RS_SUITE: CipherSuite = CipherSuite::CURVE25519_CHACHA;

fn rs_client(name: &str) -> mls_rs::Client<impl mls_rs::client_builder::MlsConfig> {
    let crypto = RustCryptoProvider::default();
    let cs = crypto.cipher_suite_provider(RS_SUITE).unwrap();
    let (secret, public) = cs.signature_key_generate().unwrap();
    let id = SigningIdentity::new(
        RsBasic::new(name.as_bytes().to_vec()).into_credential(),
        public,
    );
    mls_rs::Client::builder()
        .identity_provider(BasicIdentityProvider)
        .crypto_provider(crypto)
        .signing_identity(id, secret, RS_SUITE)
        .build()
}

struct OpenMlsSide {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    cwk: CredentialWithKey,
}

fn openmls_side(name: &str) -> OpenMlsSide {
    let provider = OpenMlsRustCrypto::default();
    let signer = SignatureKeyPair::new(OPENMLS_SUITE.signature_algorithm()).unwrap();
    signer.store(provider.storage()).unwrap();
    let cwk = CredentialWithKey {
        credential: BasicCredential::new(name.as_bytes().to_vec()).into(),
        signature_key: signer.to_public_vec().into(),
    };
    OpenMlsSide {
        provider,
        signer,
        cwk,
    }
}

fn openmls_decrypt(side: &OpenMlsSide, group: &mut MlsGroup, bytes: &[u8]) -> Vec<u8> {
    let msg = MlsMessageIn::tls_deserialize_exact(bytes).unwrap();
    let pm = msg.try_into_protocol_message().unwrap();
    match group
        .process_message(&side.provider, pm)
        .unwrap()
        .into_content()
    {
        ProcessedMessageContent::ApplicationMessage(a) => a.into_bytes(),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn openmls_creates_group_mls_rs_joins_and_both_exchange() {
    let alice = openmls_side("alice-openmls");
    let bob = rs_client("bob-mls-rs");

    let bob_kp = bob
        .generate_key_package_message(Default::default(), Default::default(), None)
        .unwrap()
        .to_bytes()
        .unwrap();
    let kp_in = MlsMessageIn::tls_deserialize_exact(&bob_kp).unwrap();
    let MlsMessageBodyIn::KeyPackage(kp_in) = kp_in.extract() else {
        panic!("not a key package")
    };
    let kp = kp_in
        .validate(alice.provider.crypto(), ProtocolVersion::Mls10)
        .unwrap();

    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(OPENMLS_SUITE)
        .use_ratchet_tree_extension(true)
        .build();
    let mut group =
        MlsGroup::new(&alice.provider, &alice.signer, &config, alice.cwk.clone()).unwrap();
    let (_commit, welcome, _) = group
        .add_members(&alice.provider, &alice.signer, &[kp])
        .unwrap();
    group.merge_pending_commit(&alice.provider).unwrap();

    let welcome = MlsMessage::from_bytes(&welcome.tls_serialize_detached().unwrap()).unwrap();
    let (mut bob_group, _) = bob.join_group(None, &welcome, None).unwrap();

    let ct = group
        .create_message(&alice.provider, &alice.signer, b"openmls -> mls-rs")
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let got = bob_group
        .process_incoming_message(MlsMessage::from_bytes(&ct).unwrap())
        .unwrap();
    match got {
        mls_rs::group::ReceivedMessage::ApplicationMessage(m) => {
            assert_eq!(m.data(), b"openmls -> mls-rs")
        }
        other => panic!("unexpected {other:?}"),
    }

    let back = bob_group
        .encrypt_application_message(b"mls-rs -> openmls", Default::default())
        .unwrap()
        .to_bytes()
        .unwrap();
    assert_eq!(
        openmls_decrypt(&alice, &mut group, &back),
        b"mls-rs -> openmls"
    );
}

#[test]
fn mls_rs_creates_group_openmls_joins_and_both_exchange() {
    let alice = rs_client("alice-mls-rs");
    let bob = openmls_side("bob-openmls");

    let bob_kp = KeyPackage::builder()
        .build(OPENMLS_SUITE, &bob.provider, &bob.signer, bob.cwk.clone())
        .unwrap();
    let bob_kp = MlsMessageOut::from(bob_kp.key_package().clone())
        .tls_serialize_detached()
        .unwrap();

    let mut alice_group = alice
        .create_group(Default::default(), Default::default(), None)
        .unwrap();
    let commit = alice_group
        .commit_builder()
        .add_member(MlsMessage::from_bytes(&bob_kp).unwrap())
        .unwrap()
        .build()
        .unwrap();
    alice_group.apply_pending_commit().unwrap();
    let welcome = commit.welcome_messages[0].to_bytes().unwrap();
    let tree = alice_group.export_tree().to_bytes().unwrap();

    let welcome = MlsMessageIn::tls_deserialize_exact(&welcome).unwrap();
    let MlsMessageBodyIn::Welcome(welcome) = welcome.extract() else {
        panic!("not a welcome")
    };
    let tree = RatchetTreeIn::tls_deserialize_exact(&tree).unwrap();
    let mut group = StagedWelcome::new_from_welcome(
        &bob.provider,
        &MlsGroupJoinConfig::default(),
        welcome,
        Some(tree),
    )
    .unwrap()
    .into_group(&bob.provider)
    .unwrap();

    let ct = alice_group
        .encrypt_application_message(b"mls-rs -> openmls", Default::default())
        .unwrap()
        .to_bytes()
        .unwrap();
    assert_eq!(openmls_decrypt(&bob, &mut group, &ct), b"mls-rs -> openmls");

    let back = group
        .create_message(&bob.provider, &bob.signer, b"openmls -> mls-rs")
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    match alice_group
        .process_incoming_message(MlsMessage::from_bytes(&back).unwrap())
        .unwrap()
    {
        mls_rs::group::ReceivedMessage::ApplicationMessage(m) => {
            assert_eq!(m.data(), b"openmls -> mls-rs")
        }
        other => panic!("unexpected {other:?}"),
    }
}
