//! Adversarial acceptance tests (requirements 1–4), written
//! against the FFI surface — `SecureCoreDevice` and the exported functions —
//! which is exactly what the Kotlin and Swift bindings call. All protocol logic
//! is in Rust, so this file runs unchanged for every platform target
//! (`cargo test -p securecore-ffi [--target <android|ios-sim>]`).
//!
//! Each attack must be detected and rejected with a typed error the app shows
//! (fail closed, never a silent drop), and the conversation must keep working
//! afterwards. Requirement 5 (relay blindness) is shown by the relay's tests
//! and the device-run capture.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    missing_docs
)]

use std::path::PathBuf;
use std::sync::Arc;

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use securecore_ffi::{
    ciphersuite_id, fingerprint, gateway_auth_domain, profile_version, relay_auth_domain,
    safety_number, IncomingMessage, SecureCoreDevice, SecureCoreError,
};

// ---------- harness ----------

struct Dev {
    d: Arc<SecureCoreDevice>,
    path: PathBuf,
}

impl Drop for Dev {
    fn drop(&mut self) {
        for s in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{s}", self.path.display()));
        }
    }
}

fn dev(tag: &str) -> Dev {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("sc-adv-{tag}-{}-{n}.sqlite", std::process::id()));
    Dev {
        d: SecureCoreDevice::open(path.display().to_string()).unwrap(),
        path,
    }
}

fn key(d: &Dev) -> Vec<u8> {
    d.d.public_key().unwrap()
}

/// A creates a group with B (B's KeyPackage fetched for B's key); B joins.
fn pair(a: &Dev, b: &Dev) -> Vec<u8> {
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let g = a.d.create_group_with_peer(kp, key(b)).unwrap();
    // B's user chose to talk to A (after comparing A's fingerprint).
    b.d.expect_peer(key(a)).unwrap();
    assert!(matches!(
        b.d.process_incoming(g.welcome).unwrap(),
        IncomingMessage::Joined { .. }
    ));
    g.group_id
}

fn deliver_ok(from: &Dev, to: &Dev, g: &[u8], text: &str) {
    let ct = from
        .d
        .encrypt(g.to_vec(), text.as_bytes().to_vec())
        .unwrap();
    match to.d.process_incoming(ct).unwrap() {
        IncomingMessage::Application {
            sender, plaintext, ..
        } => {
            assert_eq!(sender, key(from));
            assert_eq!(plaintext, text.as_bytes());
        }
        _ => panic!("expected an application message"),
    }
}

/// A hostile party with its own OpenMLS state on the profile suite.
struct Mallory {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
}

impl Mallory {
    fn new() -> Self {
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
        signer.store(provider.storage()).unwrap();
        Self { provider, signer }
    }

    /// Credential with an arbitrary identity (e.g. someone else's key).
    fn cwk(&self, identity: Vec<u8>) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(identity).into(),
            signature_key: self.signer.to_public_vec().into(),
        }
    }

    fn key_package(&self, identity: Vec<u8>) -> Vec<u8> {
        self.key_package_with(identity, securecore_core::profile::key_package_lifetime())
    }

    fn key_package_with(&self, identity: Vec<u8>, lifetime: Lifetime) -> Vec<u8> {
        let kp = KeyPackage::builder()
            .leaf_node_capabilities(securecore_core::profile::capabilities())
            .key_package_lifetime(lifetime)
            .build(
                securecore_core::CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.cwk(identity),
            )
            .unwrap();
        MlsMessageOut::from(kp.key_package().clone())
            .tls_serialize_detached()
            .unwrap()
    }

    fn group_with_id(&self, group_id: &[u8], identity: Vec<u8>) -> MlsGroup {
        MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &securecore_core::profile::create_config().unwrap(),
            GroupId::from_slice(group_id),
            self.cwk(identity),
        )
        .unwrap()
    }
}

// ---------- profile and verification surface ----------

#[test]
fn profile_is_reported_and_pq() {
    assert_eq!(profile_version(), "oqulta-mls-profile/0.3.3");
    assert_eq!(ciphersuite_id(), 0x004E);
    let (a, b) = (dev("a"), dev("b"));
    let g = pair(&a, &b);
    assert_eq!(a.d.group_ciphersuite(g.clone()).unwrap(), 0x004E);
    assert_eq!(b.d.group_ciphersuite(g).unwrap(), 0x004E);
}

#[test]
fn both_sides_compute_the_same_verification_values() {
    let (a, b) = (dev("a"), dev("b"));
    let g = pair(&a, &b);
    // Each side derives the safety number from its own key and the peer key
    // it holds in the group roster; they must agree.
    let a_view = a.d.group_members(g.clone()).unwrap();
    let b_view = b.d.group_members(g.clone()).unwrap();
    let a_peer = a_view.iter().find(|k| **k != key(&a)).unwrap().clone();
    let b_peer = b_view.iter().find(|k| **k != key(&b)).unwrap().clone();
    assert_eq!(a_peer, key(&b));
    assert_eq!(b_peer, key(&a));
    assert_eq!(
        safety_number(key(&a), a_peer.clone()),
        safety_number(key(&b), b_peer.clone())
    );
    assert_eq!(fingerprint(a_peer), fingerprint(key(&b)));
    assert_eq!(
        a.d.group_epoch_authenticator(g.clone()).unwrap(),
        b.d.group_epoch_authenticator(g).unwrap()
    );
}

// ---------- 1. substituted identity ----------

#[test]
fn t1_relay_substitutes_another_devices_key_package() {
    let (a, b, c) = (dev("a"), dev("b"), dev("c"));
    // A asks the directory for B; the relay answers with C's genuine KeyPackage.
    let kp_c = c.d.new_key_packages(1).unwrap().remove(0);
    let err =
        a.d.create_group_with_peer(kp_c, key(&b))
            .map(|_| ())
            .unwrap_err();
    assert!(matches!(err, SecureCoreError::IdentityMismatch));
    assert!(
        a.d.groups().unwrap().is_empty(),
        "no group created on rejection"
    );
    assert!(
        a.d.expected_peers().unwrap().is_empty(),
        "rejected peer is not expected"
    );
}

#[test]
fn t1_key_package_claiming_the_peers_identity_with_another_key_is_refused() {
    let (a, b) = (dev("a"), dev("b"));
    let m = Mallory::new();
    // Mallory's KeyPackage whose credential claims B's identity, signed with
    // Mallory's key: valid signatures, wrong binding.
    let forged = m.key_package(key(&b));
    let err =
        a.d.create_group_with_peer(forged.clone(), key(&b))
            .map(|_| ())
            .unwrap_err();
    assert!(matches!(err, SecureCoreError::IdentityMismatch));
    // Even if the caller asked for Mallory's own key, the credential is not
    // self-bound (identity != signature key).
    let err =
        a.d.create_group_with_peer(forged, m.signer.to_public_vec())
            .map(|_| ())
            .unwrap_err();
    assert!(matches!(err, SecureCoreError::IdentityMismatch));
}

#[test]
fn t1_welcome_with_a_substituted_member_credential_is_refused() {
    let b = dev("b");
    let a = dev("a");
    let m = Mallory::new();
    // Mallory creates a group pretending to be A (credential identity = A's
    // key, signature key = Mallory's) and invites B with B's real KeyPackage.
    let mut group = MlsGroup::new(
        &m.provider,
        &m.signer,
        &securecore_core::profile::create_config().unwrap(),
        m.cwk(key(&a)),
    )
    .unwrap();
    let kp_b = b.d.new_key_packages(1).unwrap().remove(0);
    let kp_b = match MlsMessageIn::tls_deserialize_exact(&kp_b)
        .unwrap()
        .extract()
    {
        MlsMessageBodyIn::KeyPackage(k) => k
            .validate(m.provider.crypto(), ProtocolVersion::Mls10)
            .unwrap(),
        _ => unreachable!(),
    };
    let (_c, welcome, _) = group.add_members(&m.provider, &m.signer, &[kp_b]).unwrap();
    let err =
        b.d.process_incoming(welcome.tls_serialize_detached().unwrap())
            .map(|_| ())
            .unwrap_err();
    assert!(matches!(err, SecureCoreError::IdentityMismatch));
    assert!(b.d.groups().unwrap().is_empty(), "B did not join");
}

// ---------- 2. modified ciphertext ----------

#[test]
fn t2_bit_flips_and_truncation_fail_authentication() {
    let (a, b) = (dev("a"), dev("b"));
    let g = pair(&a, &b);
    let ct = a.d.encrypt(g.clone(), b"authentic".to_vec()).unwrap();
    // Flip one bit at every 7th byte (header, sender data, ciphertext, tag).
    for i in (0..ct.len()).step_by(7) {
        let mut bad = ct.clone();
        bad[i] ^= 0x01;
        let r = b.d.process_incoming(bad);
        assert!(r.is_err(), "bit flip at byte {i} was accepted");
    }
    for cut in [1usize, 16, ct.len() / 2, ct.len() - 1] {
        assert!(
            b.d.process_incoming(ct[..cut].to_vec()).is_err(),
            "truncated to {cut}"
        );
    }
    // The untouched message still decrypts, exactly once.
    match b.d.process_incoming(ct).unwrap() {
        IncomingMessage::Application { plaintext, .. } => assert_eq!(plaintext, b"authentic"),
        _ => panic!(),
    }
    deliver_ok(&b, &a, &g, "conversation continues");
}

// ---------- 3. replay ----------

#[test]
fn t3_replayed_application_message_is_rejected() {
    let (a, b) = (dev("a"), dev("b"));
    let g = pair(&a, &b);
    let ct = a.d.encrypt(g.clone(), b"once".to_vec()).unwrap();
    assert!(matches!(
        b.d.process_incoming(ct.clone()).unwrap(),
        IncomingMessage::Application { .. }
    ));
    let err = b.d.process_incoming(ct.clone()).map(|_| ()).unwrap_err();
    assert!(matches!(err, SecureCoreError::Mls { .. }), "{err:?}");
    // Also after a restart of the receiver (replay protection is persisted):
    // close B's only handle, then reopen the same database.
    let mut b = b;
    let path = b.path.clone();
    let placeholder = dev("placeholder");
    let old = std::mem::replace(&mut b.d, placeholder.d.clone());
    assert_eq!(Arc::strong_count(&old), 1);
    drop(old);
    b.d = SecureCoreDevice::open(path.display().to_string()).unwrap();
    assert!(b.d.process_incoming(ct).is_err());
    deliver_ok(&a, &b, &g, "still fine");
}

#[test]
fn t3_replayed_welcome_is_rejected() {
    let (a, b) = (dev("a"), dev("b"));
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let created = a.d.create_group_with_peer(kp, key(&b)).unwrap();
    b.d.expect_peer(key(&a)).unwrap();
    assert!(b.d.process_incoming(created.welcome.clone()).is_ok());
    assert!(b.d.process_incoming(created.welcome).is_err());
    assert_eq!(b.d.groups().unwrap().len(), 1);
}

// ---------- 4. unauthorized member ----------

#[test]
fn t4_non_member_cannot_read() {
    let (a, b, c) = (dev("a"), dev("b"), dev("c"));
    let g = pair(&a, &b);
    let ct = a.d.encrypt(g.clone(), b"members only".to_vec()).unwrap();
    // A device that was never admitted holds no state for the group.
    assert!(matches!(
        c.d.process_incoming(ct.clone()).map(|_| ()).unwrap_err(),
        SecureCoreError::UnknownGroup
    ));
    // An attacker who builds its own group under the same group id cannot
    // decrypt either.
    let m = Mallory::new();
    let mut mg = m.group_with_id(&g, m.signer.to_public_vec());
    let pm = MlsMessageIn::tls_deserialize_exact(&ct)
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    assert!(mg.process_message(&m.provider, pm).is_err());
}

#[test]
fn t4_non_member_injection_is_rejected() {
    let (a, b) = (dev("a"), dev("b"));
    let g = pair(&a, &b);
    // Mallory forges a message for the A–B group id from a group he controls,
    // claiming A's identity, at the same epoch the real group is in.
    let m = Mallory::new();
    let mut mg = m.group_with_id(&g, key(&a));
    let peer = Mallory::new();
    let kp = peer.key_package(peer.signer.to_public_vec());
    let kp = match MlsMessageIn::tls_deserialize_exact(&kp).unwrap().extract() {
        MlsMessageBodyIn::KeyPackage(k) => k
            .validate(m.provider.crypto(), ProtocolVersion::Mls10)
            .unwrap(),
        _ => unreachable!(),
    };
    mg.add_members(&m.provider, &m.signer, &[kp]).unwrap();
    mg.merge_pending_commit(&m.provider).unwrap();
    assert_eq!(mg.epoch().as_u64(), b.d.group_epoch(g.clone()).unwrap());
    let injected = mg
        .create_message(&m.provider, &m.signer, b"injected by a non-member")
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let err = b.d.process_incoming(injected).map(|_| ()).unwrap_err();
    assert!(matches!(err, SecureCoreError::Mls { .. }), "{err:?}");
    // Nothing changed for the real members.
    assert_eq!(b.d.group_members(g.clone()).unwrap().len(), 2);
    deliver_ok(&a, &b, &g, "real member");
    deliver_ok(&b, &a, &g, "real member reply");
}

// ---------- review fixes ----------

fn validated(m: &Mallory, kp: &[u8]) -> KeyPackage {
    match MlsMessageIn::tls_deserialize_exact(kp).unwrap().extract() {
        MlsMessageBodyIn::KeyPackage(k) => k
            .validate(m.provider.crypto(), ProtocolVersion::Mls10)
            .unwrap(),
        _ => unreachable!(),
    }
}

#[test]
fn ma_r1_unsolicited_welcome_is_refused_and_nothing_is_stored() {
    let b = dev("b");
    // Anyone (here: an identity the relay could mint) holding one of B's
    // KeyPackages invites B. B never chose to talk to it.
    let m = Mallory::new();
    let mut group = MlsGroup::new(
        &m.provider,
        &m.signer,
        &securecore_core::profile::create_config().unwrap(),
        m.cwk(m.signer.to_public_vec()),
    )
    .unwrap();
    let kp_b = b.d.new_key_packages(1).unwrap().remove(0);
    let (_c, welcome, _) = group
        .add_members(&m.provider, &m.signer, &[validated(&m, &kp_b)])
        .unwrap();
    let err =
        b.d.process_incoming(welcome.tls_serialize_detached().unwrap())
            .map(|_| ())
            .unwrap_err();
    assert!(matches!(err, SecureCoreError::NotExpected), "{err:?}");
    assert!(b.d.groups().unwrap().is_empty());
}

#[test]
fn ma_r1_welcome_with_an_extra_member_is_refused_even_from_an_expected_peer() {
    let (a, b) = (dev("a"), dev("b"));
    let m = Mallory::new();
    // A malicious but expected peer creates a group with B and a third device.
    let mut group = MlsGroup::new(
        &m.provider,
        &m.signer,
        &securecore_core::profile::create_config().unwrap(),
        m.cwk(m.signer.to_public_vec()),
    )
    .unwrap();
    let kp_b = b.d.new_key_packages(1).unwrap().remove(0);
    let kp_a = a.d.new_key_packages(1).unwrap().remove(0);
    let (_c, welcome, _) = group
        .add_members(
            &m.provider,
            &m.signer,
            &[validated(&m, &kp_b), validated(&m, &kp_a)],
        )
        .unwrap();
    b.d.expect_peer(m.signer.to_public_vec()).unwrap();
    let err =
        b.d.process_incoming(welcome.tls_serialize_detached().unwrap())
            .map(|_| ())
            .unwrap_err();
    assert!(matches!(err, SecureCoreError::NotExpected), "{err:?}");
}

#[test]
fn ma_r2_peer_commit_adding_a_member_is_refused_and_state_unchanged() {
    let (b, c) = (dev("b"), dev("c"));
    let m = Mallory::new();
    // Mallory is a legitimate, expected peer of B ...
    let mut group = MlsGroup::new(
        &m.provider,
        &m.signer,
        &securecore_core::profile::create_config().unwrap(),
        m.cwk(m.signer.to_public_vec()),
    )
    .unwrap();
    let kp_b = b.d.new_key_packages(1).unwrap().remove(0);
    let (_c, welcome, _) = group
        .add_members(&m.provider, &m.signer, &[validated(&m, &kp_b)])
        .unwrap();
    group.merge_pending_commit(&m.provider).unwrap();
    b.d.expect_peer(m.signer.to_public_vec()).unwrap();
    let IncomingMessage::Joined { group_id, .. } =
        b.d.process_incoming(welcome.tls_serialize_detached().unwrap())
            .unwrap()
    else {
        panic!("expected Joined")
    };
    let epoch = b.d.group_epoch(group_id.clone()).unwrap();
    // ... who then silently adds a third device.
    let kp_c = c.d.new_key_packages(1).unwrap().remove(0);
    let (commit, _w, _) = group
        .add_members(&m.provider, &m.signer, &[validated(&m, &kp_c)])
        .unwrap();
    let err =
        b.d.process_incoming(commit.tls_serialize_detached().unwrap())
            .map(|_| ())
            .unwrap_err();
    assert!(matches!(err, SecureCoreError::Refused { .. }), "{err:?}");
    assert_eq!(b.d.group_members(group_id.clone()).unwrap().len(), 2);
    assert_eq!(b.d.group_epoch(group_id).unwrap(), epoch);
}

#[test]
fn ma_r6_key_package_with_an_excessive_lifetime_is_refused() {
    let a = dev("a");
    let m = Mallory::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let long = m.key_package_with(
        m.signer.to_public_vec(),
        Lifetime::init(now - 60, now + 100 * 365 * 24 * 3600),
    );
    let err =
        a.d.create_group_with_peer(long, m.signer.to_public_vec())
            .map(|_| ())
            .unwrap_err();
    assert!(matches!(err, SecureCoreError::InvalidKeyPackage), "{err:?}");
}

#[test]
fn ma_r7_last_resort_key_package_serves_more_than_one_welcome() {
    let (a, b, c) = (dev("a"), dev("b"), dev("c"));
    let lr = b.d.new_last_resort_key_package().unwrap();
    b.d.expect_peer(key(&a)).unwrap();
    b.d.expect_peer(key(&c)).unwrap();
    for creator in [&a, &c] {
        let g = creator
            .d
            .create_group_with_peer(lr.clone(), key(&b))
            .unwrap();
        assert!(matches!(
            b.d.process_incoming(g.welcome).unwrap(),
            IncomingMessage::Joined { .. }
        ));
        deliver_ok(creator, &b, &g.group_id, "via last resort");
    }
    assert_eq!(b.d.groups().unwrap().len(), 2);
}

#[test]
fn relay_challenge_must_be_32_bytes() {
    let a = dev("a");
    assert!(a.d.sign_relay_challenge(vec![0; 31]).is_err());
    assert!(a.d.sign_relay_challenge(vec![0; 33]).is_err());
    assert!(a.d.sign_relay_challenge(vec![0; 32]).is_ok());
}

#[test]
fn gateway_challenge_must_be_32_bytes_and_a_host() {
    let a = dev("a");
    let host = || "ai.oqulta.com".to_string();
    assert!(a.d.sign_gateway_challenge(host(), vec![0; 31]).is_err());
    assert!(a.d.sign_gateway_challenge(host(), vec![0; 33]).is_err());
    assert!(a
        .d
        .sign_gateway_challenge("AI.OQULTA.COM".into(), vec![0; 32])
        .is_err());
    assert!(a.d.sign_gateway_challenge(host(), vec![0; 32]).is_ok());
    assert_ne!(gateway_auth_domain(), relay_auth_domain());
}
