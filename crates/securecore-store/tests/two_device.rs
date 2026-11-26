//! On the host: two devices with persistent SQLite state exchange one
//! MLS message each way, survive a restart, and refuse what the profile
//! refuses. The same calls are what the Android harness makes over UniFFI.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::PathBuf;

use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::{
    BasicCredential, Ciphersuite, CredentialWithKey, KeyPackage, MlsMessageOut,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use securecore_core::{
    gateway_auth_message, relay_auth_message, Error, Incoming, CIPHERSUITE, GATEWAY_AUTH_DOMAIN,
    RELAY_AUTH_DOMAIN,
};
use securecore_store::Device;

struct TempDb(PathBuf);

impl TempDb {
    fn new(tag: &str) -> Self {
        let mut p = std::env::temp_dir();
        let nonce: u64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        p.push(format!(
            "securecore-test-{tag}-{}-{nonce}.sqlite",
            std::process::id()
        ));
        Self(p)
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", self.0.display()));
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// A creates a group with B from B's published KeyPackage; B joins.
fn pair(a: &Device, b: &Device) -> Vec<u8> {
    let kp = b.new_key_packages(1).unwrap().remove(0);
    // The hybrid KEM is really in use: an X-Wing init key and leaf
    // encryption key are 1,216 bytes each (a classical KeyPackage is ~330).
    assert!(kp.len() > 2_400, "KeyPackage only {} bytes", kp.len());
    let created = a.create_group_with_peer(&kp, &b.public_key()).unwrap();
    b.expect_peer(&a.public_key()).unwrap();
    match b.process_incoming(&created.welcome).unwrap() {
        Incoming::Joined {
            group_id, members, ..
        } => {
            assert_eq!(group_id, created.group_id);
            assert_eq!(members.len(), 2);
            assert!(members.contains(&a.public_key()));
            assert!(members.contains(&b.public_key()));
        }
        other => panic!("expected Joined, got {other:?}"),
    }
    created.group_id
}

fn send(from: &Device, to: &Device, group: &[u8], text: &[u8]) {
    let ct = from.encrypt(group, text).unwrap();
    assert!(!contains(&ct, text), "plaintext visible in ciphertext");
    match to.process_incoming(&ct).unwrap() {
        Incoming::Application {
            group_id,
            sender,
            plaintext,
        } => {
            assert_eq!(group_id, group);
            assert_eq!(sender, from.public_key());
            assert_eq!(plaintext, text);
        }
        other => panic!("expected Application, got {other:?}"),
    }
}

#[test]
fn one_message_each_way_on_the_pq_suite() {
    let (da, db) = (TempDb::new("a"), TempDb::new("b"));
    let a = Device::open(&da.0).unwrap();
    let b = Device::open(&db.0).unwrap();
    let g = pair(&a, &b);
    assert_eq!(a.group_ciphersuite(&g).unwrap(), 0x004E);
    assert_eq!(b.group_ciphersuite(&g).unwrap(), 0x004E);
    assert_eq!(
        CIPHERSUITE,
        Ciphersuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519
    );
    send(&a, &b, &g, b"hello from A");
    send(&b, &a, &g, b"hello from B");
    assert_eq!(a.group_epoch(&g).unwrap(), b.group_epoch(&g).unwrap());
}

#[test]
fn state_survives_restart_and_a_second_exchange_works() {
    let (da, db) = (TempDb::new("a"), TempDb::new("b"));
    let (ka, kb, g) = {
        let a = Device::open(&da.0).unwrap();
        let b = Device::open(&db.0).unwrap();
        let g = pair(&a, &b);
        send(&a, &b, &g, b"before restart A");
        send(&b, &a, &g, b"before restart B");
        (a.public_key(), b.public_key(), g)
    };
    let a = Device::open(&da.0).unwrap();
    let b = Device::open(&db.0).unwrap();
    assert_eq!(a.public_key(), ka);
    assert_eq!(b.public_key(), kb);
    assert_eq!(a.groups().unwrap(), vec![g.clone()]);
    assert_eq!(b.groups().unwrap(), vec![g.clone()]);
    send(&a, &b, &g, b"after restart A");
    send(&b, &a, &g, b"after restart B");
}

#[test]
fn key_package_for_another_device_key_is_refused() {
    let (da, db, dc) = (TempDb::new("a"), TempDb::new("b"), TempDb::new("c"));
    let a = Device::open(&da.0).unwrap();
    let b = Device::open(&db.0).unwrap();
    let c = Device::open(&dc.0).unwrap();
    // The directory (or a malicious relay) answers a fetch for C with B's
    // KeyPackage: A refuses it.
    let kp_b = b.new_key_packages(1).unwrap().remove(0);
    assert_eq!(
        a.create_group_with_peer(&kp_b, &c.public_key())
            .unwrap_err(),
        Error::IdentityMismatch
    );
    // A group with oneself is refused too.
    let kp_a = a.new_key_packages(1).unwrap().remove(0);
    assert!(matches!(
        a.create_group_with_peer(&kp_a, &a.public_key())
            .unwrap_err(),
        Error::Refused(_)
    ));
}

/// Profile 0.2 is 0x004E. The other X-Wing
/// suite, 0x004F, is neither offered nor accepted.
#[test]
fn suite_0x004f_is_neither_offered_nor_accepted() {
    use openmls::prelude::tls_codec::Deserialize as _;
    use openmls::prelude::*;
    let (da, db) = (TempDb::new("a"), TempDb::new("b"));
    let a = Device::open(&da.0).unwrap();
    let b = Device::open(&db.0).unwrap();
    // Not offered: capabilities, the descriptor and every KeyPackage this
    // device publishes name 0x004E only.
    let only_004e = [VerifiableCiphersuite::from(
        Ciphersuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519,
    )];
    assert_eq!(
        securecore_core::profile::capabilities().ciphersuites(),
        &only_004e
    );
    let d = securecore_core::profile::descriptor();
    assert!(d.contains("suite=0x004e") && !d.contains("0x004f"), "{d}");
    for kp in b
        .new_key_packages(3)
        .unwrap()
        .into_iter()
        .chain([b.new_last_resort_key_package().unwrap()])
    {
        let kp = match MlsMessageIn::tls_deserialize_exact(kp.as_slice())
            .unwrap()
            .extract()
        {
            MlsMessageBodyIn::KeyPackage(k) => k
                .validate(
                    OpenMlsRustCrypto::default().crypto(),
                    ProtocolVersion::Mls10,
                )
                .unwrap(),
            _ => unreachable!(),
        };
        assert_eq!(u16::from(kp.ciphersuite()), 0x004E);
        assert_eq!(kp.leaf_node().capabilities().ciphersuites(), &only_004e);
    }
    // Not accepted: a well-formed, correctly signed, self-bound KeyPackage on
    // 0x004F is refused before any group exists.
    let provider = OpenMlsRustCrypto::default();
    let suite = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;
    let signer = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
    let cwk = CredentialWithKey {
        credential: BasicCredential::new(signer.to_public_vec()).into(),
        signature_key: signer.to_public_vec().into(),
    };
    let kp = KeyPackage::builder()
        .leaf_node_capabilities(Capabilities::new(None, Some(&[suite]), None, None, None))
        .build(suite, &provider, &signer, cwk)
        .unwrap();
    let bytes = MlsMessageOut::from(kp.key_package().clone())
        .tls_serialize_detached()
        .unwrap();
    assert_eq!(
        a.create_group_with_peer(&bytes, signer.public())
            .unwrap_err(),
        securecore_core::Error::WrongCiphersuite
    );
    assert!(a.groups().unwrap().is_empty());
}

#[test]
fn classical_suite_key_package_is_refused() {
    let (da, db) = (TempDb::new("a"), TempDb::new("b"));
    let a = Device::open(&da.0).unwrap();
    let _b = Device::open(&db.0).unwrap();
    // A well-formed, correctly signed, self-bound KeyPackage on the classical
    // suite 0x0003: a downgrade the profile must not accept.
    let provider = OpenMlsRustCrypto::default();
    let suite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
    let signer = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
    let cwk = CredentialWithKey {
        credential: BasicCredential::new(signer.to_public_vec()).into(),
        signature_key: signer.to_public_vec().into(),
    };
    let kp = KeyPackage::builder()
        .build(suite, &provider, &signer, cwk)
        .unwrap();
    let bytes = MlsMessageOut::from(kp.key_package().clone())
        .tls_serialize_detached()
        .unwrap();
    assert_eq!(
        a.create_group_with_peer(&bytes, signer.public())
            .unwrap_err(),
        Error::WrongCiphersuite
    );
}

/// A KeyPackage on an ECDSA suite is refused on its
/// suite BEFORE any signature is verified. The signature here is corrupted: if OpenMLS verified it first the answer
/// would be InvalidKeyPackage; WrongCiphersuite proves the ECDSA (crypto-bigint 0.5) code was never reached.
#[test]
fn p256_suite_key_package_is_refused_before_any_signature_check() {
    let (da, db) = (TempDb::new("a"), TempDb::new("b"));
    let a = Device::open(&da.0).unwrap();
    let _b = Device::open(&db.0).unwrap();
    let provider = OpenMlsRustCrypto::default();
    let suite = Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256;
    let signer = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
    let cwk = CredentialWithKey {
        credential: BasicCredential::new(signer.to_public_vec()).into(),
        signature_key: signer.to_public_vec().into(),
    };
    let kp = KeyPackage::builder()
        .build(suite, &provider, &signer, cwk)
        .unwrap();
    let mut bytes = MlsMessageOut::from(kp.key_package().clone())
        .tls_serialize_detached()
        .unwrap();
    // The KeyPackage ends with its signature: corrupt its last byte.
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    assert_eq!(
        a.create_group_with_peer(&bytes, signer.public())
            .unwrap_err(),
        Error::WrongCiphersuite
    );
    assert!(a.groups().unwrap().is_empty());
}

#[test]
fn replayed_tampered_misrouted_and_oversized_messages_fail_closed() {
    let (da, db, dc) = (TempDb::new("a"), TempDb::new("b"), TempDb::new("c"));
    let a = Device::open(&da.0).unwrap();
    let b = Device::open(&db.0).unwrap();
    let c = Device::open(&dc.0).unwrap();
    let kp = b.new_key_packages(1).unwrap().remove(0);
    let created = a.create_group_with_peer(&kp, &b.public_key()).unwrap();
    // A Welcome for B cannot be used by C.
    c.expect_peer(&a.public_key()).unwrap();
    assert!(c.process_incoming(&created.welcome).is_err());
    b.expect_peer(&a.public_key()).unwrap();
    assert!(matches!(
        b.process_incoming(&created.welcome).unwrap(),
        Incoming::Joined { .. }
    ));
    // A replayed Welcome is refused (the KeyPackage was consumed).
    assert!(b.process_incoming(&created.welcome).is_err());

    let ct = a.encrypt(&created.group_id, b"once").unwrap();
    // Tampered ciphertext.
    let mut bad = ct.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert!(b.process_incoming(&bad).is_err());
    // The genuine message still decrypts once ...
    assert!(matches!(
        b.process_incoming(&ct).unwrap(),
        Incoming::Application { .. }
    ));
    // ... and its replay is refused.
    assert!(b.process_incoming(&ct).is_err());
    // C is not a member and holds no state for the group.
    assert_eq!(c.process_incoming(&ct).unwrap_err(), Error::UnknownGroup);
    // Trailing bytes and oversize input are refused before decoding.
    let mut trailing = a.encrypt(&created.group_id, b"x").unwrap();
    trailing.push(0);
    assert_eq!(b.process_incoming(&trailing).unwrap_err(), Error::Malformed);
    assert_eq!(
        b.process_incoming(&vec![0u8; securecore_core::MAX_MESSAGE_BYTES + 1])
            .unwrap_err(),
        Error::TooLarge
    );
    assert_eq!(
        a.encrypt(
            &created.group_id,
            &vec![0u8; securecore_core::MAX_PLAINTEXT_BYTES + 1]
        )
        .unwrap_err(),
        Error::TooLarge
    );
    // A KeyPackage delivered as if it were a message is refused.
    assert!(matches!(
        b.process_incoming(&kp).unwrap_err(),
        Error::Refused(_)
    ));
    // Garbage.
    assert_eq!(
        b.process_incoming(&[1, 2, 3]).unwrap_err(),
        Error::Malformed
    );
}

#[test]
fn relay_challenge_signature_is_domain_separated_ed25519() {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let d = TempDb::new("a");
    let a = Device::open(&d.0).unwrap();
    let nonce = [7u8; 32];
    let sig = a.sign_relay_challenge(&nonce).unwrap();
    let vk = VerifyingKey::from_bytes(&a.public_key().try_into().unwrap()).unwrap();
    let sig = Signature::from_slice(&sig).unwrap();
    let mut msg = RELAY_AUTH_DOMAIN.to_vec();
    msg.extend_from_slice(&nonce);
    assert!(vk.verify(&msg, &sig).is_ok());
    // The raw nonce alone (the legacy relay's auth message) does not verify.
    assert!(vk.verify(&nonce, &sig).is_err());
    assert!(!a.at_rest_sealed());
}

/// AI gateway auth: its own label, bound to one host, never interchangeable with the relay's.
#[test]
fn gateway_challenge_signature_is_domain_and_audience_separated() {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let d = TempDb::new("gw");
    let a = Device::open(&d.0).unwrap();
    let vk = VerifyingKey::from_bytes(&a.public_key().try_into().unwrap()).unwrap();
    let nonce = [9u8; 32];
    let host = "ai.oqulta.com";

    let sig = Signature::from_slice(&a.sign_gateway_challenge(host, &nonce).unwrap()).unwrap();
    let mut msg = GATEWAY_AUTH_DOMAIN.to_vec();
    msg.push(u8::try_from(host.len()).unwrap());
    msg.extend_from_slice(host.as_bytes());
    msg.extend_from_slice(&nonce);
    assert_eq!(gateway_auth_message(host, &nonce).unwrap(), msg);
    assert!(vk.verify(&msg, &sig).is_ok());

    // Another audience (a different gateway host) does not accept it.
    assert!(vk
        .verify(
            &gateway_auth_message("gateway.example.invalid", &nonce).unwrap(),
            &sig
        )
        .is_err());
    // A gateway signature never verifies as a relay login (v2 domain or v1 raw nonce).
    assert!(vk.verify(&relay_auth_message(&nonce), &sig).is_err());
    assert!(vk.verify(&nonce, &sig).is_err());

    // A relay signature never verifies as a gateway login, whatever the gateway host.
    let rsig = Signature::from_slice(&a.sign_relay_challenge(&nonce).unwrap()).unwrap();
    assert!(vk.verify(&msg, &rsig).is_err());
    assert_ne!(GATEWAY_AUTH_DOMAIN, RELAY_AUTH_DOMAIN);
    // Neither label is a prefix of the other, so no nonce or audience choice makes the messages collide.
    assert!(!GATEWAY_AUTH_DOMAIN.starts_with(RELAY_AUTH_DOMAIN));
    assert!(!RELAY_AUTH_DOMAIN.starts_with(GATEWAY_AUTH_DOMAIN));
    // Both start with 'o', which as an MLS varint prefix rules out parsing as SignContent.
    assert_eq!(GATEWAY_AUTH_DOMAIN[0], b'o');
}

#[test]
fn gateway_challenge_refuses_attacker_shaped_input() {
    let d = TempDb::new("gw-bad");
    let a = Device::open(&d.0).unwrap();
    let n = [1u8; 32];
    for bad_nonce in [&[0u8; 31][..], &[0u8; 33][..], &[][..]] {
        assert_eq!(
            a.sign_gateway_challenge("ai.oqulta.com", bad_nonce),
            Err(Error::Malformed)
        );
    }
    let long = format!("{}.com", "a".repeat(250));
    for bad_host in [
        "",
        "AI.oqulta.com",
        "ai.oqulta.com.",
        ".ai",
        "ai..oqulta.com",
        "-ai.oqulta.com",
        "ai-.oqulta.com",
        "ai oqulta.com",
        "ai.oqulta.com/x",
        "ai.oqulta.com:443",
        "ai\0.com",
        "ai.oqülta.com",
        long.as_str(),
    ] {
        assert_eq!(
            a.sign_gateway_challenge(bad_host, &n),
            Err(Error::Malformed),
            "{bad_host:?}"
        );
    }
    assert!(a.sign_gateway_challenge("localhost", &n).is_ok());
    assert!(a
        .sign_gateway_challenge("gateway.example.invalid", &n)
        .is_ok());
}

/// The accepted host set is explicit: lengths at the RFC 1035 limits, punycode.
#[test]
fn gateway_audience_limits_are_pinned() {
    let n = [2u8; 32];
    let label63 = "a".repeat(63);
    let label64 = "a".repeat(64);
    let host = |labels: &[&str]| labels.join(".");
    // 253 bytes: 63 + 1 + 63 + 1 + 63 + 1 + 61.
    let h253 = host(&[&label63, &label63, &label63, &"b".repeat(61)]);
    let h254 = host(&[&label63, &label63, &label63, &"b".repeat(62)]);
    assert_eq!(h253.len(), 253);
    assert_eq!(h254.len(), 254);
    assert!(gateway_auth_message(&h253, &n).is_ok());
    assert_eq!(gateway_auth_message(&h254, &n), Err(Error::Malformed));
    assert!(gateway_auth_message(&format!("{label63}.com"), &n).is_ok());
    assert_eq!(
        gateway_auth_message(&format!("{label64}.com"), &n),
        Err(Error::Malformed)
    );
    assert!(gateway_auth_message("xn--ai-oqulta-9db.com", &n).is_ok());
}

/// Reading a gateway message as an MLS SignContent (RFC 9420 §5.1.2): it starts with the label's
/// variable-length size (§2.1.2). For the shortest and the longest gateway messages that declared size is
/// larger than the whole message, so the decode can only fail.
#[test]
fn gateway_message_never_decodes_as_mls_sign_content() {
    fn mls_varint(b: &[u8]) -> Option<(usize, usize)> {
        let first = *b.first()?;
        let len = 1usize << (first >> 6);
        if len > 4 || b.len() < len {
            return None;
        }
        let mut v = usize::from(first & 0x3f);
        for x in &b[1..len] {
            v = (v << 8) | usize::from(*x);
        }
        Some((v, len))
    }
    let n = [0xffu8; 32];
    let longest =
        "a".repeat(63) + "." + &"a".repeat(63) + "." + &"a".repeat(63) + "." + &"a".repeat(61);
    for host in ["a", longest.as_str()] {
        let m = gateway_auth_message(host, &n).unwrap();
        let (declared, prefix) = mls_varint(&m).unwrap();
        assert_eq!(declared, 0x2f71);
        assert!(
            declared + prefix > m.len(),
            "label size {declared} must overrun a {}-byte message",
            m.len()
        );
    }
}

/// Test vector for verifiers (the gateway checks its own encoding against these bytes).
#[test]
fn gateway_auth_message_test_vector() {
    let m = gateway_auth_message("ai.oqulta.com", &[0x11u8; 32]).unwrap();
    let mut want = b"oqulta-ai-auth-v1\0".to_vec();
    want.push(13);
    want.extend_from_slice(b"ai.oqulta.com");
    want.extend_from_slice(&[0x11u8; 32]);
    assert_eq!(m, want);
    assert_eq!(m.len(), 18 + 1 + 13 + 32);
}
