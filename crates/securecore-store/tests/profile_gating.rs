//! Profile 0.3.1 gating: a device on another SecureCore parameter set — modelled
//! here as an "rc4-style" device: profile capabilities WITHOUT `0xF0A2` and groups whose context does not require
//! it — is refused with the typed error `DIFFERENT_PROFILE` before any group forms, in both directions, for 1:1
//! conversations and group chats, directly and on the held-invitation path. Two current devices are unaffected.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    missing_docs
)]

use std::path::PathBuf;

use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use securecore_core::group::{encode_admins, ADMINS_EXTENSION_TYPE};
use securecore_core::{profile, Error, CIPHERSUITE, DIFFERENT_PROFILE};
use securecore_store::{Delivery, Device};

struct TempDb(PathBuf);

impl TempDb {
    fn new(tag: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "securecore-gating-{tag}-{}-{n}.sqlite",
            std::process::id()
        ));
        Self(p)
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        for s in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{s}", self.0.display()));
        }
    }
}

fn device(tag: &str) -> (TempDb, Device) {
    let db = TempDb::new(tag);
    let d = Device::open(&db.0).unwrap();
    (db, d)
}

/// A device on the previous parameter set: OpenMLS directly, the 0.3 capabilities (no 0xF0A2).
struct Old {
    p: OpenMlsRustCrypto,
    s: SignatureKeyPair,
}

fn old() -> Old {
    let p = OpenMlsRustCrypto::default();
    let s = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).unwrap();
    s.store(p.storage()).unwrap();
    Old { p, s }
}

fn old_caps() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[CIPHERSUITE]),
        Some(&[
            ExtensionType::LastResort,
            ExtensionType::Unknown(ADMINS_EXTENSION_TYPE),
        ]),
        None,
        Some(&[CredentialType::Basic]),
    )
}

impl Old {
    fn key(&self) -> Vec<u8> {
        self.s.to_public_vec()
    }
    fn cred(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.key()).into(),
            signature_key: self.key().into(),
        }
    }
    fn key_package(&self) -> Vec<u8> {
        let kp = KeyPackage::builder()
            .leaf_node_capabilities(old_caps())
            .key_package_lifetime(profile::key_package_lifetime())
            .build(CIPHERSUITE, &self.p, &self.s, self.cred())
            .unwrap();
        MlsMessageOut::from(kp.key_package().clone())
            .tls_serialize_detached()
            .unwrap()
    }
    /// A Welcome for `peers` to a group made the old way: a 1:1 (no required capabilities) or a group chat that
    /// requires only 0xF0A1.
    fn welcome(&self, peers: &[(Vec<u8>, Vec<u8>)], group_chat: bool) -> Vec<u8> {
        let mut b = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .capabilities(old_caps())
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .padding_size(profile::PADDING_BYTES)
            .use_ratchet_tree_extension(true);
        if group_chat {
            b = b.with_group_context_extensions(
                Extensions::from_vec(vec![
                    Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                        &[ExtensionType::Unknown(ADMINS_EXTENSION_TYPE)],
                        &[],
                        &[],
                    )),
                    Extension::Unknown(
                        ADMINS_EXTENSION_TYPE,
                        UnknownExtension(encode_admins(&[self.key()]).unwrap()),
                    ),
                ])
                .unwrap(),
            );
        }
        let mut g = MlsGroup::new(&self.p, &self.s, &b.build(), self.cred()).unwrap();
        let kps: Vec<KeyPackage> = peers
            .iter()
            .map(|(bytes, key)| {
                securecore_core::validate_peer_key_package(&self.p, bytes, key).unwrap()
            })
            .collect();
        let (_c, w, _) = g.add_members(&self.p, &self.s, &kps).unwrap();
        w.tls_serialize_detached().unwrap()
    }
}

fn is_different_profile<T: std::fmt::Debug>(r: &Result<T, Error>) -> bool {
    matches!(r, Err(Error::Refused(why)) if *why == DIFFERENT_PROFILE)
}

fn rejected_different_profile(d: &Delivery) -> bool {
    matches!(d, Delivery::Rejected(Error::Refused(why)) if *why == DIFFERENT_PROFILE)
}

#[test]
fn an_rc4_style_key_package_is_refused_for_a_1_1_start_and_a_group_add() {
    let (_db, a) = device("a");
    let o = old();
    a.expect_peer(&o.key()).unwrap();
    let r = a.start_conversation(&o.key_package(), &o.key(), b"hi");
    assert!(is_different_profile(&r), "{r:?}");
    // Group chat add.
    let (_db2, b) = device("b");
    let (_db3, c) = device("c");
    for k in [b.public_key(), c.public_key()] {
        a.expect_peer(&k).unwrap();
    }
    let kpb = (b.new_key_packages(1).unwrap().remove(0), b.public_key());
    let kpc = (c.new_key_packages(1).unwrap().remove(0), c.public_key());
    let op = a.create_group_chat(&[kpb, kpc]).unwrap();
    a.group_op_done(&op.group_id, &op.envelope_id, true)
        .unwrap();
    let r = a.group_add(&op.group_id, &[(o.key_package(), o.key())]);
    assert!(is_different_profile(&r), "{r:?}");
}

#[test]
fn an_rc4_style_1_1_welcome_is_refused_directly_and_never_held() {
    let o = old();
    // Not expected: before 0.3.1 this would have been held as an invitation.
    let (_db, held) = device("held");
    let w = o.welcome(
        &[(
            held.new_key_packages(1).unwrap().remove(0),
            held.public_key(),
        )],
        false,
    );
    let d = held.process_envelope("w1", &[&w], Some(&o.key())).remove(0);
    assert!(rejected_different_profile(&d), "{d:?}");
    assert!(held.pending_invitations().unwrap().is_empty());
    // Expected: refused all the same, nothing stored.
    let (_db2, direct) = device("direct");
    direct.expect_peer(&o.key()).unwrap();
    let w = o.welcome(
        &[(
            direct.new_key_packages(1).unwrap().remove(0),
            direct.public_key(),
        )],
        false,
    );
    let d = direct
        .process_envelope("w2", &[&w], Some(&o.key()))
        .remove(0);
    assert!(rejected_different_profile(&d), "{d:?}");
    assert!(direct.groups().unwrap().is_empty());
}

#[test]
fn an_rc4_style_group_chat_welcome_is_refused_directly_and_never_held() {
    let o = old();
    let (_db, held) = device("gheld");
    let (_db2, other) = device("gother");
    let w = o.welcome(
        &[
            (
                held.new_key_packages(1).unwrap().remove(0),
                held.public_key(),
            ),
            (
                other.new_key_packages(1).unwrap().remove(0),
                other.public_key(),
            ),
        ],
        true,
    );
    let d = held.process_envelope("g1", &[&w], Some(&o.key())).remove(0);
    assert!(rejected_different_profile(&d), "{d:?}");
    assert!(held.pending_invitations().unwrap().is_empty());
    other.expect_peer(&o.key()).unwrap();
    let d = other
        .process_envelope("g2", &[&w], Some(&o.key()))
        .remove(0);
    assert!(rejected_different_profile(&d), "{d:?}");
    assert!(other.groups().unwrap().is_empty());
}

#[test]
fn two_current_devices_still_start_a_1_1_conversation() {
    let (_db, a) = device("ca");
    let (_db2, b) = device("cb");
    a.expect_peer(&b.public_key()).unwrap();
    b.expect_peer(&a.public_key()).unwrap();
    let kp = b.new_key_packages(1).unwrap().remove(0);
    let started = a
        .start_conversation(&kp, &b.public_key(), b"hello")
        .unwrap();
    let items: Vec<&[u8]> = vec![&started.welcome, &started.first_message];
    let out = b.process_envelope("s1", &items, Some(&a.public_key()));
    assert!(
        out.iter().all(|d| matches!(d, Delivery::Processed(..))),
        "{out:?}"
    );
}

/// A substituted KeyPackage (another device's, here also on the old parameter set) reports the
/// substitution — IdentityMismatch — not the benign "different profile".
#[test]
fn a_substituted_old_profile_key_package_reports_identity_mismatch() {
    let (_db, a) = device("sub");
    let o = old();
    let impostor = old();
    a.expect_peer(&o.key()).unwrap();
    let r = a.start_conversation(&impostor.key_package(), &o.key(), b"hi");
    assert!(matches!(r, Err(Error::IdentityMismatch)), "{r:?}");
}
