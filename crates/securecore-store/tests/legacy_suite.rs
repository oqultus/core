//! State on another suite already in a store is never used.
//!
//! Profile 0.2 is 0x004E. The v0.2 WIP builds ran on 0x004F, and the
//! RustCrypto provider supports both, so a store created by such a build can still hold a 0x004F group or
//! 0x004F KeyPackage bundles. These tests plant exactly that state in a real store file (through the same
//! upstream SQLite storage provider the device uses) and check that it is refused, consuming nothing.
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
use openmls_rust_crypto::{OpenMlsRustCrypto, RustCrypto};
use openmls_sqlite_storage::SqliteStorageProvider;
use rusqlite::Connection;
use securecore_core::Error;
use securecore_store::{Delivery, Device, JsonCodec};

const OTHER: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519; // 0x004F

struct TempDb(PathBuf);
impl TempDb {
    fn new(tag: &str) -> Self {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        Self(
            std::env::temp_dir().join(format!("sc-legacy-{tag}-{}-{n}.sqlite", std::process::id())),
        )
    }
}
impl Drop for TempDb {
    fn drop(&mut self) {
        for s in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{s}", self.0.display()));
        }
    }
}

/// A provider over the device's own store file, as an earlier build would have used it.
struct StoreProvider<'a> {
    crypto: RustCrypto,
    storage: SqliteStorageProvider<JsonCodec, &'a Connection>,
}
impl<'a> OpenMlsProvider for StoreProvider<'a> {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = SqliteStorageProvider<JsonCodec, &'a Connection>;
    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }
    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }
    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

fn caps() -> Capabilities {
    Capabilities::new(None, Some(&[OTHER]), None, None, None)
}

fn self_bound(signer: &SignatureKeyPair) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new(signer.to_public_vec()).into(),
        signature_key: signer.to_public_vec().into(),
    }
}

/// A peer living outside any SecureCore store, free to use any suite.
struct Peer {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
}
fn peer() -> Peer {
    let provider = OpenMlsRustCrypto::default();
    let signer = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
    signer.store(provider.storage()).unwrap();
    Peer { provider, signer }
}

fn create_cfg() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(OTHER)
        .capabilities(caps())
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build()
}

fn join_cfg() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build()
}

#[test]
fn frz1_a_stored_group_on_another_suite_is_never_used() {
    let db = TempDb::new("group");
    let device_key = Device::open(&db.0).unwrap().public_key();
    let p = peer();

    // What a 0x004F build would have left: the device created a 0x004F group with the peer.
    let (group_id, p_group) = {
        let conn = Connection::open(&db.0).unwrap();
        let prov = StoreProvider {
            crypto: RustCrypto::default(),
            storage: SqliteStorageProvider::new(&conn),
        };
        let signer =
            SignatureKeyPair::read(prov.storage(), &device_key, SignatureScheme::ED25519).unwrap();
        let p_kp = KeyPackage::builder()
            .leaf_node_capabilities(caps())
            .build(OTHER, &p.provider, &p.signer, self_bound(&p.signer))
            .unwrap();
        let mut g = MlsGroup::new(&prov, &signer, &create_cfg(), self_bound(&signer)).unwrap();
        let (_c, welcome, _) = g
            .add_members(&prov, &signer, &[p_kp.key_package().clone()])
            .unwrap();
        g.merge_pending_commit(&prov).unwrap();
        conn.execute(
            "INSERT INTO securecore_groups (group_id, created_at) VALUES (?1, 0)",
            [g.group_id().as_slice()],
        )
        .unwrap();
        let w = match MlsMessageIn::from(welcome).extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => unreachable!(),
        };
        let pg = StagedWelcome::new_from_welcome(&p.provider, &join_cfg(), w, None)
            .unwrap()
            .into_group(&p.provider)
            .unwrap();
        (g.group_id().as_slice().to_vec(), pg)
    };

    let d = Device::open(&db.0).unwrap();
    assert_eq!(
        d.group_ciphersuite(&group_id).unwrap(),
        0x004F,
        "planted as intended"
    );
    let peer_key = p.signer.to_public_vec();
    // Not a conversation, cannot be sent on, and its messages are refused.
    assert_eq!(d.conversation_for(&peer_key).unwrap(), None);
    assert_eq!(
        d.encrypt(&group_id, b"x").unwrap_err(),
        Error::WrongCiphersuite
    );
    let mut p_group = p_group;
    let msg = p_group
        .create_message(&p.provider, &p.signer, b"on the refused suite")
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let out = d.process_envelope("e1", &[&msg], Some(&peer_key));
    assert!(
        matches!(&out[0], Delivery::Rejected(Error::WrongCiphersuite)),
        "{out:?}"
    );
    assert!(d.inbox().unwrap().is_empty());
}

#[test]
fn frz2_a_welcome_on_another_suite_is_refused_directly_and_when_held() {
    for expected_first in [true, false] {
        let db = TempDb::new("welcome");
        let device_key = Device::open(&db.0).unwrap().public_key();
        let p = peer();
        let peer_key = p.signer.to_public_vec();

        // What a 0x004F build would have left: a published 0x004F KeyPackage bundle in the store.
        let kp = {
            let conn = Connection::open(&db.0).unwrap();
            let prov = StoreProvider {
                crypto: RustCrypto::default(),
                storage: SqliteStorageProvider::new(&conn),
            };
            let signer =
                SignatureKeyPair::read(prov.storage(), &device_key, SignatureScheme::ED25519)
                    .unwrap();
            KeyPackage::builder()
                .leaf_node_capabilities(caps())
                .build(OTHER, &prov, &signer, self_bound(&signer))
                .unwrap()
                .key_package()
                .clone()
        };
        // The peer invites the device on 0x004F with that KeyPackage.
        let mut pg =
            MlsGroup::new(&p.provider, &p.signer, &create_cfg(), self_bound(&p.signer)).unwrap();
        let (_c, welcome, _) = pg.add_members(&p.provider, &p.signer, &[kp]).unwrap();
        let welcome = welcome.tls_serialize_detached().unwrap();

        let d = Device::open(&db.0).unwrap();
        if expected_first {
            d.expect_peer(&peer_key).unwrap();
        }
        let out = d.process_envelope("w1", &[&welcome], Some(&peer_key));
        assert!(
            matches!(&out[0], Delivery::Rejected(Error::WrongCiphersuite)),
            "expected_first={expected_first}: {out:?}"
        );
        // Never held for later either, so expect_peer cannot join it afterwards.
        assert!(d.pending_invitations().unwrap().is_empty());
        let released = d.expect_peer(&peer_key).unwrap();
        assert!(released.delivered.is_empty());
        assert!(d.groups().unwrap().is_empty());
    }
}
