//! A Welcome that would replace a local group must come from
//! an effective admin of the LOCAL group (read before the replace), never from whoever built the Welcome.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    missing_docs
)]
use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use securecore_core::group::{self, ADMINS_EXTENSION_TYPE};
use securecore_core::{
    encrypt, group_epoch, new_key_package, process_incoming, process_incoming_replacing,
    validate_peer_key_package, DeviceIdentity,
};

struct M {
    p: OpenMlsRustCrypto,
    id: DeviceIdentity,
}
fn m() -> M {
    M {
        p: OpenMlsRustCrypto::default(),
        id: DeviceIdentity::generate().unwrap(),
    }
}
impl M {
    fn key(&self) -> Vec<u8> {
        self.id.public_key().to_vec()
    }
}

fn setup() -> (Vec<M>, Vec<u8>) {
    let ms: Vec<M> = (0..4).map(|_| m()).collect();
    let invites: Vec<_> = ms[1..]
        .iter()
        .map(|x| (new_key_package(&x.p, &x.id).unwrap(), x.key()))
        .collect();
    let created = group::create_group_chat(&ms[0].p, &ms[0].id, &invites).unwrap();
    for x in &ms[1..] {
        process_incoming(&x.p, &x.id, &created.welcome, &[ms[0].key()]).unwrap();
    }
    (ms, created.group_id)
}

/// A NON-admin member B (a contact of D) forks the group: a brand-new MLS group with the SAME group id, B as its
/// only admin, epoch inflated by empty commits. Even with D's group listed as wedged (one junk item a relay can
/// attribute to anyone), B's Welcome is refused and D keeps its group chat.
#[test]
fn r5_1_wedged_replace_refuses_a_forked_group_from_a_non_admin_contact() {
    let (ms, g) = setup();
    let (b, d) = (&ms[1], &ms[3]);
    let fork_p = OpenMlsRustCrypto::default(); // B's second storage, same identity
    let exts = Extensions::from_vec(vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[
                ExtensionType::Unknown(ADMINS_EXTENSION_TYPE),
                ExtensionType::Unknown(group::PARAMS_CAPABILITY),
            ],
            &[],
            &[],
        )),
        Extension::Unknown(
            ADMINS_EXTENSION_TYPE,
            UnknownExtension(group::encode_admins(&[b.key()]).unwrap()),
        ),
    ])
    .unwrap();
    let cfg = securecore_core::profile::create_config_builder()
        .with_group_context_extensions(exts)
        .build();
    let mut fork = MlsGroup::new_with_group_id(
        &fork_p,
        b.id.key_pair(),
        &cfg,
        GroupId::from_slice(&g),
        CredentialWithKey {
            credential: BasicCredential::new(b.key()).into(),
            signature_key: b.key().into(),
        },
    )
    .unwrap();
    for _ in 0..5 {
        let _ = fork
            .self_update(&fork_p, b.id.key_pair(), LeafNodeParameters::default())
            .unwrap();
        fork.merge_pending_commit(&fork_p).unwrap();
    }
    let kp = validate_peer_key_package(&fork_p, &new_key_package(&d.p, &d.id).unwrap(), &d.key())
        .unwrap();
    let (_c, welcome, _) = fork.add_members(&fork_p, b.id.key_pair(), &[kp]).unwrap();
    fork.merge_pending_commit(&fork_p).unwrap();
    let w = welcome.tls_serialize_detached().unwrap();
    // Without the wedge mark: refused (active group).
    assert!(process_incoming(&d.p, &d.id, &w, &[b.key()]).is_err());
    // With the wedge mark: still refused, nothing changed.
    let r = process_incoming_replacing(&d.p, &d.id, &w, &[b.key()], std::slice::from_ref(&g));
    assert!(
        matches!(r, Err(securecore_core::Error::Refused(_))),
        "{r:?}"
    );
    assert_eq!(group_epoch(&d.p, &g).unwrap(), 1);
    assert_eq!(
        group::group_info(&d.p, &g).unwrap().admins,
        vec![ms[0].key()]
    );
    // The real admin A's messages still reach D.
    let real = encrypt(&ms[0].p, &ms[0].id, &g, b"from real admin").unwrap();
    assert!(process_incoming(&d.p, &d.id, &real, &[]).is_ok());
}

/// The same fork against a group this device was REMOVED from (the GRP-R-5 re-add path): refused too; only an
/// effective admin of the local group may add it back.
#[test]
fn r5_1_inactive_replace_refuses_a_forked_group_from_a_non_admin_contact() {
    let (ms, g) = setup();
    let (b, d) = (&ms[1], &ms[3]);
    let d_leaf = group::group_info(&ms[0].p, &g)
        .unwrap()
        .members
        .iter()
        .position(|k| *k == d.key())
        .unwrap();
    let mut a = MlsGroup::load(ms[0].p.storage(), &GroupId::from_slice(&g))
        .unwrap()
        .unwrap();
    let (rm, _, _) = a
        .remove_members(
            &ms[0].p,
            ms[0].id.key_pair(),
            &[LeafNodeIndex::new(u32::try_from(d_leaf).unwrap())],
        )
        .unwrap();
    a.merge_pending_commit(&ms[0].p).unwrap();
    process_incoming(&d.p, &d.id, &rm.tls_serialize_detached().unwrap(), &[]).unwrap();
    assert!(!group::group_info(&d.p, &g).unwrap().active);
    let fork_p = OpenMlsRustCrypto::default();
    let exts = Extensions::from_vec(vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[
                ExtensionType::Unknown(ADMINS_EXTENSION_TYPE),
                ExtensionType::Unknown(group::PARAMS_CAPABILITY),
            ],
            &[],
            &[],
        )),
        Extension::Unknown(
            ADMINS_EXTENSION_TYPE,
            UnknownExtension(group::encode_admins(&[b.key()]).unwrap()),
        ),
    ])
    .unwrap();
    let cfg = securecore_core::profile::create_config_builder()
        .with_group_context_extensions(exts)
        .build();
    let mut fork = MlsGroup::new_with_group_id(
        &fork_p,
        b.id.key_pair(),
        &cfg,
        GroupId::from_slice(&g),
        CredentialWithKey {
            credential: BasicCredential::new(b.key()).into(),
            signature_key: b.key().into(),
        },
    )
    .unwrap();
    for _ in 0..5 {
        let _ = fork
            .self_update(&fork_p, b.id.key_pair(), LeafNodeParameters::default())
            .unwrap();
        fork.merge_pending_commit(&fork_p).unwrap();
    }
    let kp = validate_peer_key_package(&fork_p, &new_key_package(&d.p, &d.id).unwrap(), &d.key())
        .unwrap();
    let (_c, welcome, _) = fork.add_members(&fork_p, b.id.key_pair(), &[kp]).unwrap();
    let w = welcome.tls_serialize_detached().unwrap();
    let r = process_incoming(&d.p, &d.id, &w, &[b.key()]);
    assert!(
        matches!(r, Err(securecore_core::Error::Refused(_))),
        "{r:?}"
    );
    assert!(!group::group_info(&d.p, &g).unwrap().active);
}
