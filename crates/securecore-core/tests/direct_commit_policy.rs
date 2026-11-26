//! Profile 0.3: in a 1:1 conversation the ONLY Commit a device accepts from its peer is a path-only
//! self-update that keeps the peer's identity (same signature key, self-bound credential). Everything else is
//! refused before any merge, and the stored group is unchanged. The peer's Commits here are forged with raw
//! OpenMLS, as an attacker controlling the peer's client would.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    missing_docs
)]

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use securecore_core::{
    create_group_with_peer, group_epoch, group_epoch_authenticator, new_key_package,
    process_incoming, DeviceIdentity, Error, Incoming,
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
    fn raw(&self, g: &[u8]) -> MlsGroup {
        MlsGroup::load(self.p.storage(), &GroupId::from_slice(g))
            .unwrap()
            .unwrap()
    }
}

/// A starts a 1:1 conversation with B; B joins.
fn pair() -> (M, M, Vec<u8>) {
    let (a, b) = (m(), m());
    let kp = new_key_package(&b.p, &b.id).unwrap();
    let created = create_group_with_peer(&a.p, &a.id, &kp, &b.key()).unwrap();
    assert!(matches!(
        process_incoming(&b.p, &b.id, &created.welcome, &[a.key()]).unwrap(),
        Incoming::Joined {
            group_chat: false,
            ..
        }
    ));
    (a, b, created.group_id)
}

fn state(x: &M, g: &[u8]) -> (u64, Vec<u8>) {
    (
        group_epoch(&x.p, g).unwrap(),
        group_epoch_authenticator(&x.p, g).unwrap(),
    )
}

fn refused_unchanged(x: &M, g: &[u8], bytes: &[u8]) {
    let before = state(x, g);
    let r = process_incoming(&x.p, &x.id, bytes, &[]);
    assert!(
        matches!(r, Err(Error::Refused(_)) | Err(Error::IdentityMismatch)),
        "{r:?}"
    );
    assert_eq!(
        state(x, g),
        before,
        "a refused 1:1 Commit changed the stored group"
    );
}

#[test]
fn d0_an_honest_path_only_self_update_is_accepted() {
    let (a, b, g) = pair();
    let mut raw = b.raw(&g);
    let bundle = raw
        .self_update(&b.p, b.id.key_pair(), LeafNodeParameters::default())
        .unwrap();
    let bytes = bundle.into_commit().tls_serialize_detached().unwrap();
    let before = state(&a, &g).0;
    assert!(matches!(
        process_incoming(&a.p, &a.id, &bytes, &[]).unwrap(),
        Incoming::GroupChanged(_)
    ));
    assert_eq!(state(&a, &g).0, before + 1);
}

#[test]
fn d1_a_commit_removing_the_other_party_is_refused() {
    let (a, b, g) = pair();
    let mut raw = b.raw(&g);
    let a_leaf = raw
        .members()
        .find(|mb| mb.signature_key == a.key())
        .unwrap()
        .index;
    let (commit, _, _) = raw
        .remove_members(&b.p, b.id.key_pair(), &[a_leaf])
        .unwrap();
    refused_unchanged(&a, &g, &commit.tls_serialize_detached().unwrap());
}

#[test]
fn d2_a_commit_with_a_group_context_extensions_proposal_is_refused() {
    let (a, b, g) = pair();
    let mut raw = b.raw(&g);
    // A standard, always-valid extension: the point is that ANY group-context change is refused in a 1:1.
    let ext = Extensions::single(Extension::RequiredCapabilities(
        RequiredCapabilitiesExtension::new(&[], &[], &[]),
    ))
    .unwrap();
    let (commit, _, _) = raw
        .update_group_context_extensions(&b.p, ext, b.id.key_pair())
        .unwrap();
    refused_unchanged(&a, &g, &commit.tls_serialize_detached().unwrap());
}

fn path_commit_with_new_signer(b: &M, g: &[u8], identity: Option<Vec<u8>>) -> Vec<u8> {
    let newkp = openmls_basic_credential::SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
    let newpub = newkp.to_public_vec();
    let mut raw = b.raw(g);
    let bundle = raw
        .self_update_with_new_signer(
            &b.p,
            b.id.key_pair(),
            NewSignerBundle {
                signer: &newkp,
                credential_with_key: CredentialWithKey {
                    credential: BasicCredential::new(identity.unwrap_or_else(|| newpub.clone()))
                        .into(),
                    signature_key: newpub.into(),
                },
            },
            LeafNodeParameters::default(),
        )
        .unwrap();
    bundle.into_commit().tls_serialize_detached().unwrap()
}

#[test]
fn d3_a_self_update_that_swaps_the_peers_identity_is_refused() {
    let (a, b, g) = pair();
    let bytes = path_commit_with_new_signer(&b, &g, None);
    let before = state(&a, &g);
    assert_eq!(
        process_incoming(&a.p, &a.id, &bytes, &[]),
        Err(Error::IdentityMismatch)
    );
    assert_eq!(state(&a, &g), before);
}

#[test]
fn d4_a_self_update_with_a_credential_that_is_not_self_bound_is_refused() {
    let (a, b, g) = pair();
    let bytes = path_commit_with_new_signer(&b, &g, Some(a.key()));
    refused_unchanged(&a, &g, &bytes);
}

/// A 1:1 made under the previous profile (core rc5, 0.3.1: the context requires only `0xF0A2`), as it exists on an
/// upgraded device. Its peer may still run rc5, which refuses every peer Commit, so this build never takes a rotation
/// in it: `current_profile` is false and a peer's path-only self-update is
/// refused with DIFFERENT_PROFILE, the stored group unchanged.
#[test]
fn d5_no_rotation_in_a_1_1_made_under_the_previous_profile() {
    use securecore_core::group::{
        self, ADMINS_EXTENSION_TYPE, PARAMS_0_3_1_CAPABILITY, PARAMS_CAPABILITY,
    };
    use securecore_core::profile;
    let caps = || {
        Capabilities::new(
            None,
            Some(&[securecore_core::CIPHERSUITE]),
            Some(&[
                ExtensionType::LastResort,
                ExtensionType::Unknown(ADMINS_EXTENSION_TYPE),
                ExtensionType::Unknown(PARAMS_0_3_1_CAPABILITY),
                ExtensionType::Unknown(PARAMS_CAPABILITY),
            ]),
            None,
            Some(&[CredentialType::Basic]),
        )
    };
    let (a, b) = (m(), m());
    let cred = |x: &M| CredentialWithKey {
        credential: BasicCredential::new(x.key()).into(),
        signature_key: x.key().into(),
    };
    let required = Extensions::single(Extension::RequiredCapabilities(
        RequiredCapabilitiesExtension::new(
            &[ExtensionType::Unknown(PARAMS_0_3_1_CAPABILITY)],
            &[],
            &[],
        ),
    ))
    .unwrap();
    let config = profile::create_config_builder()
        .capabilities(caps())
        .with_group_context_extensions(required)
        .build();
    let mut ga = MlsGroup::new(&a.p, a.id.key_pair(), &config, cred(&a)).unwrap();
    let kp_b = KeyPackage::builder()
        .leaf_node_capabilities(caps())
        .key_package_lifetime(profile::key_package_lifetime())
        .build(
            securecore_core::CIPHERSUITE,
            &b.p,
            b.id.key_pair(),
            cred(&b),
        )
        .unwrap();
    let (_c, welcome, _) = ga
        .add_members(&a.p, a.id.key_pair(), &[kp_b.key_package().clone()])
        .unwrap();
    ga.merge_pending_commit(&a.p).unwrap();
    let welcome = match MlsMessageIn::tls_deserialize_exact(
        welcome.tls_serialize_detached().unwrap().as_slice(),
    )
    .unwrap()
    .extract()
    {
        MlsMessageBodyIn::Welcome(w) => w,
        _ => panic!("not a welcome"),
    };
    let mut gb = StagedWelcome::new_from_welcome(&b.p, &profile::join_config(), welcome, None)
        .unwrap()
        .into_group(&b.p)
        .unwrap();
    let g = ga.group_id().as_slice().to_vec();
    assert!(!group::group_info(&a.p, &g).unwrap().current_profile);
    // B (also upgraded, or a hostile peer) rotates; A refuses it, nothing changes.
    let bundle = gb
        .self_update(&b.p, b.id.key_pair(), LeafNodeParameters::default())
        .unwrap();
    let bytes = bundle.into_commit().tls_serialize_detached().unwrap();
    let before = state(&a, &g);
    assert_eq!(
        process_incoming(&a.p, &a.id, &bytes, &[]),
        Err(Error::Refused(securecore_core::DIFFERENT_PROFILE))
    );
    assert_eq!(state(&a, &g), before);
}
