//! Adversarial group-chat tests at the core boundary: a malicious member
//! drives OpenMLS directly (bypassing every local SecureCore check) and an
//! honest member's `process_incoming` must refuse what the profile 0.3 policy
//! forbids, with no change to its stored group.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    missing_docs
)]

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use securecore_core::group::{self, ADMINS_EXTENSION_TYPE};
use securecore_core::{
    encrypt, group_epoch, group_epoch_authenticator, new_key_package, process_incoming,
    DeviceIdentity, Error, Incoming, CIPHERSUITE,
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
    fn invite(&self) -> (Vec<u8>, Vec<u8>) {
        (new_key_package(&self.p, &self.id).unwrap(), self.key())
    }
    fn raw(&self, g: &[u8]) -> MlsGroup {
        MlsGroup::load(self.p.storage(), &GroupId::from_slice(g))
            .unwrap()
            .unwrap()
    }
    fn recv(&self, bytes: &[u8], expected: &[Vec<u8>]) -> Result<Incoming, Error> {
        process_incoming(&self.p, &self.id, bytes, expected)
    }
}

fn ser(m: &MlsMessageOut) -> Vec<u8> {
    m.tls_serialize_detached().unwrap()
}

/// A (admin) creates a group chat with B, C, D; all join.
fn setup() -> (Vec<M>, Vec<u8>) {
    let ms: Vec<M> = (0..4).map(|_| m()).collect();
    let invites: Vec<_> = ms[1..].iter().map(M::invite).collect();
    let created = group::create_group_chat(&ms[0].p, &ms[0].id, &invites).unwrap();
    for x in &ms[1..] {
        match x.recv(&created.welcome, &[ms[0].key()]).unwrap() {
            Incoming::Joined {
                group_chat: true, ..
            } => {}
            other => panic!("{other:?}"),
        }
    }
    (ms, created.group_id)
}

fn state(x: &M, g: &[u8]) -> (u64, Vec<u8>) {
    (
        group_epoch(&x.p, g).unwrap(),
        group_epoch_authenticator(&x.p, g).unwrap(),
    )
}

fn assert_refused_unchanged(x: &M, g: &[u8], bytes: &[u8]) {
    let before = state(x, g);
    let r = x.recv(bytes, &[]);
    assert!(
        matches!(r, Err(Error::Refused(_)) | Err(Error::IdentityMismatch)),
        "{r:?}"
    );
    assert_eq!(state(x, g), before, "refusal changed the stored group");
}

#[test]
fn forged_add_by_non_admin_is_refused() {
    let (ms, g) = setup();
    let intruder = m();
    let kp = KeyPackage::builder()
        .leaf_node_capabilities(securecore_core::profile::capabilities())
        .build(
            CIPHERSUITE,
            &intruder.p,
            intruder.id.key_pair(),
            CredentialWithKey {
                credential: BasicCredential::new(intruder.key()).into(),
                signature_key: intruder.key().into(),
            },
        )
        .unwrap();
    let mut b = ms[1].raw(&g);
    let (commit, welcome, _) = b
        .add_members(&ms[1].p, ms[1].id.key_pair(), &[kp.key_package().clone()])
        .unwrap();
    assert_refused_unchanged(&ms[2], &g, &ser(&commit));
    assert_refused_unchanged(&ms[0], &g, &ser(&commit));
    // The intruder's Welcome from a non-admin is refused too, even if the
    // intruder already counts B as a contact.
    let r = intruder.recv(&ser(&welcome), &[ms[1].key()]);
    assert!(matches!(r, Err(Error::Refused(_))), "{r:?}");
}

#[test]
fn forged_remove_by_non_admin_is_refused() {
    let (ms, g) = setup();
    let mut b = ms[1].raw(&g);
    let c_leaf = b
        .members()
        .find(|x| x.signature_key == ms[2].key())
        .unwrap()
        .index;
    let (commit, _, _) = b
        .remove_members(&ms[1].p, ms[1].id.key_pair(), &[c_leaf])
        .unwrap();
    assert_refused_unchanged(&ms[0], &g, &ser(&commit));
    assert_refused_unchanged(&ms[3], &g, &ser(&commit));
}

fn admins_ext(keys: &[Vec<u8>]) -> Extension {
    Extension::Unknown(
        ADMINS_EXTENSION_TYPE,
        UnknownExtension(group::encode_admins(keys).unwrap()),
    )
}

fn required_caps() -> Extension {
    Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
        &[
            ExtensionType::Unknown(ADMINS_EXTENSION_TYPE),
            ExtensionType::Unknown(group::PARAMS_CAPABILITY),
            ExtensionType::Unknown(group::AI_MEMBER_EXTENSION_TYPE),
        ],
        &[],
        &[],
    ))
}

#[test]
fn non_admin_cannot_make_itself_admin() {
    let (ms, g) = setup();
    let mut b = ms[1].raw(&g);
    let exts = Extensions::from_vec(vec![required_caps(), admins_ext(&[ms[1].key()])]).unwrap();
    let (commit, _, _) = b
        .update_group_context_extensions(&ms[1].p, exts, ms[1].id.key_pair())
        .unwrap();
    assert_refused_unchanged(&ms[0], &g, &ser(&commit));
}

#[test]
fn admin_cannot_drop_the_admin_extension() {
    let (ms, g) = setup();
    let mut a = ms[0].raw(&g);
    let exts = Extensions::from_vec(vec![required_caps()]).unwrap();
    let (commit, _, _) = a
        .update_group_context_extensions(&ms[0].p, exts, ms[0].id.key_pair())
        .unwrap();
    assert_refused_unchanged(&ms[1], &g, &ser(&commit));
}

#[test]
fn admin_may_promote_and_policy_follows_the_new_set() {
    let (ms, g) = setup();
    let mut a = ms[0].raw(&g);
    let exts = Extensions::from_vec(vec![
        required_caps(),
        admins_ext(&[ms[0].key(), ms[1].key()]),
    ])
    .unwrap();
    let (commit, _, _) = a
        .update_group_context_extensions(&ms[0].p, exts, ms[0].id.key_pair())
        .unwrap();
    a.merge_pending_commit(&ms[0].p).unwrap();
    for x in &ms[1..] {
        match x.recv(&ser(&commit), &[]).unwrap() {
            Incoming::GroupChanged(c) => assert_eq!(c.admins_after.len(), 2),
            other => panic!("{other:?}"),
        }
    }
    // B is an admin now: its remove of D is accepted by C.
    let op = group::remove_members(&ms[1].p, &ms[1].id, &g, &[ms[3].key()]).unwrap();
    group::confirm_commit(&ms[1].p, &ms[1].id, &g).unwrap();
    assert!(matches!(
        ms[2].recv(&op.commit, &[]).unwrap(),
        Incoming::GroupChanged(_)
    ));
}

#[test]
fn standalone_proposal_other_than_own_leave_is_refused() {
    let (ms, g) = setup();
    let mut b = ms[1].raw(&g);
    let c_leaf = b
        .members()
        .find(|x| x.signature_key == ms[2].key())
        .unwrap()
        .index;
    let (proposal, _) = b
        .propose_remove_member(&ms[1].p, ms[1].id.key_pair(), c_leaf)
        .unwrap();
    assert_refused_unchanged(&ms[0], &g, &ser(&proposal));
}

#[test]
fn removed_member_cannot_inject_into_a_retained_past_epoch() {
    let (ms, g) = setup();
    // D writes at epoch 1 before seeing the removal: legitimate, late.
    let late_from_d = encrypt(&ms[3].p, &ms[3].id, &g, b"late but fine").unwrap();
    let op = group::remove_members(&ms[0].p, &ms[0].id, &g, &[ms[2].key()]).unwrap();
    group::confirm_commit(&ms[0].p, &ms[0].id, &g).unwrap();
    assert!(matches!(
        ms[1].recv(&op.commit, &[]).unwrap(),
        Incoming::GroupChanged(_)
    ));
    // C never processes its removal and keeps writing at the old epoch.
    let from_c = encrypt(&ms[2].p, &ms[2].id, &g, b"injected").unwrap();
    let r = ms[1].recv(&from_c, &[]);
    assert!(matches!(r, Err(Error::Refused(_))), "{r:?}");
    match ms[1].recv(&late_from_d, &[]).unwrap() {
        Incoming::Application { plaintext, .. } => assert_eq!(plaintext, b"late but fine"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn key_package_without_group_capability_cannot_be_added() {
    let (ms, g) = setup();
    let old = m();
    // A profile 0.2 build: capabilities without 0xF0A1.
    let caps = Capabilities::new(
        None,
        Some(&[CIPHERSUITE]),
        Some(&[ExtensionType::LastResort]),
        None,
        Some(&[CredentialType::Basic]),
    );
    let kp = KeyPackage::builder()
        .leaf_node_capabilities(caps)
        .key_package_lifetime(securecore_core::profile::key_package_lifetime())
        .build(
            CIPHERSUITE,
            &old.p,
            old.id.key_pair(),
            CredentialWithKey {
                credential: BasicCredential::new(old.key()).into(),
                signature_key: old.key().into(),
            },
        )
        .unwrap();
    let bytes = ser(&kp.key_package().clone().into());
    let r = group::add_members(&ms[0].p, &ms[0].id, &g, &[(bytes, old.key())]);
    assert!(matches!(r, Err(Error::Refused(_))), "{r:?}");
}

#[test]
fn substituted_key_package_is_refused_on_add() {
    let (ms, g) = setup();
    let (e, f) = (m(), m());
    // The DS hands out F's KeyPackage when A asked for E.
    let r = group::add_members(&ms[0].p, &ms[0].id, &g, &[(f.invite().0, e.key())]);
    assert_eq!(r.unwrap_err(), Error::IdentityMismatch);
}

#[test]
fn tampered_commit_changes_nothing() {
    let (ms, g) = setup();
    let op = group::self_update(&ms[1].p, &ms[1].id, &g).unwrap();
    let mut bad = op.commit.clone();
    let n = bad.len();
    bad[n - 5] ^= 0x01;
    let before = state(&ms[2], &g);
    assert!(ms[2].recv(&bad, &[]).is_err());
    assert_eq!(state(&ms[2], &g), before);
    assert!(matches!(
        ms[2].recv(&op.commit, &[]).unwrap(),
        Incoming::GroupChanged(_)
    ));
}

#[test]
fn group_chat_shrunk_to_two_still_refuses_peer_commits_from_non_admins() {
    let (ms, g) = setup();
    for victim in [2usize, 3] {
        let op = group::remove_members(&ms[0].p, &ms[0].id, &g, &[ms[victim].key()]).unwrap();
        group::confirm_commit(&ms[0].p, &ms[0].id, &g).unwrap();
        assert!(matches!(
            ms[1].recv(&op.commit, &[]).unwrap(),
            Incoming::GroupChanged(_)
        ));
    }
    let info = group::group_info(&ms[1].p, &g).unwrap();
    assert!(info.group_chat);
    assert_eq!(info.members.len(), 2);
    let mut b = ms[1].raw(&g);
    let exts = Extensions::from_vec(vec![required_caps(), admins_ext(&[ms[1].key()])]).unwrap();
    let (commit, _, _) = b
        .update_group_context_extensions(&ms[1].p, exts, ms[1].id.key_pair())
        .unwrap();
    assert_refused_unchanged(&ms[0], &g, &ser(&commit));
}

// ---------- regressions ----------

fn path_commit_with_new_leaf(ms: &[M], g: &[u8], identity: Option<Vec<u8>>) -> Vec<u8> {
    let newkp = openmls_basic_credential::SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
    let newpub = newkp.to_public_vec();
    let mut b = ms[1].raw(g);
    let bundle = b
        .self_update_with_new_signer(
            &ms[1].p,
            ms[1].id.key_pair(),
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
fn grp_r_1_path_commit_cannot_swap_the_committers_identity() {
    let (ms, g) = setup();
    let commit = path_commit_with_new_leaf(&ms, &g, None);
    for x in [&ms[0], &ms[2]] {
        let before = state(x, &g);
        assert_eq!(x.recv(&commit, &[]), Err(Error::IdentityMismatch));
        assert_eq!(state(x, &g), before);
    }
    assert!(group::group_info(&ms[0].p, &g)
        .unwrap()
        .members
        .contains(&ms[1].key()));
}

#[test]
fn grp_r_1_path_commit_cannot_install_a_credential_that_is_not_self_bound() {
    let (ms, g) = setup();
    let commit = path_commit_with_new_leaf(&ms, &g, Some(ms[0].key()));
    assert_eq!(ms[2].recv(&commit, &[]), Err(Error::IdentityMismatch));
    // The group stays usable: the admin can still remove the attacker.
    assert!(group::group_info(&ms[2].p, &g).is_ok());
    assert!(group::remove_members(&ms[0].p, &ms[0].id, &g, &[ms[1].key()]).is_ok());
}

#[test]
fn grp_r_4_a_pending_leave_blocks_sending_with_a_typed_refusal() {
    let (ms, g) = setup();
    let prop = group::leave(&ms[3].p, &ms[3].id, &g).unwrap();
    assert!(matches!(
        ms[1].recv(&prop, &[]),
        Ok(Incoming::LeaveRequested { .. })
    ));
    assert_eq!(
        encrypt(&ms[1].p, &ms[1].id, &g, b"hello"),
        Err(Error::Refused(
            "a member's leave is waiting to be committed"
        ))
    );
    // Committing it unblocks.
    let op = group::commit_leaves(&ms[1].p, &ms[1].id, &g).unwrap();
    assert_eq!(op.removed, vec![ms[3].key()]);
    group::confirm_commit(&ms[1].p, &ms[1].id, &g).unwrap();
    assert!(encrypt(&ms[1].p, &ms[1].id, &g, b"hello").is_ok());
}

#[test]
fn grp_r_7_core_encrypt_refuses_while_an_own_commit_is_pending() {
    let (ms, g) = setup();
    group::remove_members(&ms[0].p, &ms[0].id, &g, &[ms[2].key()]).unwrap();
    assert_eq!(
        encrypt(&ms[0].p, &ms[0].id, &g, b"C must not read this"),
        Err(Error::Refused(
            "a membership change is waiting for the relay"
        ))
    );
}

#[test]
fn grp_r_12_admins_must_be_members() {
    let (ms, g) = setup();
    let mut a = ms[0].raw(&g);
    let exts = Extensions::from_vec(vec![
        required_caps(),
        admins_ext(&[ms[0].key(), vec![0xEE; 32]]),
    ])
    .unwrap();
    let (commit, _, _) = a
        .update_group_context_extensions(&ms[0].p, exts, ms[0].id.key_pair())
        .unwrap();
    assert_refused_unchanged(&ms[1], &g, &ser(&commit));
}

#[test]
fn grp_r_3_messages_more_than_one_epoch_ahead_are_refused() {
    let (ms, g) = setup();
    for _ in 0..(group::FUTURE_EPOCH_WINDOW + 1) {
        let op = group::self_update(&ms[0].p, &ms[0].id, &g).unwrap();
        group::confirm_commit(&ms[0].p, &ms[0].id, &g).unwrap();
        let _ = op;
    }
    // A is beyond the hold window ahead of B (B saw none of the Commits).
    let m = encrypt(&ms[0].p, &ms[0].id, &g, b"far ahead").unwrap();
    assert_eq!(
        ms[1].recv(&m, &[]),
        Err(Error::Refused(
            "message too far ahead of this device's epoch"
        ))
    );
}

/// A refused Commit is attributed with authentication only when its MLS signature verified and it
/// broke this profile's policy; relabelled junk (anything a relay could fabricate) names nobody.
#[test]
fn r4_7_refused_commit_attribution_is_authenticated_only_for_policy_violations() {
    let (ms, g) = setup();
    let mut b = ms[1].raw(&g);
    let c_leaf = b
        .members()
        .find(|x| x.signature_key == ms[2].key())
        .unwrap()
        .index;
    let (commit, _, _) = b
        .remove_members(&ms[1].p, ms[1].id.key_pair(), &[c_leaf])
        .unwrap();
    assert_eq!(
        securecore_core::refused_commit_authenticated_sender(&ms[3].p, &ser(&commit)),
        Some(ms[1].key())
    );
    let mut junk = encrypt(&ms[0].p, &ms[0].id, &g, b"x").unwrap();
    junk[45] = 3;
    assert_eq!(
        securecore_core::refused_commit_authenticated_sender(&ms[3].p, &junk),
        None
    );
}

/// Cap 50: the 12-adds-per-Commit limit is part of the profile and enforced on RECEIVE,
/// so a Commit adding 13 (a malicious admin driving OpenMLS directly, or another build) is refused by every member
/// with no change.
#[test]
fn a_commit_adding_more_than_twelve_is_refused_on_receive() {
    let (ms, g) = setup();
    let newcomers: Vec<M> = (0..13).map(|_| m()).collect();
    let kps: Vec<KeyPackage> = newcomers
        .iter()
        .map(|x| {
            securecore_core::validate_peer_key_package(
                &ms[0].p,
                &new_key_package(&x.p, &x.id).unwrap(),
                &x.key(),
            )
            .unwrap()
        })
        .collect();
    let mut a = ms[0].raw(&g);
    let (commit, _, _) = a.add_members(&ms[0].p, ms[0].id.key_pair(), &kps).unwrap();
    assert_refused_unchanged(&ms[1], &g, &ser(&commit));
    assert_refused_unchanged(&ms[3], &g, &ser(&commit));
}

/// Profile 0.3.1: an admin's GroupContextExtensions change cannot drop the parameter-set capability requirement
/// (it would let a 0.3-parameter device in).
#[test]
fn admin_cannot_drop_the_parameter_set_requirement() {
    let (ms, g) = setup();
    let mut a = ms[0].raw(&g);
    let exts = Extensions::from_vec(vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[ExtensionType::Unknown(ADMINS_EXTENSION_TYPE)],
            &[],
            &[],
        )),
        admins_ext(&[ms[0].key()]),
    ])
    .unwrap();
    let (commit, _, _) = a
        .update_group_context_extensions(&ms[0].p, exts, ms[0].id.key_pair())
        .unwrap();
    assert_refused_unchanged(&ms[1], &g, &ser(&commit));
}

/// Profile 0.3.1: a KeyPackage from a build on the 0.3 parameter set (no `0xF0A2` capability, e.g. rc3/rc4) is
/// refused at add time.
#[test]
fn a_key_package_without_the_parameter_set_capability_cannot_be_added() {
    let (ms, g) = setup();
    let old = m();
    let kp = KeyPackage::builder()
        .leaf_node_capabilities(Capabilities::new(
            None,
            Some(&[CIPHERSUITE]),
            Some(&[
                ExtensionType::LastResort,
                ExtensionType::Unknown(ADMINS_EXTENSION_TYPE),
            ]),
            None,
            Some(&[CredentialType::Basic]),
        ))
        .key_package_lifetime(securecore_core::profile::key_package_lifetime())
        .build(
            CIPHERSUITE,
            &old.p,
            old.id.key_pair(),
            CredentialWithKey {
                credential: BasicCredential::new(old.key()).into(),
                signature_key: old.key().into(),
            },
        )
        .unwrap();
    let bytes = MlsMessageOut::from(kp.key_package().clone())
        .tls_serialize_detached()
        .unwrap();
    let r = group::add_members(&ms[0].p, &ms[0].id, &g, &[(bytes, old.key())]);
    assert!(matches!(r, Err(Error::Refused(_))), "{r:?}");
}

/// Profile 0.3.2: a KeyPackage from core rc5 (0.3.1: it has `0xF0A2` but not `0xF0A3`) is refused with
/// DIFFERENT_PROFILE, at add time and at a 1:1 start, so an rc5 device and a 0.3.2 device never share a group whose
/// rotation rules (option C' Update proposals) one of them would refuse.
#[test]
fn a_key_package_from_core_rc5_is_refused_with_different_profile() {
    let (ms, g) = setup();
    let rc5 = m();
    let kp = KeyPackage::builder()
        .leaf_node_capabilities(Capabilities::new(
            None,
            Some(&[CIPHERSUITE]),
            Some(&[
                ExtensionType::LastResort,
                ExtensionType::Unknown(ADMINS_EXTENSION_TYPE),
                ExtensionType::Unknown(group::PARAMS_0_3_1_CAPABILITY),
            ]),
            None,
            Some(&[CredentialType::Basic]),
        ))
        .key_package_lifetime(securecore_core::profile::key_package_lifetime())
        .build(
            CIPHERSUITE,
            &rc5.p,
            rc5.id.key_pair(),
            CredentialWithKey {
                credential: BasicCredential::new(rc5.key()).into(),
                signature_key: rc5.key().into(),
            },
        )
        .unwrap();
    let bytes = MlsMessageOut::from(kp.key_package().clone())
        .tls_serialize_detached()
        .unwrap();
    let add = group::add_members(&ms[0].p, &ms[0].id, &g, &[(bytes.clone(), rc5.key())]);
    assert!(
        matches!(add, Err(Error::Refused(r)) if r.contains("different SecureCore profile")),
        "{add:?}"
    );
    let start = securecore_core::create_group_with_peer(&ms[0].p, &ms[0].id, &bytes, &rc5.key());
    assert!(
        matches!(start, Err(Error::Refused(r)) if r.contains("different SecureCore profile")),
        "{start:?}"
    );
}

/// Profile capabilities plus the private-use extension 0xF0B0 (so OpenMLS accepts a leaf that carries it).
fn fat_capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[CIPHERSUITE]),
        Some(&[
            ExtensionType::LastResort,
            ExtensionType::Unknown(ADMINS_EXTENSION_TYPE),
            ExtensionType::Unknown(group::PARAMS_CAPABILITY),
            ExtensionType::Unknown(group::AI_MEMBER_EXTENSION_TYPE),
            ExtensionType::Unknown(0xF0B0),
        ]),
        None,
        Some(&[CredentialType::Basic]),
    )
}

fn fat_key_package(x: &M, blob: usize) -> KeyPackage {
    KeyPackage::builder()
        .leaf_node_capabilities(fat_capabilities())
        .leaf_node_extensions(
            Extensions::from_vec(vec![Extension::Unknown(
                0xF0B0,
                UnknownExtension(vec![7u8; blob]),
            )])
            .unwrap(),
        )
        .key_package_lifetime(securecore_core::profile::key_package_lifetime())
        .build(
            CIPHERSUITE,
            &x.p,
            x.id.key_pair(),
            CredentialWithKey {
                credential: BasicCredential::new(x.key()).into(),
                signature_key: x.key().into(),
            },
        )
        .unwrap()
        .key_package()
        .clone()
}

/// A KeyPackage carrying a leaf extension (a blob parked in the tree, inflating every later Welcome)
/// is refused at add time, and a Commit adding one (an admin driving OpenMLS directly) is refused on receive.
#[test]
fn r8_5_key_package_outside_the_profile_shape_is_refused() {
    let (ms, g) = setup();
    let x = m();
    let kp = fat_key_package(&x, 8_000);
    let bytes = MlsMessageOut::from(kp.clone())
        .tls_serialize_detached()
        .unwrap();
    let r = group::add_members(&ms[0].p, &ms[0].id, &g, &[(bytes, x.key())]);
    assert!(matches!(r, Err(Error::Refused(_))), "{r:?}");
    let mut a = ms[0].raw(&g);
    let (commit, _, _) = a.add_members(&ms[0].p, ms[0].id.key_pair(), &[kp]).unwrap();
    assert_refused_unchanged(&ms[1], &g, &ser(&commit));
}

/// KeyPackages over 16 KiB are refused before decoding.
#[test]
fn r8_5_key_package_over_16_kib_is_too_large() {
    let x = m();
    let kp = fat_key_package(&x, 17_000);
    let bytes = MlsMessageOut::from(kp).tls_serialize_detached().unwrap();
    let r = securecore_core::validate_peer_key_package(&x.p, &bytes, &x.key());
    assert!(matches!(r, Err(Error::TooLarge)), "{r:?}");
}

/// An UpdatePath leaf with an extra extension is refused on receive.
#[test]
fn r8_5_update_path_leaf_outside_the_profile_shape_is_refused() {
    let (ms, g) = setup();
    let mut b = ms[1].raw(&g);
    let params = LeafNodeParameters::builder()
        .with_capabilities(fat_capabilities())
        .with_extensions(
            Extensions::from_vec(vec![Extension::Unknown(
                0xF0B0,
                UnknownExtension(vec![7u8; 8_000]),
            )])
            .unwrap(),
        )
        .build();
    let commit = b
        .self_update(&ms[1].p, ms[1].id.key_pair(), params)
        .unwrap()
        .into_commit();
    assert_refused_unchanged(&ms[0], &g, &ser(&commit));
}

fn kp_with_caps(x: &M, exts: &[ExtensionType]) -> KeyPackage {
    KeyPackage::builder()
        .leaf_node_capabilities(Capabilities::new(
            None,
            Some(&[CIPHERSUITE]),
            Some(exts),
            None,
            Some(&[CredentialType::Basic]),
        ))
        .key_package_lifetime(securecore_core::profile::key_package_lifetime())
        .build(
            CIPHERSUITE,
            &x.p,
            x.id.key_pair(),
            CredentialWithKey {
                credential: BasicCredential::new(x.key()).into(),
                signature_key: x.key().into(),
            },
        )
        .unwrap()
        .key_package()
        .clone()
}

/// The leaf rule is a bounded shape, not equality with this build's capabilities — a leaf that
/// advertises the group-chat capabilities in another order or without `last_resort` (e.g. one kept from an older
/// build) is accepted; one that advertises an unknown extension type is refused.
#[test]
fn r9_1_leaf_shape_is_bounded_not_exact() {
    let (ms, g) = setup();
    let ok = m();
    let kp = kp_with_caps(
        &ok,
        &[
            ExtensionType::Unknown(group::PARAMS_CAPABILITY),
            ExtensionType::Unknown(group::AI_MEMBER_EXTENSION_TYPE),
            ExtensionType::Unknown(ADMINS_EXTENSION_TYPE),
        ],
    );
    let bytes = MlsMessageOut::from(kp).tls_serialize_detached().unwrap();
    assert!(group::add_members(&ms[0].p, &ms[0].id, &g, &[(bytes, ok.key())]).is_ok());
    group::discard_commit(&ms[0].p, &g).unwrap();
    let bad = m();
    let kp = kp_with_caps(
        &bad,
        &[
            ExtensionType::Unknown(ADMINS_EXTENSION_TYPE),
            ExtensionType::Unknown(group::PARAMS_CAPABILITY),
            ExtensionType::Unknown(group::AI_MEMBER_EXTENSION_TYPE),
            ExtensionType::Unknown(0xF0C7),
        ],
    );
    let bytes = MlsMessageOut::from(kp).tls_serialize_detached().unwrap();
    let r = group::add_members(&ms[0].p, &ms[0].id, &g, &[(bytes, bad.key())]);
    assert!(matches!(r, Err(Error::Refused(_))), "{r:?}");
}

/// A leaf padded with duplicate known capability types (a blob-free way to grow every later Welcome)
/// is refused.
#[test]
fn r10_2_duplicate_capability_entries_are_refused() {
    let (ms, g) = setup();
    let x = m();
    let mut exts = vec![
        ExtensionType::LastResort,
        ExtensionType::Unknown(ADMINS_EXTENSION_TYPE),
        ExtensionType::Unknown(group::PARAMS_CAPABILITY),
    ];
    exts.extend(std::iter::repeat_n(
        ExtensionType::Unknown(ADMINS_EXTENSION_TYPE),
        300,
    ));
    let kp = kp_with_caps(&x, &exts);
    let bytes = MlsMessageOut::from(kp).tls_serialize_detached().unwrap();
    let r = group::add_members(&ms[0].p, &ms[0].id, &g, &[(bytes, x.key())]);
    assert!(matches!(r, Err(Error::Refused(_))), "{r:?}");
}

/// A leaf whose ciphersuites, credential types or proposal types differ from the profile is refused.
#[test]
fn r10_6_leaf_capability_lists_outside_the_profile_are_refused() {
    let (ms, g) = setup();
    let group_exts = [
        ExtensionType::Unknown(ADMINS_EXTENSION_TYPE),
        ExtensionType::Unknown(group::PARAMS_CAPABILITY),
    ];
    let variants = [
        Capabilities::new(
            None,
            Some(&[
                CIPHERSUITE,
                Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
            ]),
            Some(&group_exts),
            None,
            Some(&[CredentialType::Basic]),
        ),
        Capabilities::new(
            None,
            Some(&[CIPHERSUITE]),
            Some(&group_exts),
            None,
            Some(&[CredentialType::Basic, CredentialType::X509]),
        ),
        Capabilities::new(
            None,
            Some(&[CIPHERSUITE]),
            Some(&group_exts),
            Some(&[ProposalType::Custom(0xF0B1)]),
            Some(&[CredentialType::Basic]),
        ),
    ];
    for caps in variants {
        let x = m();
        let kp = KeyPackage::builder()
            .leaf_node_capabilities(caps)
            .key_package_lifetime(securecore_core::profile::key_package_lifetime())
            .build(
                CIPHERSUITE,
                &x.p,
                x.id.key_pair(),
                CredentialWithKey {
                    credential: BasicCredential::new(x.key()).into(),
                    signature_key: x.key().into(),
                },
            )
            .unwrap();
        let bytes = MlsMessageOut::from(kp.key_package().clone())
            .tls_serialize_detached()
            .unwrap();
        let r = group::add_members(&ms[0].p, &ms[0].id, &g, &[(bytes, x.key())]);
        assert!(matches!(r, Err(Error::Refused(_))), "{r:?}");
    }
}

/// A group chat created by a build before profile 0.3.1 (its context requires only 0xF0A1) is
/// reported as legacy, and every Commit in it is refused with the typed profile error — never a "policy" refusal
/// that would mark an honest committer as the suspect of a wedge.
#[test]
fn r10_6_a_pre_0_3_1_group_chat_is_legacy_and_refuses_commits_with_the_profile_error() {
    let a = m();
    let b = m();
    let exts = Extensions::from_vec(vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[ExtensionType::Unknown(ADMINS_EXTENSION_TYPE)],
            &[],
            &[],
        )),
        admins_ext(&[a.key()]),
    ])
    .unwrap();
    let cfg = securecore_core::profile::create_config_builder()
        .with_group_context_extensions(exts)
        .build();
    let mut ga = MlsGroup::new(
        &a.p,
        a.id.key_pair(),
        &cfg,
        CredentialWithKey {
            credential: BasicCredential::new(a.key()).into(),
            signature_key: a.key().into(),
        },
    )
    .unwrap();
    let kp = securecore_core::validate_peer_key_package(
        &a.p,
        &new_key_package(&b.p, &b.id).unwrap(),
        &b.key(),
    )
    .unwrap();
    let (_c, w, _) = ga.add_members(&a.p, a.id.key_pair(), &[kp]).unwrap();
    ga.merge_pending_commit(&a.p).unwrap();
    // B joins the old way (directly through OpenMLS, as an rc4 core would have).
    let w = match MlsMessageIn::tls_deserialize(&mut ser(&w).as_slice())
        .unwrap()
        .extract()
    {
        MlsMessageBodyIn::Welcome(w) => w,
        _ => unreachable!(),
    };
    StagedWelcome::new_from_welcome(&b.p, &securecore_core::profile::join_config(), w, None)
        .unwrap()
        .into_group(&b.p)
        .unwrap();
    let gid = ga.group_id().as_slice().to_vec();
    assert!(group::group_info(&b.p, &gid).unwrap().legacy);
    let rot = ga
        .self_update(&a.p, a.id.key_pair(), LeafNodeParameters::default())
        .unwrap()
        .into_commit();
    let r = b.recv(&ser(&rot), &[]);
    assert!(
        matches!(&r, Err(Error::Refused(why)) if *why == securecore_core::DIFFERENT_PROFILE),
        "{r:?}"
    );
}
