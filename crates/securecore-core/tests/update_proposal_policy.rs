//! Option C' at the core boundary: a member's standalone Update proposal for its own leaf, and its Commit by
//! reference. A malicious member drives OpenMLS directly; an honest member must refuse what profile 0.3 forbids,
//! store nothing, and keep its group unchanged.
//!
//! * an Update proposal that swaps the proposer's signature key is refused (GRP-R-1 rule);
//! * one whose credential is not self-bound is refused;
//! * a member that is not an admin cannot commit another member's Update (DELTA-0);
//! * the honest flow: an admin commits it, and every member reports the proposer as rotated.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    missing_docs
)]

use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use securecore_core::group;
use securecore_core::{
    group_epoch, group_epoch_authenticator, new_key_package, process_incoming, DeviceIdentity,
    Error, Incoming,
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
    fn recv(&self, bytes: &[u8]) -> Result<Incoming, Error> {
        process_incoming(&self.p, &self.id, bytes, &[])
    }
    fn pending(&self, g: &[u8]) -> usize {
        self.raw(g).pending_proposals().count()
    }
}

/// A (admin) creates a group chat with B, C, D; all join.
fn setup() -> (Vec<M>, Vec<u8>) {
    let ms: Vec<M> = (0..4).map(|_| m()).collect();
    let invites: Vec<_> = ms[1..]
        .iter()
        .map(|x| (new_key_package(&x.p, &x.id).unwrap(), x.key()))
        .collect();
    let created = group::create_group_chat(&ms[0].p, &ms[0].id, &invites).unwrap();
    for x in &ms[1..] {
        assert!(matches!(
            process_incoming(&x.p, &x.id, &created.welcome, &[ms[0].key()]).unwrap(),
            Incoming::Joined {
                group_chat: true,
                ..
            }
        ));
    }
    (ms, created.group_id)
}

fn state(x: &M, g: &[u8]) -> (u64, Vec<u8>) {
    (
        group_epoch(&x.p, g).unwrap(),
        group_epoch_authenticator(&x.p, g).unwrap(),
    )
}

/// B proposes an Update whose new leaf carries a fresh signature key, under `identity` (None = self-bound to it).
fn forged_update(b: &M, g: &[u8], identity: Option<Vec<u8>>) -> Vec<u8> {
    let newkp = openmls_basic_credential::SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
    let newpub = newkp.to_public_vec();
    let (msg, _) = b
        .raw(g)
        .propose_self_update_with_new_signer(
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
    msg.tls_serialize_detached().unwrap()
}

fn refused_nothing_stored(x: &M, g: &[u8], bytes: &[u8]) {
    let before = (state(x, g), x.pending(g));
    let r = x.recv(bytes);
    assert!(
        matches!(r, Err(Error::Refused(_)) | Err(Error::IdentityMismatch)),
        "{r:?}"
    );
    assert_eq!(
        (state(x, g), x.pending(g)),
        before,
        "a refused proposal changed the group"
    );
}

#[test]
fn up1_an_update_proposal_that_swaps_the_identity_is_refused() {
    let (ms, g) = setup();
    let bytes = forged_update(&ms[1], &g, None);
    for x in [&ms[0], &ms[2]] {
        assert_eq!(x.recv(&bytes), Err(Error::IdentityMismatch));
        assert_eq!(x.pending(&g), 0);
    }
}

#[test]
fn up2_an_update_proposal_with_a_credential_that_is_not_self_bound_is_refused() {
    let (ms, g) = setup();
    let bytes = forged_update(&ms[1], &g, Some(ms[0].key()));
    refused_nothing_stored(&ms[0], &g, &bytes);
    refused_nothing_stored(&ms[2], &g, &bytes);
}

#[test]
fn up3_a_member_that_is_not_an_admin_cannot_commit_an_update() {
    let (ms, g) = setup();
    let prop = group::propose_update(&ms[1].p, &ms[1].id, &g).unwrap();
    for x in [&ms[0], &ms[2], &ms[3]] {
        assert!(matches!(
            x.recv(&prop.proposal).unwrap(),
            Incoming::UpdateRequested { ref member, .. } if *member == ms[1].key()
        ));
    }
    // D (not an admin) commits the pending Update with raw OpenMLS.
    let (commit, _, _) = ms[3]
        .raw(&g)
        .commit_to_pending_proposals(&ms[3].p, ms[3].id.key_pair())
        .unwrap();
    let before = state(&ms[2], &g);
    let r = ms[2].recv(&commit.tls_serialize_detached().unwrap());
    assert_eq!(
        r,
        Err(Error::Refused("only an admin may commit member updates"))
    );
    assert_eq!(state(&ms[2], &g), before);
    // And the local API refuses it before anything is sent.
    assert!(group::commit_leaves(&ms[2].p, &ms[2].id, &g).is_err());
}

#[test]
fn up4_the_admin_commits_a_members_update_and_everyone_sees_it_rotated() {
    let (ms, g) = setup();
    let prop = group::propose_update(&ms[1].p, &ms[1].id, &g).unwrap();
    for x in [&ms[0], &ms[2], &ms[3]] {
        assert!(matches!(
            x.recv(&prop.proposal).unwrap(),
            Incoming::UpdateRequested { .. }
        ));
    }
    let own = group::commit_leaves(&ms[0].p, &ms[0].id, &g).unwrap();
    let change = group::confirm_commit(&ms[0].p, &ms[0].id, &g).unwrap();
    assert!(change.rotated.contains(&ms[1].key()), "{change:?}");
    for x in &ms[1..] {
        match x.recv(&own.commit).unwrap() {
            Incoming::GroupChanged(c) => {
                assert!(c.rotated.contains(&ms[1].key()));
                assert!(c.added.is_empty() && c.removed.is_empty());
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(state(x, &g), state(&ms[0], &g));
    }
}

/// A copy of B's state taken before B's Update proposal (keys stolen), as a thief that ALSO holds the proposal.
/// The admin's Commit
/// encrypts the path secrets to B's new leaf, whose private key the thief never had: it cannot process the Commit.
/// Positive control: without the injected proposal, the same thief fails on the missing proposal instead.
#[test]
fn up5_a_thief_holding_the_proposal_still_cannot_follow_the_commit() {
    let (ms, g) = setup();
    let gid = GroupId::from_slice(&g);
    let steal = || {
        let p = OpenMlsRustCrypto::default();
        *p.storage().values.write().unwrap() = ms[1].p.storage().values.read().unwrap().clone();
        p
    };
    let (thief, control) = (steal(), steal());
    let prop = group::propose_update(&ms[1].p, &ms[1].id, &g).unwrap();
    for x in [&ms[0], &ms[2], &ms[3]] {
        assert!(matches!(
            x.recv(&prop.proposal).unwrap(),
            Incoming::UpdateRequested { .. }
        ));
    }
    let queued = ms[2].raw(&g).pending_proposals().next().unwrap().clone();
    let mut raw = MlsGroup::load(thief.storage(), &gid).unwrap().unwrap();
    raw.store_pending_proposal(thief.storage(), queued).unwrap();
    assert_eq!(
        MlsGroup::load(thief.storage(), &gid)
            .unwrap()
            .unwrap()
            .pending_proposals()
            .count(),
        1
    );
    let own = group::commit_leaves(&ms[0].p, &ms[0].id, &g).unwrap();
    group::confirm_commit(&ms[0].p, &ms[0].id, &g).unwrap();
    // B itself follows.
    assert!(matches!(
        ms[1].recv(&own.commit).unwrap(),
        Incoming::GroupChanged(_)
    ));
    // The thief uses B's signature key too (stolen with the state).
    let before = group_epoch(&thief, &g).unwrap();
    let r = process_incoming(&thief, &ms[1].id, &own.commit, &[]);
    // OpenMLS 0.9.2 reports it as InvalidCommit(UpdatePathError(MissingSender)): `decryption_key` finds no owned
    // private key for the thief's (new) leaf, so no path secret can be decrypted.
    let e = format!("{r:?}");
    assert!(r.is_err() && !e.contains("MissingProposal"), "{e}");
    assert_eq!(
        group_epoch(&thief, &g).unwrap(),
        before,
        "the thief stays in the old epoch"
    );
    let c = format!(
        "{:?}",
        process_incoming(&control, &ms[1].id, &own.commit, &[])
    );
    assert!(c.contains("MissingProposal"), "control: {c}");
}
