//! Size probe for the group-size cap (profile 0.3 design): Welcome and Commit
//! sizes on suite 0x004E with a fully populated ratchet tree. Run with
//! `cargo test -p securecore-core --test group_size_probe -- --ignored --nocapture`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    missing_docs
)]

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use securecore_core::{profile, CIPHERSUITE};

struct Member {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    group: Option<MlsGroup>,
}

fn member() -> Member {
    let provider = OpenMlsRustCrypto::default();
    let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).unwrap();
    signer.store(provider.storage()).unwrap();
    Member {
        provider,
        signer,
        group: None,
    }
}

fn cred(m: &Member) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new(m.signer.to_public_vec()).into(),
        signature_key: m.signer.to_public_vec().into(),
    }
}

fn kp(m: &Member) -> KeyPackage {
    KeyPackage::builder()
        .leaf_node_capabilities(profile::capabilities())
        .build(CIPHERSUITE, &m.provider, &m.signer, cred(m))
        .unwrap()
        .key_package()
        .clone()
}

fn len(m: &MlsMessageOut) -> usize {
    m.tls_serialize_detached().unwrap().len()
}

fn deliver(ms: &mut [Member], from: usize, commit: &MlsMessageOut) {
    let bytes = commit.tls_serialize_detached().unwrap();
    for (i, m) in ms.iter_mut().enumerate() {
        if i == from || m.group.is_none() {
            continue;
        }
        let msg = MlsMessageIn::tls_deserialize(&mut bytes.as_slice()).unwrap();
        let pm = msg.try_into_protocol_message().unwrap();
        let g = m.group.as_mut().unwrap();
        let p = g.process_message(&m.provider, pm).unwrap();
        if let ProcessedMessageContent::StagedCommitMessage(s) = p.into_content() {
            g.merge_staged_commit(&m.provider, *s).unwrap();
        }
    }
}

#[test]
#[ignore = "measurement, not a check"]
fn welcome_and_commit_sizes() {
    for n in [3usize, 5, 10, 16, 20, 24, 32] {
        let mut ms: Vec<Member> = (0..=n).map(|_| member()).collect();
        let creator = &ms[0];
        let mut g = MlsGroup::new(
            &creator.provider,
            &creator.signer,
            &profile::create_config().unwrap(),
            cred(creator),
        )
        .unwrap();
        let kps: Vec<KeyPackage> = ms[1..n].iter().map(kp).collect();
        let (_c, welcome, _) = g
            .add_members(&creator.provider, &creator.signer, &kps)
            .unwrap();
        g.merge_pending_commit(&creator.provider).unwrap();
        let initial_welcome = len(&welcome.clone());
        let wbytes = welcome.tls_serialize_detached().unwrap();
        ms[0].group = Some(g);
        for m in ms[1..n].iter_mut() {
            let w = match MlsMessageIn::tls_deserialize(&mut wbytes.as_slice())
                .unwrap()
                .extract()
            {
                MlsMessageBodyIn::Welcome(w) => w,
                _ => unreachable!(),
            };
            let staged =
                StagedWelcome::new_from_welcome(&m.provider, &profile::join_config(), w, None)
                    .unwrap();
            m.group = Some(staged.into_group(&m.provider).unwrap());
        }
        // Every member commits a path update: the tree becomes fully populated.
        let mut max_update = 0;
        for i in 0..n {
            let m = &mut ms[i];
            let g = m.group.as_mut().unwrap();
            let bundle = g
                .self_update(&m.provider, &m.signer, LeafNodeParameters::default())
                .unwrap();
            g.merge_pending_commit(&m.provider).unwrap();
            let c = bundle.into_commit();
            max_update = max_update.max(len(&c));
            deliver(&mut ms, i, &c);
        }
        // Add one more member to the full tree.
        let newkp = kp(&ms[n]);
        let m0 = &mut ms[0];
        let g = m0.group.as_mut().unwrap();
        let (add_commit, add_welcome, _) =
            g.add_members(&m0.provider, &m0.signer, &[newkp]).unwrap();
        g.merge_pending_commit(&m0.provider).unwrap();
        let (add_c, add_w) = (len(&add_commit), len(&add_welcome));
        deliver(&mut ms[..n], 0, &add_commit);
        // Remove a member in the middle.
        let m0 = &mut ms[0];
        let g = m0.group.as_mut().unwrap();
        let victim = g.members().nth(n / 2).unwrap().index;
        let (rm_commit, _, _) = g
            .remove_members(&m0.provider, &m0.signer, &[victim])
            .unwrap();
        println!(
            "n={n:>2}: initial welcome {initial_welcome:>6} B; max self-update commit {max_update:>6} B; \
             add-to-full commit {add_c:>6} B, welcome {add_w:>6} B; remove commit {:>6} B",
            len(&rm_commit)
        );
    }
}
