//! Commit sizes in a freshly created (sparse-tree) group chat, the worst case for UpdatePath size: right after
//! creation no parent node has a key, so a Commit encrypts its path secret to every other leaf. Prints JSON lines.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::print_stdout,
    missing_docs
)]

use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use securecore_core::{group, new_key_package, DeviceIdentity};

fn main() {
    for n in [16usize, 32, 38, 49, 50] {
        let p = OpenMlsRustCrypto::default();
        let id = DeviceIdentity::generate().unwrap();
        let others: Vec<_> = (0..n - 1)
            .map(|_| {
                let q = OpenMlsRustCrypto::default();
                let d = DeviceIdentity::generate().unwrap();
                (new_key_package(&q, &d).unwrap(), d.public_key().to_vec())
            })
            .collect();
        let g = group::create_group_chat(&p, &id, &others).unwrap();
        // Path-only Commit (self update) from the creator: encrypts to n-1 leaves.
        let mut raw = MlsGroup::load(p.storage(), &GroupId::from_slice(&g.group_id))
            .unwrap()
            .unwrap();
        let c = raw
            .self_update(&p, id.key_pair(), LeafNodeParameters::default())
            .unwrap()
            .into_commit()
            .tls_serialize_detached()
            .unwrap()
            .len();
        raw.clear_pending_commit(p.storage()).unwrap();
        let victim = raw.members().nth(n / 2).unwrap().index;
        let (rm, _, _) = raw.remove_members(&p, id.key_pair(), &[victim]).unwrap();
        let rm = rm.tls_serialize_detached().unwrap().len();
        raw.clear_pending_commit(p.storage()).unwrap();
        let kp_q = OpenMlsRustCrypto::default();
        let kp_d = DeviceIdentity::generate().unwrap();
        let kp = securecore_core::validate_peer_key_package(
            &p,
            &new_key_package(&kp_q, &kp_d).unwrap(),
            kp_d.public_key(),
        )
        .unwrap();
        let add1 = if n < 50 {
            let (a, _, _) = raw.add_members(&p, id.key_pair(), &[kp]).unwrap();
            raw.clear_pending_commit(p.storage()).unwrap();
            a.tls_serialize_detached().unwrap().len()
        } else {
            0
        };
        let add12 = if n + 12 <= 50 {
            let kps: Vec<KeyPackage> = (0..12)
                .map(|_| {
                    let q = OpenMlsRustCrypto::default();
                    let d = DeviceIdentity::generate().unwrap();
                    securecore_core::validate_peer_key_package(
                        &p,
                        &new_key_package(&q, &d).unwrap(),
                        d.public_key(),
                    )
                    .unwrap()
                })
                .collect();
            let (a, _, _) = raw.add_members(&p, id.key_pair(), &kps).unwrap();
            raw.clear_pending_commit(p.storage()).unwrap();
            a.tls_serialize_detached().unwrap().len()
        } else {
            0
        };
        println!(
            "{{\"members\":{n},\"self_update_commit\":{c},\"remove_commit\":{rm},\"add1_commit\":{add1},\"add12_commit\":{add12}}}"
        );
    }
}
