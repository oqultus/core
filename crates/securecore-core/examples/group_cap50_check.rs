//! Device check for the 50-member cap through the SecureCore core API: the
//! creator makes a 50-member group chat, two invitees join from its Welcome through `process_incoming` (the
//! 192 KiB Welcome bound and every profile check), a 51st member is refused, and one add Commit of 12 members fits
//! the 128 KiB message bound. Prints one JSON line.
//!
//! cargo build --release --target aarch64-linux-android -p securecore-core --example group_cap50_check
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::print_stdout,
    missing_docs
)]

use std::time::Instant;

use openmls_rust_crypto::OpenMlsRustCrypto;
use securecore_core::group::{self, MAX_GROUP_MEMBERS};
use securecore_core::{
    new_key_package, process_incoming, DeviceIdentity, Incoming, MAX_WELCOME_BYTES,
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

fn main() {
    let creator = m();
    let invitees: Vec<M> = (0..MAX_GROUP_MEMBERS - 1).map(|_| m()).collect();
    let invites: Vec<_> = invitees
        .iter()
        .map(|x| {
            (
                new_key_package(&x.p, &x.id).unwrap(),
                x.id.public_key().to_vec(),
            )
        })
        .collect();
    let t = Instant::now();
    let created = group::create_group_chat(&creator.p, &creator.id, &invites).unwrap();
    let create_ms = t.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(created.members.len(), 50);
    assert!(created.welcome.len() <= MAX_WELCOME_BYTES);
    let mut join_ms = Vec::new();
    for x in [&invitees[0], &invitees[48]] {
        let t = Instant::now();
        let r = process_incoming(
            &x.p,
            &x.id,
            &created.welcome,
            &[creator.id.public_key().to_vec()],
        )
        .unwrap();
        join_ms.push(t.elapsed().as_secs_f64() * 1000.0);
        assert!(matches!(
            r,
            Incoming::Joined {
                group_chat: true,
                ..
            }
        ));
        assert_eq!(
            group::group_info(&x.p, &created.group_id)
                .unwrap()
                .members
                .len(),
            50
        );
    }
    let extra = m();
    let r51 = group::add_members(
        &creator.p,
        &creator.id,
        &created.group_id,
        &[(
            new_key_package(&extra.p, &extra.id).unwrap(),
            extra.id.public_key().to_vec(),
        )],
    );
    assert!(r51.is_err(), "51 must be refused");
    // A separate 38-member group takes one add of 12 (→ 50).
    let small: Vec<_> = invites[..37].to_vec();
    let g2 = group::create_group_chat(&creator.p, &creator.id, &small).unwrap();
    let twelve: Vec<M> = (0..12).map(|_| m()).collect();
    let adds: Vec<_> = twelve
        .iter()
        .map(|x| {
            (
                new_key_package(&x.p, &x.id).unwrap(),
                x.id.public_key().to_vec(),
            )
        })
        .collect();
    let t = Instant::now();
    let add = group::add_members(&creator.p, &creator.id, &g2.group_id, &adds).unwrap();
    let add12_ms = t.elapsed().as_secs_f64() * 1000.0;
    assert!(add.commit.len() <= securecore_core::MAX_MESSAGE_BYTES);
    assert_eq!(add.members_after.len(), 50);
    println!(
        "{{\"members\":50,\"create_welcome_bytes\":{},\"create_ms\":{create_ms:.1},\"join_first_ms\":{:.1},\"join_last_ms\":{:.1},\"refused_51\":true,\"add12_commit_bytes\":{},\"add12_welcome_bytes\":{},\"add12_ms\":{add12_ms:.1},\"max_welcome_bytes\":{MAX_WELCOME_BYTES}}}",
        created.welcome.len(),
        join_ms[0],
        join_ms[1],
        add.commit.len(),
        add.welcome.as_ref().map_or(0, Vec::len)
    );
}
