//! Group-size measurements for the member-cap decision: for N members on suite 0x004E,
//! with a FULLY populated ratchet tree (every member has committed a path update once — the worst case for sizes):
//!
//! * the Welcome for one new member, with the ratchet tree inside (profile 0.3) and without it (tree served
//!   separately, RFC 9420 §12.4.3.3), and the size of that tree;
//! * the admin's time to create the add Commit + Welcome, one member's time to process it, the new member's time
//!   to join from the Welcome, and the same for a removal;
//! * the persisted MLS state of one member (bytes in its storage provider) and the process's peak RSS (all N
//!   simulated members live in this one process, so RSS is an upper bound, not a per-device number).
//!
//! Run on the host:   cargo run --release -p securecore-core --example group_scale_bench -- 16 32 50 100
//! Run on a phone:    build for aarch64-linux-android, `adb push` the binary to /data/local/tmp and run it there.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::print_stdout,
    clippy::needless_range_loop,
    missing_docs
)]

use std::time::Instant;

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use securecore_core::{profile, CIPHERSUITE};

struct M {
    p: OpenMlsRustCrypto,
    s: SignatureKeyPair,
    g: Option<MlsGroup>,
}

fn m() -> M {
    let p = OpenMlsRustCrypto::default();
    let s = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).unwrap();
    s.store(p.storage()).unwrap();
    M { p, s, g: None }
}

fn cred(x: &M) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new(x.s.to_public_vec()).into(),
        signature_key: x.s.to_public_vec().into(),
    }
}

fn kp(x: &M) -> KeyPackage {
    KeyPackage::builder()
        .leaf_node_capabilities(profile::capabilities())
        .key_package_lifetime(profile::key_package_lifetime())
        .build(CIPHERSUITE, &x.p, &x.s, cred(x))
        .unwrap()
        .key_package()
        .clone()
}

fn bytes(o: &MlsMessageOut) -> Vec<u8> {
    o.tls_serialize_detached().unwrap()
}

fn process(x: &mut M, msg: &[u8]) {
    let pm = MlsMessageIn::tls_deserialize(&mut &msg[..])
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    let g = x.g.as_mut().unwrap();
    if let ProcessedMessageContent::StagedCommitMessage(c) =
        g.process_message(&x.p, pm).unwrap().into_content()
    {
        g.merge_staged_commit(&x.p, *c).unwrap();
    }
}

fn join(x: &mut M, welcome: &[u8], tree: Option<RatchetTreeIn>) {
    let w = match MlsMessageIn::tls_deserialize(&mut &welcome[..])
        .unwrap()
        .extract()
    {
        MlsMessageBodyIn::Welcome(w) => w,
        _ => unreachable!(),
    };
    let staged = StagedWelcome::new_from_welcome(&x.p, &profile::join_config(), w, tree).unwrap();
    x.g = Some(staged.into_group(&x.p).unwrap());
}

fn state_bytes(x: &M) -> usize {
    x.p.storage()
        .values
        .read()
        .unwrap()
        .iter()
        .map(|(k, v)| k.len() + v.len())
        .sum()
}

fn peak_rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
        })
        .unwrap_or(0)
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

fn bench(n: usize) {
    let mut ms_: Vec<M> = (0..=n).map(|_| m()).collect(); // n members + one to add
    let exts = Extensions::from_vec(vec![Extension::Unknown(
        securecore_core::group::ADMINS_EXTENSION_TYPE,
        UnknownExtension(
            securecore_core::group::encode_admins(&[ms_[0].s.to_public_vec()]).unwrap(),
        ),
    )])
    .unwrap();
    let cfg = profile::create_config_builder()
        .with_group_context_extensions(exts)
        .build();
    let mut g = MlsGroup::new(&ms_[0].p, &ms_[0].s, &cfg, cred(&ms_[0])).unwrap();
    let kps: Vec<KeyPackage> = ms_[1..n].iter().map(kp).collect();
    let t = Instant::now();
    let (_c, welcome, _) = g.add_members(&ms_[0].p, &ms_[0].s, &kps).unwrap();
    g.merge_pending_commit(&ms_[0].p).unwrap();
    let create_ms = ms(t);
    let initial_welcome = bytes(&welcome);
    ms_[0].g = Some(g);
    for i in 1..n {
        join(&mut ms_[i], &initial_welcome, None);
    }
    // Populate the tree: every member commits a path update once (worst case for sizes).
    for i in 0..n {
        let x = &mut ms_[i];
        let g = x.g.as_mut().unwrap();
        let c = g
            .self_update(&x.p, &x.s, LeafNodeParameters::default())
            .unwrap()
            .into_commit();
        g.merge_pending_commit(&x.p).unwrap();
        let c = bytes(&c);
        // Only members that commit later, and the two measured ones (0 = admin, 1 = processor), need the new
        // epoch; the others are never used again (halves the n² cost without changing what is measured).
        for j in 0..n {
            if j != i && (j > i || j <= 1) {
                process(&mut ms_[j], &c);
            }
        }
    }
    // Add one member to the full tree.
    let newkp = kp(&ms_[n]);
    let t = Instant::now();
    let (commit, welcome, _) = {
        let x = &mut ms_[0];
        let g = x.g.as_mut().unwrap();
        let r = g.add_members(&x.p, &x.s, &[newkp]).unwrap();
        g.merge_pending_commit(&x.p).unwrap();
        r
    };
    let add_ms = ms(t);
    let (commit, welcome) = (bytes(&commit), bytes(&welcome));
    let tree = ms_[0].g.as_ref().unwrap().export_ratchet_tree();
    let tree_bytes = tree.tls_serialize_detached().unwrap();
    let t = Instant::now();
    process(&mut ms_[1], &commit);
    let process_add_ms = ms(t);
    let t = Instant::now();
    join(&mut ms_[n], &welcome, None);
    let join_ms = ms(t);
    // The same Welcome without the ratchet_tree extension: the admin's next add with the extension off.
    let x = &mut ms_[0];
    let g = x.g.as_mut().unwrap();
    let join_cfg = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .padding_size(profile::PADDING_BYTES)
        .max_past_epochs(profile::MAX_PAST_EPOCHS)
        .use_ratchet_tree_extension(false)
        .build();
    g.set_configuration(x.p.storage(), &join_cfg).unwrap();
    let extra = m();
    let (c2, w2, _) = g.add_members(&x.p, &x.s, &[kp(&extra)]).unwrap();
    g.clear_pending_commit(x.p.storage()).unwrap();
    let welcome_no_tree = bytes(&w2).len();
    let _ = c2;
    // Removal of a member in the middle.
    let x = &mut ms_[0];
    let g = x.g.as_mut().unwrap();
    let victim = g.members().nth(n / 2).unwrap().index;
    let t = Instant::now();
    let (rm, _, _) = g.remove_members(&x.p, &x.s, &[victim]).unwrap();
    g.merge_pending_commit(&x.p).unwrap();
    let remove_ms = ms(t);
    let rm = bytes(&rm);
    let t = Instant::now();
    process(&mut ms_[1], &rm);
    let process_rm_ms = ms(t);
    // Messaging cost at this size.
    let t = Instant::now();
    let msg = {
        let x = &mut ms_[1];
        bytes(
            &x.g.as_mut()
                .unwrap()
                .create_message(&x.p, &x.s, b"hello group")
                .unwrap(),
        )
    };
    let enc_ms = ms(t);
    let t = Instant::now();
    let pm = MlsMessageIn::tls_deserialize(&mut &msg[..])
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    let y = &mut ms_[0];
    let _ = y.g.as_mut().unwrap().process_message(&y.p, pm).unwrap();
    let dec_ms = ms(t);
    println!(
        "{{\"members\":{n},\"initial_welcome_bytes\":{},\"create_ms\":{create_ms:.1},\
         \"welcome_with_tree_bytes\":{},\"welcome_without_tree_bytes\":{welcome_no_tree},\"ratchet_tree_bytes\":{},\
         \"add_commit_bytes\":{},\"add_ms\":{add_ms:.1},\"process_add_ms\":{process_add_ms:.1},\"join_ms\":{join_ms:.1},\
         \"remove_commit_bytes\":{},\"remove_ms\":{remove_ms:.1},\"process_remove_ms\":{process_rm_ms:.1},\
         \"encrypt_ms\":{enc_ms:.2},\"decrypt_ms\":{dec_ms:.2},\"member_state_bytes\":{},\"peak_rss_kib_all_members\":{}}}",
        initial_welcome.len(),
        welcome.len(),
        tree_bytes.len(),
        commit.len(),
        rm.len(),
        state_bytes(&ms_[1]),
        peak_rss_kib()
    );
}

fn main() {
    let sizes: Vec<usize> = std::env::args()
        .skip(1)
        .filter_map(|a| a.parse().ok())
        .collect();
    for n in if sizes.is_empty() {
        vec![16, 32, 50, 100]
    } else {
        sizes
    } {
        bench(n);
    }
}
