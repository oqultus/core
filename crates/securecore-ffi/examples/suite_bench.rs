//! Ciphersuite comparison on a device: the same two-member flow as the
//! SecureCore profile, run for each candidate suite under identical conditions (OpenMLS 0.9.2,
//! RustCrypto provider, in-memory storage, Ed25519, pure-ciphertext wire format, 256-byte padding).
//!
//! It measures the cryptographic and protocol cost only: no SQLite, no network, no app.
//!
//!   cargo build --release --example suite_bench --target aarch64-linux-android
//!   adb push .../suite_bench /data/local/tmp/ && adb shell /data/local/tmp/suite_bench [iterations]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    missing_docs
)]

use std::time::Instant;

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;

const SUITES: [(Ciphersuite, &str); 3] = [
    (
        Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519,
        "0x004F X-Wing+AES128GCM+SHA256 (PQ hybrid)",
    ),
    (
        Ciphersuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519,
        "0x004E X-Wing+AES256GCM+SHA384 (PQ hybrid)",
    ),
    (
        Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        "0x0001 X25519+AES128GCM+SHA256 (classical)",
    ),
];

/// A typical short chat message (the app's encoded text object is about this size).
const PLAINTEXT: &[u8] = &[b'x'; 120];

struct Party {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    cwk: CredentialWithKey,
}

fn party() -> Party {
    let provider = OpenMlsRustCrypto::default();
    let signer = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
    signer.store(provider.storage()).unwrap();
    let cwk = CredentialWithKey {
        credential: BasicCredential::new(signer.to_public_vec()).into(),
        signature_key: signer.to_public_vec().into(),
    };
    Party {
        provider,
        signer,
        cwk,
    }
}

fn caps(s: Ciphersuite) -> Capabilities {
    Capabilities::new(None, Some(&[s]), None, None, Some(&[CredentialType::Basic]))
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

#[derive(Default)]
struct Samples {
    kp_gen: Vec<f64>,
    create: Vec<f64>,
    join: Vec<f64>,
    enc: Vec<f64>,
    dec: Vec<f64>,
    kp_len: usize,
    welcome_len: usize,
    commit_len: usize,
    msg_len: usize,
}

fn run(s: Ciphersuite) -> Samples {
    let mut out = Samples::default();
    let a = party();
    let b = party();

    // KeyPackage generation (B), serialized as the relay stores it.
    let t = Instant::now();
    let bundle = KeyPackage::builder()
        .leaf_node_capabilities(caps(s))
        .build(s, &b.provider, &b.signer, b.cwk.clone())
        .unwrap();
    out.kp_gen.push(ms(t));
    let kp_bytes = MlsMessageOut::from(bundle.key_package().clone())
        .tls_serialize_detached()
        .unwrap();
    out.kp_len = kp_bytes.len();

    // Group creation (A): validate B's KeyPackage, create the group, add B, merge the Commit.
    let create_cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(s)
        .capabilities(caps(s))
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .padding_size(256)
        .use_ratchet_tree_extension(true)
        .build();
    let t = Instant::now();
    let kp = match MlsMessageIn::tls_deserialize_exact(kp_bytes.as_slice())
        .unwrap()
        .extract()
    {
        MlsMessageBodyIn::KeyPackage(k) => k
            .validate(a.provider.crypto(), ProtocolVersion::Mls10)
            .unwrap(),
        _ => unreachable!(),
    };
    let mut ga = MlsGroup::new(&a.provider, &a.signer, &create_cfg, a.cwk.clone()).unwrap();
    let (commit, welcome, _) = ga.add_members(&a.provider, &a.signer, &[kp]).unwrap();
    ga.merge_pending_commit(&a.provider).unwrap();
    out.create.push(ms(t));
    let welcome_bytes = welcome.tls_serialize_detached().unwrap();
    out.welcome_len = welcome_bytes.len();
    out.commit_len = commit.tls_serialize_detached().unwrap().len();

    // Join (B) from the Welcome.
    let join_cfg = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .padding_size(256)
        .use_ratchet_tree_extension(true)
        .build();
    let t = Instant::now();
    let w = match MlsMessageIn::tls_deserialize_exact(welcome_bytes.as_slice())
        .unwrap()
        .extract()
    {
        MlsMessageBodyIn::Welcome(w) => w,
        _ => unreachable!(),
    };
    let mut gb = StagedWelcome::new_from_welcome(&b.provider, &join_cfg, w, None)
        .unwrap()
        .into_group(&b.provider)
        .unwrap();
    out.join.push(ms(t));

    // Messages, alternating directions.
    for i in 0..20 {
        let (snd, sp, ss, rcv, rp) = if i % 2 == 0 {
            (&mut ga, &a.provider, &a.signer, &mut gb, &b.provider)
        } else {
            (&mut gb, &b.provider, &b.signer, &mut ga, &a.provider)
        };
        let t = Instant::now();
        let m = snd.create_message(sp, ss, PLAINTEXT).unwrap();
        let bytes = m.tls_serialize_detached().unwrap();
        out.enc.push(ms(t));
        out.msg_len = bytes.len();
        let t = Instant::now();
        let pm = MlsMessageIn::tls_deserialize_exact(bytes.as_slice())
            .unwrap()
            .try_into_protocol_message()
            .unwrap();
        let processed = rcv.process_message(rp, pm).unwrap();
        out.dec.push(ms(t));
        assert!(matches!(
            processed.into_content(),
            ProcessedMessageContent::ApplicationMessage(_)
        ));
    }
    out
}

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(|x, y| x.partial_cmp(y).unwrap());
    v[v.len() / 2]
}

fn main() {
    let iters: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(15);
    println!("iterations per suite: {iters} (first run per suite discarded as warm-up)");
    println!("suite | KeyPackage B | Welcome B | Commit B | message B (120 B plaintext) | KP gen ms | create+add ms | join ms | encrypt ms | decrypt ms");
    for (s, name) in SUITES {
        let _ = run(s); // warm-up
        let mut all = Samples::default();
        for _ in 0..iters {
            let r = run(s);
            all.kp_gen.extend(r.kp_gen);
            all.create.extend(r.create);
            all.join.extend(r.join);
            all.enc.extend(r.enc);
            all.dec.extend(r.dec);
            all.kp_len = r.kp_len;
            all.welcome_len = r.welcome_len;
            all.commit_len = r.commit_len;
            all.msg_len = r.msg_len;
        }
        println!(
            "{name} | {} | {} | {} | {} | {:.2} | {:.2} | {:.2} | {:.3} | {:.3}",
            all.kp_len,
            all.welcome_len,
            all.commit_len,
            all.msg_len,
            median(&mut all.kp_gen),
            median(&mut all.create),
            median(&mut all.join),
            median(&mut all.enc),
            median(&mut all.dec),
        );
    }
}
