//! The shared delivery (ack) policy, `SecureCoreDevice::process_delivery`, and
//! held state. Written against the
//! FFI surface so it runs unchanged for every platform target.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    missing_docs
)]

use std::path::PathBuf;
use std::sync::Arc;

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use securecore_ffi::{DeliveryOutcome, IncomingMessage, SecureCoreDevice};

struct Dev {
    d: Arc<SecureCoreDevice>,
    path: PathBuf,
}

impl Drop for Dev {
    fn drop(&mut self) {
        for s in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{s}", self.path.display()));
        }
    }
}

fn dev(tag: &str) -> Dev {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("sc-dlv-{tag}-{}-{n}.sqlite", std::process::id()));
    Dev {
        d: SecureCoreDevice::open(path.display().to_string()).unwrap(),
        path,
    }
}

fn key(d: &Dev) -> Vec<u8> {
    d.d.public_key().unwrap()
}

fn text_of(m: &IncomingMessage) -> Option<String> {
    match m {
        IncomingMessage::Application { plaintext, .. } => {
            Some(String::from_utf8(plaintext.clone()).unwrap())
        }
        _ => None,
    }
}

fn outcome_name(o: &DeliveryOutcome) -> String {
    match o {
        DeliveryOutcome::Processed { .. } => "Processed".into(),
        DeliveryOutcome::PendingInvitation { .. } => "PendingInvitation".into(),
        DeliveryOutcome::PendingMessage { .. } => "PendingMessage".into(),
        DeliveryOutcome::Rejected { reason } => format!("Rejected({reason})"),
        DeliveryOutcome::Held { reason } => format!("Held({reason})"),
    }
}

#[test]
fn invitation_before_the_user_adds_the_peer_is_held_then_joined_with_early_messages() {
    let (a, b) = (dev("a"), dev("b"));
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let g = a.d.create_group_with_peer(kp, key(&b)).unwrap();
    // A writes before B has accepted the invitation.
    let early1 =
        a.d.encrypt(g.group_id.clone(), b"early 1".to_vec())
            .unwrap();
    let early2 =
        a.d.encrypt(g.group_id.clone(), b"early 2".to_vec())
            .unwrap();

    // B has not added A: the Welcome is held as an invitation (acked, not lost).
    match b.d.process_delivery("w".into(), g.welcome.clone()) {
        DeliveryOutcome::PendingInvitation { group_id, inviter } => {
            assert_eq!(group_id, g.group_id);
            assert_eq!(inviter, key(&a));
        }
        o => panic!("{}", outcome_name(&o)),
    }
    assert!(b.d.groups().unwrap().is_empty(), "nothing joined yet");
    assert_eq!(b.d.pending_invitations().unwrap().len(), 1);
    for (id, m) in [("m1", early1), ("m2", early2)] {
        assert!(matches!(
            b.d.process_delivery(id.into(), m),
            DeliveryOutcome::PendingMessage { .. }
        ));
    }

    // The user adds A (after comparing its fingerprint): B joins, then the
    // held messages are delivered in order.
    let accepted = b.d.expect_peer(key(&a)).unwrap();
    assert!(accepted.rejected.is_empty(), "{:?}", accepted.rejected);
    assert!(matches!(
        accepted.delivered[0],
        IncomingMessage::Joined { .. }
    ));
    let texts: Vec<_> = accepted.delivered.iter().filter_map(text_of).collect();
    assert_eq!(texts, ["early 1", "early 2"]);
    assert!(b.d.pending_invitations().unwrap().is_empty());
    // And the conversation continues normally.
    let ct = b.d.encrypt(g.group_id.clone(), b"reply".to_vec()).unwrap();
    assert!(matches!(
        a.d.process_delivery("r".into(), ct),
        DeliveryOutcome::Processed { .. }
    ));
}

/// A hostile party with its own OpenMLS state on the profile suite.
fn forged_welcome_for(b_key_package: &[u8], claim_identity: Vec<u8>) -> Vec<u8> {
    let provider = OpenMlsRustCrypto::default();
    let signer = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
    signer.store(provider.storage()).unwrap();
    let cwk = CredentialWithKey {
        credential: BasicCredential::new(claim_identity).into(),
        signature_key: signer.to_public_vec().into(),
    };
    let mut group = MlsGroup::new(
        &provider,
        &signer,
        &securecore_core::profile::create_config().unwrap(),
        cwk,
    )
    .unwrap();
    let kp = match MlsMessageIn::tls_deserialize_exact(b_key_package)
        .unwrap()
        .extract()
    {
        MlsMessageBodyIn::KeyPackage(k) => k
            .validate(provider.crypto(), ProtocolVersion::Mls10)
            .unwrap(),
        _ => unreachable!(),
    };
    let (_c, welcome, _) = group.add_members(&provider, &signer, &[kp]).unwrap();
    welcome.tls_serialize_detached().unwrap()
}

#[test]
fn sc_f_039_a_refused_welcome_does_not_burn_the_key_package() {
    let (a, b) = (dev("a"), dev("b"));
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    // An attacker who obtained B's one-time KeyPackage sends a forged Welcome
    // (credential claims A's identity under the attacker's key).
    let forged = forged_welcome_for(&kp, key(&a));
    b.d.expect_peer(key(&a)).unwrap();
    match b.d.process_delivery("f".into(), forged) {
        DeliveryOutcome::Rejected { reason } => {
            assert!(reason.starts_with("IdentityMismatch"), "{reason}")
        }
        o => panic!("{}", outcome_name(&o)),
    }
    // The same KeyPackage still works for the real peer.
    let g = a.d.create_group_with_peer(kp, key(&b)).unwrap();
    assert!(matches!(
        b.d.process_delivery("w".into(), g.welcome),
        DeliveryOutcome::Processed {
            message: IncomingMessage::Joined { .. },
            ..
        }
    ));
}

#[test]
fn replay_and_tamper_are_rejected_not_held() {
    let (a, b) = (dev("a"), dev("b"));
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let g = a.d.create_group_with_peer(kp, key(&b)).unwrap();
    b.d.expect_peer(key(&a)).unwrap();
    assert!(matches!(
        b.d.process_delivery("w".into(), g.welcome),
        DeliveryOutcome::Processed { .. }
    ));
    let ct = a.d.encrypt(g.group_id.clone(), b"x".to_vec()).unwrap();
    let mut bad = ct.clone();
    let n = bad.len() - 3;
    bad[n] ^= 1;
    assert!(matches!(
        b.d.process_delivery("t".into(), bad),
        DeliveryOutcome::Rejected { .. }
    ));
    assert!(matches!(
        b.d.process_delivery("m".into(), ct.clone()),
        DeliveryOutcome::Processed { .. }
    ));
    assert!(matches!(
        b.d.process_delivery("m-again".into(), ct),
        DeliveryOutcome::Rejected { .. }
    ));
    assert!(matches!(
        b.d.process_delivery("junk".into(), vec![1, 2, 3]),
        DeliveryOutcome::Rejected { .. }
    ));
}

#[test]
fn poison_pill_guard_gives_up_after_repeated_incomplete_attempts() {
    let (a, b) = (dev("a"), dev("b"));
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let g = a.d.create_group_with_peer(kp, key(&b)).unwrap();
    // Simulate three earlier attempts that crashed mid-processing.
    let conn = rusqlite::Connection::open(&b.path).unwrap();
    conn.execute(
        "INSERT INTO securecore_deliveries_in_flight (envelope_id, unfinished, updated_at) \
         VALUES ('stuck', 3, strftime('%s','now'))",
        [],
    )
    .unwrap();
    match b.d.process_delivery("stuck".into(), g.welcome.clone()) {
        DeliveryOutcome::Rejected { reason } => {
            assert!(reason.contains("interrupted repeatedly"), "{reason}")
        }
        o => panic!("{}", outcome_name(&o)),
    }
    let left: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM securecore_deliveries_in_flight",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(left, 0, "bookkeeping cleared");
    // A normal delivery leaves no bookkeeping behind.
    b.d.expect_peer(key(&a)).unwrap();
    assert!(matches!(
        b.d.process_delivery("ok".into(), g.welcome),
        DeliveryOutcome::Processed { .. }
    ));
    let left: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM securecore_deliveries_in_flight",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(left, 0);
}

#[test]
fn held_messages_are_bounded_and_overflow_stays_on_the_relay() {
    let (b, c) = (dev("b"), dev("c"));
    let mut senders = Vec::new();
    // Five groups B is not in; 60 messages each.
    for g in 0..5 {
        let a = dev(&format!("a{g}"));
        let kp = c.d.new_key_packages(1).unwrap().remove(0);
        let grp = a.d.create_group_with_peer(kp, key(&c)).unwrap();
        let mut held = 0;
        let mut refused = 0;
        for i in 0..60 {
            let ct =
                a.d.encrypt(grp.group_id.clone(), format!("{i}").into_bytes())
                    .unwrap();
            match b.d.process_delivery(format!("e{g}-{i}"), ct) {
                DeliveryOutcome::PendingMessage { .. } => held += 1,
                // At capacity it is left on the relay, not acked and not lost.
                DeliveryOutcome::Held { .. } => refused += 1,
                o => panic!("{}", outcome_name(&o)),
            }
        }
        // 50 per group until the global 200 is reached; the rest stays on the relay.
        let expect_held = std::cmp::min(
            securecore_store::MAX_PENDING_MESSAGES_PER_GROUP,
            securecore_store::MAX_PENDING_MESSAGES
                - securecore_store::MAX_PENDING_MESSAGES_PER_GROUP * g,
        );
        assert_eq!(
            (held, refused),
            (expect_held, 60 - expect_held),
            "group {g}"
        );
        senders.push(a);
    }
    let conn = rusqlite::Connection::open(&b.path).unwrap();
    let total: i64 = conn
        .query_row("SELECT COUNT(*) FROM securecore_held_messages", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(total, securecore_store::MAX_PENDING_MESSAGES);
    assert!(b.d.groups().unwrap().is_empty());
}

#[test]
fn ma_r20_message_before_welcome_from_an_expected_peer_is_released_on_join() {
    let (a, b) = (dev("a"), dev("b"));
    b.d.expect_peer(key(&a)).unwrap();
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let g = a.d.create_group_with_peer(kp, key(&b)).unwrap();
    let ct =
        a.d.encrypt(g.group_id.clone(), b"overtook the welcome".to_vec())
            .unwrap();
    // The relay delivers the message first.
    assert!(matches!(
        b.d.process_delivery("m".into(), ct),
        DeliveryOutcome::PendingMessage { .. }
    ));
    match b.d.process_delivery("w".into(), g.welcome) {
        DeliveryOutcome::Processed {
            message: IncomingMessage::Joined { .. },
            released,
        } => {
            let texts: Vec<_> = released.delivered.iter().filter_map(text_of).collect();
            assert_eq!(texts, ["overtook the welcome"]);
            assert!(released.rejected.is_empty() && released.interrupted.is_none());
        }
        o => panic!("{}", outcome_name(&o)),
    }
}

#[test]
fn ma_r21_a_colliding_welcome_cannot_replace_a_held_invitation() {
    let (a, b) = (dev("a"), dev("b"));
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let g = a.d.create_group_with_peer(kp.clone(), key(&b)).unwrap();
    assert!(matches!(
        b.d.process_delivery("w".into(), g.welcome),
        DeliveryOutcome::PendingInvitation { .. }
    ));
    // An attacker with the same KeyPackage and a self-bound identity of its own
    // sends a Welcome for the same group id.
    let forged = forged_self_bound_welcome(&kp, &g.group_id);
    let _ = b.d.process_delivery("f".into(), forged);
    let held = b.d.pending_invitations().unwrap();
    assert!(
        held.iter().any(|h| h.inviter == key(&a)),
        "A's invitation still held"
    );
    let accepted = b.d.expect_peer(key(&a)).unwrap();
    assert!(matches!(
        accepted.delivered[0],
        IncomingMessage::Joined { .. }
    ));
}

#[test]
fn ma_r22_one_key_package_buys_at_most_three_held_invitations() {
    let b = dev("b");
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let mut held = 0;
    let mut refused = 0;
    for i in 0..10 {
        let w = forged_self_bound_welcome(&kp, format!("group-{i}").as_bytes());
        match b.d.process_delivery(format!("f{i}"), w) {
            DeliveryOutcome::PendingInvitation { .. } => held += 1,
            DeliveryOutcome::Held { .. } => refused += 1,
            o => panic!("{}", outcome_name(&o)),
        }
    }
    assert_eq!(
        (held, refused),
        (securecore_store::MAX_INVITATIONS_PER_KEY_PACKAGE, 7)
    );
}

/// A Welcome from a fresh, self-bound identity (identity == its own key) for
/// B's KeyPackage, with a chosen group id.
fn forged_self_bound_welcome(b_key_package: &[u8], group_id: &[u8]) -> Vec<u8> {
    let provider = OpenMlsRustCrypto::default();
    let signer = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
    signer.store(provider.storage()).unwrap();
    let cwk = CredentialWithKey {
        credential: BasicCredential::new(signer.to_public_vec()).into(),
        signature_key: signer.to_public_vec().into(),
    };
    let mut group = MlsGroup::new_with_group_id(
        &provider,
        &signer,
        &securecore_core::profile::create_config().unwrap(),
        GroupId::from_slice(group_id),
        cwk,
    )
    .unwrap();
    let kp = match MlsMessageIn::tls_deserialize_exact(b_key_package)
        .unwrap()
        .extract()
    {
        MlsMessageBodyIn::KeyPackage(k) => k
            .validate(provider.crypto(), ProtocolVersion::Mls10)
            .unwrap(),
        _ => unreachable!(),
    };
    let (_c, welcome, _) = group.add_members(&provider, &signer, &[kp]).unwrap();
    welcome.tls_serialize_detached().unwrap()
}

#[test]
fn ma_r23_completed_outcomes_do_not_count_toward_the_crash_guard() {
    let b = dev("b");
    // Ten deliveries of the same envelope id that each return (here: rejected
    // junk) never trip the guard: only interrupted processing counts.
    for _ in 0..10 {
        match b.d.process_delivery("same".into(), vec![1, 2, 3]) {
            DeliveryOutcome::Rejected { reason } => {
                assert!(!reason.contains("interrupted"), "{reason}")
            }
            o => panic!("{}", outcome_name(&o)),
        }
    }
}

// ---------- v0.2: start_conversation, envelopes, tie-break ----------

#[test]
fn welcome_and_first_message_travel_and_process_as_one_envelope() {
    let (a, b) = (dev("a"), dev("b"));
    b.d.expect_peer(key(&a)).unwrap();
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let s =
        a.d.start_conversation(kp, key(&b), b"first words".to_vec())
            .unwrap();
    let out =
        b.d.process_envelope("env-w".into(), vec![s.welcome, s.first_message], key(&a));
    assert!(matches!(
        out[0],
        DeliveryOutcome::Processed {
            message: IncomingMessage::Joined { .. },
            ..
        }
    ));
    match &out[1] {
        DeliveryOutcome::Processed { message, .. } => {
            assert_eq!(text_of(message).as_deref(), Some("first words"))
        }
        o => panic!("{}", outcome_name(o)),
    }
    assert_eq!(
        b.d.conversation_for(key(&a)).unwrap(),
        Some(s.group_id.clone())
    );
    assert_eq!(a.d.conversation_for(key(&b)).unwrap(), Some(s.group_id));
}

#[test]
fn a_bad_item_in_an_envelope_is_rolled_back_alone() {
    let (a, b) = (dev("a"), dev("b"));
    b.d.expect_peer(key(&a)).unwrap();
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let s = a.d.start_conversation(kp, key(&b), b"m".to_vec()).unwrap();
    let mut bad = s.first_message.clone();
    let n = bad.len() - 2;
    bad[n] ^= 1;
    let out =
        b.d.process_envelope("env".into(), vec![s.welcome, bad], key(&a));
    assert!(matches!(out[0], DeliveryOutcome::Processed { .. }));
    assert!(matches!(out[1], DeliveryOutcome::Rejected { .. }));
    // The join stands; the genuine first message still decrypts.
    assert!(matches!(
        b.d.process_delivery("m".into(), s.first_message),
        DeliveryOutcome::Processed { .. }
    ));
}

#[test]
fn simultaneous_starts_resolve_to_the_same_group_on_both_sides() {
    let (a, b) = (dev("a"), dev("b"));
    a.d.expect_peer(key(&b)).unwrap();
    b.d.expect_peer(key(&a)).unwrap();
    let kp_a = a.d.new_key_packages(1).unwrap().remove(0);
    let kp_b = b.d.new_key_packages(1).unwrap().remove(0);
    // Both start before seeing the other's envelope.
    let sa =
        a.d.start_conversation(kp_b, key(&b), b"from a".to_vec())
            .unwrap();
    let sb =
        b.d.start_conversation(kp_a, key(&a), b"from b".to_vec())
            .unwrap();
    for (rx, tx, s) in [(&b, &a, &sa), (&a, &b, &sb)] {
        let out = rx.d.process_envelope(
            "e".into(),
            vec![s.welcome.clone(), s.first_message.clone()],
            key(tx),
        );
        assert!(out
            .iter()
            .all(|o| matches!(o, DeliveryOutcome::Processed { .. })));
    }
    let ga = a.d.conversation_for(key(&b)).unwrap().unwrap();
    let gb = b.d.conversation_for(key(&a)).unwrap().unwrap();
    assert_eq!(ga, gb, "both sides pick the same group");
    let lower_is_a = key(&a) < key(&b);
    assert_eq!(
        ga,
        if lower_is_a {
            sa.group_id.clone()
        } else {
            sb.group_id.clone()
        }
    );
    // The chosen group works both ways; the other stays readable.
    let ct = a.d.encrypt(ga.clone(), b"on the winner".to_vec()).unwrap();
    assert!(matches!(
        b.d.process_delivery("w1".into(), ct),
        DeliveryOutcome::Processed { .. }
    ));
    let loser = if ga == sa.group_id {
        sb.group_id.clone()
    } else {
        sa.group_id.clone()
    };
    let late = a.d.encrypt(loser, b"late on the other".to_vec()).unwrap();
    assert!(matches!(
        b.d.process_delivery("l1".into(), late),
        DeliveryOutcome::Processed { .. }
    ));
}

#[test]
fn m2_a_message_whose_mls_sender_is_not_the_relay_sender_is_rejected_and_rolled_back() {
    let (a, b, c) = (dev("a"), dev("b"), dev("c"));
    b.d.expect_peer(key(&a)).unwrap();
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let s = a.d.start_conversation(kp, key(&b), b"hi".to_vec()).unwrap();
    // The relay (or someone replaying) claims C sent A's envelope.
    let out = b.d.process_envelope(
        "x".into(),
        vec![s.welcome.clone(), s.first_message.clone()],
        key(&c),
    );
    // The Welcome is refused (M2) and rolled back; with no group, the message
    // can only be held, and a held message is released only into a group it
    // authenticates in (here: A's two-member group with B).
    assert!(
        matches!(out[0], DeliveryOutcome::Rejected { .. }),
        "{}",
        outcome_name(&out[0])
    );
    assert!(
        matches!(out[1], DeliveryOutcome::PendingMessage { .. }),
        "{}",
        outcome_name(&out[1])
    );
    assert!(b.d.groups().unwrap().is_empty(), "nothing joined");
    // With the true sender it works (nothing was consumed by the refusal).
    // The copy held under the false relay sender C is refused at the join
    // without consuming anything (M2 applies to held messages too),
    // so the genuine copy, the envelope's second item, decrypts. Shown once.
    let out =
        b.d.process_envelope("y".into(), vec![s.welcome, s.first_message], key(&a));
    match &out[0] {
        DeliveryOutcome::Processed {
            message: IncomingMessage::Joined { .. },
            released,
        } => {
            assert!(released
                .delivered
                .iter()
                .filter_map(text_of)
                .next()
                .is_none());
            assert_eq!(released.rejected.len(), 1, "held copy refused (M2)");
        }
        o => panic!("{}", outcome_name(o)),
    }
    match &out[1] {
        DeliveryOutcome::Processed { message, .. } => {
            assert_eq!(text_of(message).as_deref(), Some("hi"))
        }
        o => panic!("{}", outcome_name(o)),
    }
    let inbox = b.d.inbox().unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].envelope_id, "y");
    assert_eq!(inbox[0].sender, key(&a));
}

#[test]
fn m2_an_invitation_from_someone_other_than_the_relay_sender_is_rejected_not_held() {
    let (a, b, c) = (dev("a"), dev("b"), dev("c"));
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let s = a.d.start_conversation(kp, key(&b), b"hi".to_vec()).unwrap();
    // A is not expected yet, so a Welcome from A would be held; claimed as C's it is refused.
    let out = b.d.process_envelope("x".into(), vec![s.welcome], key(&c));
    assert!(
        matches!(out[0], DeliveryOutcome::Rejected { .. }),
        "{}",
        outcome_name(&out[0])
    );
    assert!(b.d.pending_invitations().unwrap().is_empty());
}

/// Every processed application message is in the inbox, committed
/// with the MLS state that consumed it, until the app confirms persistence;
/// it survives a restart (the app crashed before persisting).
#[test]
fn mb1_r3_processed_messages_wait_in_the_inbox_until_confirmed_and_survive_restart() {
    let (a, b) = (dev("a"), dev("b"));
    b.d.expect_peer(key(&a)).unwrap();
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let s =
        a.d.start_conversation(kp, key(&b), b"one".to_vec())
            .unwrap();
    let two = a.d.encrypt(s.group_id.clone(), b"two".to_vec()).unwrap();
    b.d.process_envelope("e1".into(), vec![s.welcome, s.first_message], key(&a));
    b.d.process_envelope("e2".into(), vec![two.clone()], key(&a));
    // The app "crashes" before persisting: reopen the store.
    let reopened = SecureCoreDevice::open(b.path.display().to_string()).unwrap();
    let inbox = reopened.inbox().unwrap();
    let got: Vec<_> = inbox
        .iter()
        .map(|i| {
            (
                i.envelope_id.as_str(),
                String::from_utf8(i.plaintext.clone()).unwrap(),
            )
        })
        .collect();
    assert_eq!(got, [("e1", "one".to_string()), ("e2", "two".to_string())]);
    // Redelivery of e2 is a replay (Rejected, ack) but the plaintext is still in the inbox.
    let again = reopened.process_envelope("e2".into(), vec![two], key(&a));
    assert!(matches!(again[0], DeliveryOutcome::Rejected { .. }));
    assert_eq!(reopened.inbox().unwrap().len(), 2);
    reopened.inbox_done(vec![inbox[0].seq]).unwrap();
    let left = reopened.inbox().unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].envelope_id, "e2");
}

/// A message held before its Welcome keeps its own relay envelope id.
#[test]
fn mb1_r4_released_held_messages_keep_their_envelope_ids() {
    let (a, b) = (dev("a"), dev("b"));
    b.d.expect_peer(key(&a)).unwrap();
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let s =
        a.d.start_conversation(kp, key(&b), b"first".to_vec())
            .unwrap();
    let early =
        a.d.encrypt(s.group_id.clone(), b"overtook".to_vec())
            .unwrap();
    let out =
        b.d.process_envelope("env-early".into(), vec![early], key(&a));
    assert!(matches!(out[0], DeliveryOutcome::PendingMessage { .. }));
    b.d.process_envelope("env-w".into(), vec![s.welcome, s.first_message], key(&a));
    let ids: Vec<_> =
        b.d.inbox()
            .unwrap()
            .into_iter()
            .map(|i| (i.envelope_id, String::from_utf8(i.plaintext).unwrap()))
            .collect();
    assert_eq!(
        ids,
        [
            ("env-early".to_string(), "overtook".to_string()),
            ("env-w".to_string(), "first".to_string())
        ]
    );
}

/// One application message per envelope (its id is the message id).
#[test]
fn mb1_rr8_a_second_application_message_in_one_envelope_is_rejected() {
    let (a, b) = (dev("a"), dev("b"));
    b.d.expect_peer(key(&a)).unwrap();
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let s =
        a.d.start_conversation(kp, key(&b), b"one".to_vec())
            .unwrap();
    let two = a.d.encrypt(s.group_id.clone(), b"two".to_vec()).unwrap();
    let out = b.d.process_envelope(
        "e".into(),
        vec![s.welcome, s.first_message, two.clone()],
        key(&a),
    );
    assert!(
        matches!(out[2], DeliveryOutcome::Rejected { .. }),
        "{}",
        outcome_name(&out[2])
    );
    assert_eq!(b.d.inbox().unwrap().len(), 1);
    // Rolled back: the same message in its own envelope still decrypts.
    let again = b.d.process_envelope("e2".into(), vec![two], key(&a));
    assert!(
        matches!(again[0], DeliveryOutcome::Processed { .. }),
        "{}",
        outcome_name(&again[0])
    );
    let inbox = b.d.inbox().unwrap();
    assert_eq!(b.d.inbox_attempt(inbox[1].seq).unwrap(), 1);
    assert_eq!(b.d.inbox_attempt(inbox[1].seq).unwrap(), 2);
}

/// Envelope ids of the held messages, sorted, and the held invitations' inviters.
fn held_state(d: &Dev) -> (Vec<String>, Vec<Vec<u8>>) {
    let conn = rusqlite::Connection::open(&d.path).unwrap();
    let mut ids: Vec<String> = conn
        .prepare("SELECT envelope_id FROM securecore_held_messages")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    ids.sort();
    let mut inviters: Vec<Vec<u8>> =
        d.d.pending_invitations()
            .unwrap()
            .into_iter()
            .map(|h| h.inviter)
            .collect();
    inviters.sort();
    (ids, inviters)
}

fn pending_invitation(o: &DeliveryOutcome) -> bool {
    matches!(o, DeliveryOutcome::PendingInvitation { .. })
}

fn pending_message(o: &DeliveryOutcome) -> bool {
    matches!(o, DeliveryOutcome::PendingMessage { .. })
}

/// Dismiss deletes the dismissed sender's held invitation and the messages held for it, and nothing
/// else: another inviter's held items, an established conversation, and a message held for an established group
/// or for another inviter's held group (even one the dismissed sender relayed) all stay. Idempotent.
#[test]
fn i555_discard_deletes_only_the_dismissed_senders_held_invitation_and_messages() {
    let (a, b, c, e) = (
        dev("i555-1a"),
        dev("i555-1b"),
        dev("i555-1c"),
        dev("i555-1e"),
    );
    // B and C already talk (an established group).
    b.d.expect_peer(key(&c)).unwrap();
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let gc = c.d.create_group_with_peer(kp, key(&b)).unwrap();
    assert!(matches!(
        b.d.process_envelope("wc".into(), vec![gc.welcome], key(&c))[0],
        DeliveryOutcome::Processed { .. }
    ));
    // A (to be dismissed) and E (not) invite B and write before B decides.
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let ga = a.d.create_group_with_peer(kp, key(&b)).unwrap();
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let ge = e.d.create_group_with_peer(kp, key(&b)).unwrap();
    assert!(pending_invitation(
        &b.d.process_envelope("wa".into(), vec![ga.welcome], key(&a))[0]
    ));
    assert!(pending_invitation(
        &b.d.process_envelope("we".into(), vec![ge.welcome], key(&e))[0]
    ));
    for (id, text) in [("a1", "dismissed 1"), ("a2", "dismissed 2")] {
        let m =
            a.d.encrypt(ga.group_id.clone(), text.as_bytes().to_vec())
                .unwrap();
        assert!(pending_message(
            &b.d.process_envelope(id.into(), vec![m], key(&a))[0]
        ));
    }
    let m = e.d.encrypt(ge.group_id.clone(), b"kept".to_vec()).unwrap();
    assert!(pending_message(
        &b.d.process_envelope("e1".into(), vec![m], key(&e))[0]
    ));
    // Rows the dismissed sender relayed that must survive (an established group's held message, one for E's
    // held group) and one it relayed for a group no invitation names yet (it overtook its Welcome): deleted.
    let conn = rusqlite::Connection::open(&b.path).unwrap();
    let now: i64 = conn
        .query_row("SELECT CAST(strftime('%s','now') AS INTEGER)", [], |r| {
            r.get(0)
        })
        .unwrap();
    for (group, id) in [
        (gc.group_id.clone(), "edge-established"),
        (ge.group_id.clone(), "edge-other-inviter"),
        (b"not-announced-yet".to_vec(), "edge-unannounced"),
    ] {
        conn.execute(
            "INSERT INTO securecore_held_messages (group_id, message, received_at, envelope_id, relay_sender) \
             VALUES (?1, x'00', ?2, ?3, ?4)",
            rusqlite::params![group, now, id, key(&a)],
        )
        .unwrap();
    }
    let groups_before = b.d.groups().unwrap();

    let d = b.d.discard_held_invitation(key(&a)).unwrap();
    assert_eq!((d.invitations, d.messages), (1, 3));
    let after = held_state(&b);
    assert_eq!(
        after,
        (
            vec![
                "e1".to_string(),
                "edge-established".to_string(),
                "edge-other-inviter".to_string()
            ],
            vec![key(&e)]
        )
    );
    assert_eq!(b.d.groups().unwrap(), groups_before, "no group touched");

    // Idempotent: nothing more is deleted.
    let again = b.d.discard_held_invitation(key(&a)).unwrap();
    assert_eq!((again.invitations, again.messages), (0, 0));
    assert_eq!(held_state(&b), after);
    // An unknown key deletes nothing; a malformed one is refused.
    let none = b.d.discard_held_invitation(vec![7; 32]).unwrap();
    assert_eq!((none.invitations, none.messages), (0, 0));
    assert!(matches!(
        b.d.discard_held_invitation(vec![7; 5]),
        Err(securecore_ffi::SecureCoreError::Malformed)
    ));
    assert_eq!(held_state(&b), after);

    // The established conversation goes on.
    let ct =
        c.d.encrypt(gc.group_id.clone(), b"still here".to_vec())
            .unwrap();
    match &b.d.process_envelope("c1".into(), vec![ct], key(&c))[0] {
        DeliveryOutcome::Processed { message, .. } => {
            assert_eq!(text_of(message).as_deref(), Some("still here"));
        }
        o => panic!("{}", outcome_name(o)),
    }
}

/// After Dismiss, adding the sender releases none of the dismissed texts, and a later invitation
/// from the same sender is held and reported again (not silently dropped or auto-joined).
#[test]
fn i555_after_discard_nothing_dismissed_is_released_and_a_new_invitation_is_held_again() {
    let (a, b) = (dev("i555-2a"), dev("i555-2b"));
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let ga = a.d.create_group_with_peer(kp, key(&b)).unwrap();
    let early =
        a.d.encrypt(ga.group_id.clone(), b"dismissed".to_vec())
            .unwrap();
    assert!(pending_invitation(
        &b.d.process_envelope("w1".into(), vec![ga.welcome], key(&a))[0]
    ));
    assert!(pending_message(
        &b.d.process_envelope("m1".into(), vec![early], key(&a))[0]
    ));
    let d = b.d.discard_held_invitation(key(&a)).unwrap();
    assert_eq!((d.invitations, d.messages), (1, 1));
    assert_eq!(held_state(&b), (vec![], vec![]));

    // A new invitation from the same sender: held and reported like a first one.
    let kp = b.d.new_key_packages(1).unwrap().remove(0);
    let s =
        a.d.start_conversation(kp, key(&b), b"second try".to_vec())
            .unwrap();
    let out =
        b.d.process_envelope("w2".into(), vec![s.welcome, s.first_message], key(&a));
    match &out[0] {
        DeliveryOutcome::PendingInvitation { group_id, inviter } => {
            assert_eq!(group_id, &s.group_id);
            assert_eq!(inviter, &key(&a));
        }
        o => panic!("{}", outcome_name(o)),
    }
    assert!(pending_message(&out[1]));
    assert!(b.d.groups().unwrap().is_empty(), "never auto-joined");

    // The user accepts this time: only the new invitation and its text come through.
    let accepted = b.d.expect_peer(key(&a)).unwrap();
    assert!(accepted.rejected.is_empty(), "{:?}", accepted.rejected);
    let texts: Vec<_> = accepted.delivered.iter().filter_map(text_of).collect();
    assert_eq!(texts, ["second try"]);
    assert_eq!(b.d.groups().unwrap(), vec![s.group_id.clone()]);
    assert!(!b.d.groups().unwrap().contains(&ga.group_id));
}
