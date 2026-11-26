//! Two-peer fail-closed integration harness.
//!
//! Two independent cores, each over its own device and its own key-wrapping
//! boundary, talking only through an in-process link that may reorder,
//! duplicate, drop and corrupt frames. It exercises every seam that exists
//! today — envelope serialisation, the capability answer, the fail-closed
//! refusals, the persistence state machine, restart recovery and the KW-01
//! key lifecycle — and it is written so the pairwise milestones can be
//! switched on inside it rather than beside it.
//!
//! **This build encrypts nothing, and this file proves that rather than
//! hiding it.** No pairwise protocol has been selected (SC-01 open) or
//! ratified, so every identity, session, group and media command answers
//! [`Error::UnsupportedCapability`]. Two assertions here exist specifically
//! to stop that changing quietly:
//! [`capability_bitmap_and_refusals_must_agree`] makes the reported
//! capability bitmap and the actual refusals contradict each other loudly if
//! either moves without the other, and
//! [`no_peer_ever_emits_protocol_output`] fails the moment a protocol
//! command returns a payload. Nothing in this harness may be described as an
//! encryption, handshake or interoperability demonstration, and it is not
//! The reviewer's R3 two-endpoint classical laboratory exchange, which requires R0,
//! R1 and an accepted R2 implementation first
//! (design record 91).
//!
//! Run it on its own with `scripts/two-peer-harness.sh`.

mod harness;

use harness::{Fault, Link, Peer, SharedStore, TwoPeers};

use oqulta_secure_core::core::{
    Capabilities, Command, CommandKind, Core, Outcome, ENVELOPE_VERSION,
};
use oqulta_secure_core::primitives::keys::{
    DhKeyPair, IdentityKeyPair, KeyKind, KeyWrap, KEY_WRAP_ENVELOPE_LEN,
};
use oqulta_secure_core::store::{
    ArgsDigest, Commit, CommitOutcome, RequestId, SessionId, SessionStore,
};
use oqulta_secure_core::Error;

// ---------------------------------------------------------------- helpers

fn frame(kind: CommandKind, payload: &[u8]) -> Vec<u8> {
    Command { kind, payload }.encode().expect("command encodes")
}

/// Which [`Capabilities`] bit governs a command kind.
///
/// `CommandKind` is `#[non_exhaustive]`, so a newly added kind reaches the
/// wildcard arm. That is a deliberate panic: a command without a capability
/// bit is a command outside this gate, which is exactly the gap that lets an
/// unratified operation ship.
fn capability_bit(kind: CommandKind) -> Option<u32> {
    match kind {
        CommandKind::Capabilities => None,
        CommandKind::IdentityCreate | CommandKind::IdentityPublish => Some(0),
        CommandKind::SessionEstablish
        | CommandKind::SessionEncrypt
        | CommandKind::SessionDecrypt => Some(1),
        CommandKind::GroupCreate | CommandKind::GroupEncrypt | CommandKind::GroupDecrypt => Some(2),
        CommandKind::MediaContextInstall => Some(3),
        other => panic!(
            "CommandKind::{other:?} has no capability bit in this harness: assign one, \
             or an unratified operation can ship without tripping the gate"
        ),
    }
}

/// Ask a peer what it implements, through the envelope like any caller.
fn capabilities_of(peer: &mut Peer) -> Capabilities {
    let encoded = peer.execute(&frame(CommandKind::Capabilities, &[]));
    match Outcome::decode(&encoded).expect("capability outcome decodes") {
        Outcome::Ok(payload) => Capabilities::decode(&payload).expect("capability record decodes"),
        Outcome::Err(code) => panic!("{}: Capabilities refused with code {code}", peer.label),
    }
}

fn id(n: u8) -> SessionId {
    SessionId::new([n; 16])
}
fn req(n: u8) -> RequestId {
    RequestId::new([n; 16])
}
fn args(n: u8) -> ArgsDigest {
    ArgsDigest::new([n; 32])
}
fn a_commit<'a>(state: &'a [u8], request: u8, arg: u8, result: &'a [u8]) -> Commit<'a> {
    Commit {
        state,
        request: req(request),
        operation: CommandKind::SessionEncrypt.to_byte(),
        args: args(arg),
        result,
        outbound: None,
        events: None,
    }
}

// ------------------------------------------------- the provider contract

// The harness device is only trustworthy if it satisfies the storage
// contract, so the crate's own published suite is run against it. This is
// also the first out-of-crate use of `store::conformance`, which is the path
// every platform adapter (STORE-01) has to take.
#[cfg(feature = "test-support")]
#[test]
fn harness_device_passes_the_published_provider_contract() {
    oqulta_secure_core::store::conformance::run_all(SharedStore::new);
    oqulta_secure_core::store::fault::run_crash_matrix(SharedStore::new);
}

// ---------------------------------------------------------------- serialisation

#[test]
fn every_command_round_trips_across_the_link_byte_identically() {
    let mut net = TwoPeers::new();
    let payloads: [&[u8]; 4] = [&[], &[0x00], b"\x00\x01\x02\xff", &[0x5A; 517]];

    for kind in CommandKind::all() {
        for payload in payloads {
            let sent = frame(kind, payload);
            net.a_to_b.send(sent.clone());
            let delivered = net.a_to_b.deliver(Fault::None);
            assert_eq!(delivered.len(), 1);
            assert_eq!(delivered[0], sent, "{kind:?}: bytes changed in flight");

            let decoded = Command::decode(&delivered[0]).expect("peer b decodes");
            assert_eq!(decoded.kind, kind);
            assert_eq!(decoded.payload, payload);
            assert_eq!(delivered[0][0], ENVELOPE_VERSION);

            // And the outcome comes back the same way.
            let answer = net.b.execute(&delivered[0]);
            net.b_to_a.send(answer.clone());
            let returned = net.b_to_a.deliver(Fault::None);
            assert_eq!(returned[0], answer, "{kind:?}: outcome changed in flight");
            let outcome = Outcome::decode(&returned[0]).expect("peer a decodes outcome");
            assert_eq!(outcome.encode().expect("re-encodes"), answer);
        }
    }
}

#[test]
fn a_duplicated_frame_is_executed_twice_and_answers_identically() {
    // The link, not the core, is what duplicates. Until a protocol exists
    // the two answers must be identical because the command is pure; the
    // moment it is not pure, replay protection has to come from the store's
    // request ledger, which `replayed_request_returns_the_stored_result`
    // covers.
    let mut net = TwoPeers::new();
    net.a_to_b
        .send(frame(CommandKind::SessionEncrypt, b"payload"));
    let delivered = net.a_to_b.deliver(Fault::Duplicate);
    assert_eq!(delivered.len(), 2);
    let first = net.b.execute(&delivered[0]);
    let second = net.b.execute(&delivered[1]);
    assert_eq!(first, second);
    assert!(net.b.device.is_pristine(), "a refusal wrote to the device");
}

#[test]
fn reordered_and_dropped_frames_change_nothing_on_the_receiver() {
    let mut net = TwoPeers::new();
    let frames = [
        frame(CommandKind::SessionEstablish, b"one"),
        frame(CommandKind::SessionEncrypt, b"two"),
        frame(CommandKind::SessionDecrypt, b"three"),
    ];
    for f in &frames {
        net.a_to_b.send(f.clone());
    }
    let reordered = net.a_to_b.deliver(Fault::Reorder);
    assert_eq!(reordered.len(), 3);
    assert_eq!(reordered[0], frames[2], "reorder did not reverse the queue");
    for f in &reordered {
        let outcome = Outcome::decode(&net.b.execute(f)).unwrap();
        assert_eq!(outcome, Outcome::Err(Error::UnsupportedCapability.code()));
    }

    for f in &frames {
        net.a_to_b.send(f.clone());
    }
    let dropped = net.a_to_b.deliver(Fault::DropAll);
    assert_eq!(dropped.len(), 0, "DropAll still delivered frames");
    assert!(net.b.device.is_pristine());
}

#[test]
fn single_bit_corruption_in_flight_never_panics_and_never_fabricates_success() {
    let mut net = TwoPeers::new();
    let original = frame(CommandKind::SessionEncrypt, b"\x00\x01\x02\xff");
    let mut corrupted = 0usize;

    for byte in 0..original.len() {
        for bit in 0..8u8 {
            net.a_to_b.send(original.clone());
            let delivered = net.a_to_b.deliver(Fault::FlipBit(byte, bit));
            let received = &delivered[0];
            assert_ne!(
                *received, original,
                "flip at ({byte},{bit}) changed nothing"
            );
            corrupted += 1;

            // Reaching the assertion at all is the no-panic evidence.
            let outcome = Outcome::decode(&net.b.execute(received)).expect("outcome decodes");
            match outcome {
                Outcome::Ok(_) => {
                    // The only honest success: the flip landed on the kind
                    // byte and produced the Capabilities query with an empty
                    // payload. Anything else is a fabricated success.
                    let decoded = Command::decode(received).expect("an Ok implies it decoded");
                    assert_eq!(decoded.kind, CommandKind::Capabilities, "({byte},{bit})");
                    assert!(decoded.payload.is_empty(), "({byte},{bit})");
                }
                Outcome::Err(code) => assert_ne!(code, 0, "({byte},{bit})"),
            }
        }
    }
    assert_eq!(corrupted, original.len() * 8);
    assert!(net.b.device.is_pristine(), "corruption reached the device");
}

#[test]
fn a_foreign_envelope_version_is_refused_rather_than_guessed() {
    let mut net = TwoPeers::new();
    for version in 0..=255u8 {
        if version == ENVELOPE_VERSION {
            continue;
        }
        let mut f = frame(CommandKind::Capabilities, &[]);
        f[0] = version;
        net.a_to_b.send(f);
        let delivered = net.a_to_b.deliver(Fault::None);
        assert_eq!(
            Outcome::decode(&net.b.execute(&delivered[0])).unwrap(),
            Outcome::Err(Error::UnsupportedProtocolVersion(version).code()),
            "envelope version {version:#04x}"
        );
    }
}

// ---------------------------------------------------------------- the gate

#[test]
fn capability_bitmap_and_refusals_must_agree() {
    let mut net = TwoPeers::new();
    for peer in [&mut net.a, &mut net.b] {
        let capabilities = capabilities_of(peer);
        for kind in CommandKind::all() {
            let Some(bit) = capability_bit(kind) else {
                continue;
            };
            let implemented = capabilities.implemented & (1 << bit) != 0;
            let outcome = Outcome::decode(&peer.execute(&frame(kind, b"payload"))).unwrap();
            let refused = outcome == Outcome::Err(Error::UnsupportedCapability.code());

            assert_eq!(
                refused, !implemented,
                "{}: {kind:?} reports implemented={implemented} but refused={refused}. \
                 A set capability bit requires a ratified protocol (SC-01) and a real \
                 implementation; an implementation requires the bit. Never one without \
                 the other.",
                peer.label
            );
        }
    }
}

#[test]
fn this_build_reports_no_implemented_capability() {
    // If this fails, a protocol was implemented. That needs SC-01 ratified
    // and the reviewer's R0-R3 gates cleared, and this harness must be replaced by
    // tests that assert real behaviour rather than refusal.
    assert_eq!(
        Capabilities::of_this_build().implemented,
        0,
        "a capability bit is set: this is no longer a fail-closed scaffold"
    );
    let mut net = TwoPeers::new();
    assert_eq!(capabilities_of(&mut net.a).implemented, 0);
    assert_eq!(capabilities_of(&mut net.b).implemented, 0);
}

#[test]
fn no_peer_ever_emits_protocol_output() {
    let mut net = TwoPeers::new();
    let payloads: [&[u8]; 3] = [&[], b"hello", &[0xFF; 1024]];
    for kind in CommandKind::all() {
        if capability_bit(kind).is_none() {
            continue;
        }
        for payload in payloads {
            for peer in [&mut net.a, &mut net.b] {
                let outcome = Outcome::decode(&peer.execute(&frame(kind, payload))).unwrap();
                match outcome {
                    Outcome::Ok(bytes) => panic!(
                        "{}: {kind:?} produced {} bytes of output with no ratified protocol",
                        peer.label,
                        bytes.len()
                    ),
                    Outcome::Err(code) => assert_eq!(
                        code,
                        Error::UnsupportedCapability.code(),
                        "{}: {kind:?} refused for the wrong reason",
                        peer.label
                    ),
                }
            }
        }
    }
}

// ---------------------------------------------------------------- handshake

#[test]
fn establishment_fails_closed_on_both_peers_and_writes_nothing() {
    let mut net = TwoPeers::new();
    assert!(net.a.device.is_pristine());
    assert!(net.b.device.is_pristine());

    // A offers a bundle; B is asked to establish from it. Both refuse, and
    // the refusal is the whole exchange: no partial session may be left
    // behind on either side.
    net.a_to_b.send(frame(CommandKind::IdentityPublish, &[]));
    let delivered = net.a_to_b.deliver(Fault::None);
    let published = Outcome::decode(&net.b.execute(&delivered[0])).unwrap();
    assert_eq!(
        published,
        Outcome::Err(Error::UnsupportedCapability.code()),
        "a bundle was published with no ratified identity profile"
    );

    for peer in [&mut net.a, &mut net.b] {
        for kind in [
            CommandKind::SessionEstablish,
            CommandKind::SessionEncrypt,
            CommandKind::SessionDecrypt,
        ] {
            let outcome = Outcome::decode(&peer.execute(&frame(kind, b"peer-bundle"))).unwrap();
            assert_eq!(outcome, Outcome::Err(Error::UnsupportedCapability.code()));
        }
        assert!(
            peer.device.is_pristine(),
            "{}: a failed establishment left state behind",
            peer.label
        );
        assert_eq!(peer.device.writes(), 0);
    }
}

// ---------------------------------------------------------------- identity

#[test]
fn identity_creation_is_refused_and_nothing_is_persisted() {
    let mut net = TwoPeers::new();
    for peer in [&mut net.a, &mut net.b] {
        for kind in [CommandKind::IdentityCreate, CommandKind::IdentityPublish] {
            for payload in [&b""[..], b"intent", &[0u8; 64][..]] {
                let outcome = Outcome::decode(&peer.execute(&frame(kind, payload))).unwrap();
                assert_eq!(outcome, Outcome::Err(Error::UnsupportedCapability.code()));
            }
        }
        assert!(peer.device.is_pristine(), "{}", peer.label);
        assert_eq!(
            peer.wrap.wrap_count(),
            0,
            "{}: a refused identity command still wrapped a secret",
            peer.label
        );
    }
}

#[test]
fn an_identity_sealed_by_one_peer_cannot_be_imported_by_the_other() {
    // Identity material is bound to the device that wrapped it. Synthetic
    // seeds; nothing here is a real key.
    let net = TwoPeers::new();
    let identity = IdentityKeyPair::from_seed(&[0x11; 32]).expect("synthetic seed");
    let wrapped = identity.export(&net.a.wrap).expect("peer a wraps");

    assert!(
        IdentityKeyPair::import(&net.a.wrap, &wrapped).is_ok(),
        "peer a cannot reload its own identity"
    );
    assert_eq!(
        IdentityKeyPair::import(&net.b.wrap, &wrapped).unwrap_err(),
        Error::AuthenticationFailed,
        "peer b imported an identity wrapped by peer a"
    );
}

#[test]
fn a_changed_identity_produces_a_different_public_key_and_does_not_verify_old_signatures() {
    let first = IdentityKeyPair::from_seed(&[0x21; 32]).unwrap();
    let rotated = IdentityKeyPair::from_seed(&[0x22; 32]).unwrap();
    assert_ne!(first.public().to_bytes(), rotated.public().to_bytes());

    let message = b"synthetic transcript";
    let signature = first.sign(message);
    assert!(first.public().verify(message, &signature).is_ok());
    assert_eq!(
        rotated.public().verify(message, &signature).unwrap_err(),
        Error::InvalidSignature,
        "a rotated identity verified the old identity's signature"
    );
}

// ---------------------------------------------------------------- key lifecycle

#[test]
fn key_wrapping_uses_a_fresh_nonce_for_every_call() {
    let net = TwoPeers::new();
    let wrap = &net.a.wrap;
    let mut blobs = Vec::new();
    for seed in 0..32u8 {
        let pair = DhKeyPair::from_bytes(&[seed | 1; 32]).expect("synthetic scalar");
        // `.clone()` rather than a move: `WrappedKey` zeroizes on drop as of
        // 2026-10-18, and a type with `Drop` cannot have a field moved out of
        // it. Borrowing or cloning is now the only way to reach the blob,
        // which is the intended consequence -- a move would have handed the
        // wrapped key to a caller while skipping the erasure.
        blobs.push(pair.export(wrap).expect("wraps").blob.clone());
    }
    assert_eq!(wrap.wrap_count(), 32);
    assert_eq!(
        wrap.nonce_position(),
        32,
        "the wrapper's nonce counter did not advance once per wrap"
    );

    let nonces: std::collections::HashSet<&[u8]> = blobs.iter().map(|b| &b[..12]).collect();
    assert_eq!(nonces.len(), 32, "a wrapping nonce was reused");
}

#[test]
fn wrapped_keys_round_trip_and_the_kw01_envelope_is_exactly_41_bytes() {
    let net = TwoPeers::new();
    let identity = IdentityKeyPair::from_seed(&[0x31; 32]).unwrap();
    let agreement = DhKeyPair::from_bytes(&[0x32; 32]).unwrap();

    for (kind, blob_len) in [
        (
            KeyKind::Identity,
            identity.export(&net.a.wrap).unwrap().blob.len(),
        ),
        (
            KeyKind::Agreement,
            agreement.export(&net.a.wrap).unwrap().blob.len(),
        ),
    ] {
        // nonce(12) || sealed envelope(41) || tag(16)
        assert_eq!(blob_len, 12 + KEY_WRAP_ENVELOPE_LEN + 16, "{kind:?}");
    }

    let reloaded = IdentityKeyPair::import(&net.a.wrap, &identity.export(&net.a.wrap).unwrap())
        .expect("identity reloads");
    assert_eq!(reloaded.public().to_bytes(), identity.public().to_bytes());

    let reloaded = DhKeyPair::import(&net.a.wrap, &agreement.export(&net.a.wrap).unwrap())
        .expect("agreement reloads");
    assert_eq!(reloaded.public().to_bytes(), agreement.public().to_bytes());
}

#[test]
fn a_wrapped_key_kind_cannot_be_retagged_and_tampering_fails_authentication() {
    let net = TwoPeers::new();
    let identity = IdentityKeyPair::from_seed(&[0x41; 32]).unwrap();

    // KW-01 / R-03: the outer hint is untrusted; the authenticated inner
    // tags decide.
    let mut relabelled = identity.export(&net.a.wrap).unwrap();
    let blob = relabelled.blob.clone();
    relabelled.kind = KeyKind::Agreement;
    assert_eq!(relabelled.blob, blob, "relabelling altered the blob");
    assert!(
        DhKeyPair::import(&net.a.wrap, &relabelled).is_err(),
        "an Ed25519 seed imported as an X25519 scalar"
    );

    for byte in 0..blob.len() {
        let mut tampered = identity.export(&net.a.wrap).unwrap();
        tampered.blob[byte] ^= 0x01;
        assert_eq!(
            IdentityKeyPair::import(&net.a.wrap, &tampered).unwrap_err(),
            Error::AuthenticationFailed,
            "tampered byte {byte} was accepted"
        );
    }
}

// ---------------------------------------------------------------- replay

// No protocol command can reach the store yet, so these drive the
// persistence state machine through the platform seam directly. That is the
// state machine that exists, and it is where replay protection will live.

#[test]
fn a_replayed_request_returns_the_stored_result_without_writing() {
    let mut device = SharedStore::new();
    let first = device
        .commit(&id(1), None, a_commit(b"state-1", 7, 1, b"answer"))
        .unwrap();
    assert_eq!(first, CommitOutcome::Committed(1));
    assert_eq!(device.writes(), 1);

    for _ in 0..3 {
        let replay = device
            .commit(&id(1), None, a_commit(b"state-DIFFERENT", 7, 1, b"ignored"))
            .unwrap();
        assert_eq!(
            replay,
            CommitOutcome::Replayed {
                revision: 1,
                result: b"answer".to_vec(),
            },
            "a retry was not answered from the ledger"
        );
        assert_eq!(device.writes(), 1, "a replay performed a durable write");
    }
    let record = device.load(&id(1)).unwrap().expect("record");
    assert_eq!(record.revision, 1);
    assert_eq!(record.state.as_bytes(), b"state-1");
}

#[test]
fn the_same_request_id_with_a_different_binding_is_refused() {
    let mut device = SharedStore::new();
    device
        .commit(&id(1), None, a_commit(b"state-1", 7, 1, b"answer"))
        .unwrap();

    // Different args.
    assert_eq!(
        device
            .commit(&id(1), Some(1), a_commit(b"s", 7, 2, b"other"))
            .unwrap_err(),
        Error::RequestConflict
    );
    // Different scope.
    assert_eq!(
        device
            .commit(&id(2), None, a_commit(b"s", 7, 1, b"other"))
            .unwrap_err(),
        Error::RequestConflict
    );
    // Different operation.
    let mut other_op = a_commit(b"s", 7, 1, b"other");
    other_op.operation = CommandKind::SessionDecrypt.to_byte();
    assert_eq!(
        device.commit(&id(1), Some(1), other_op).unwrap_err(),
        Error::RequestConflict
    );
    assert_eq!(device.writes(), 1, "a conflict wrote to the device");
}

#[test]
fn a_stale_revision_is_refused_without_mutation() {
    let mut device = SharedStore::new();
    device
        .commit(&id(1), None, a_commit(b"state-1", 1, 1, b"r1"))
        .unwrap();
    device
        .commit(&id(1), Some(1), a_commit(b"state-2", 2, 2, b"r2"))
        .unwrap();
    assert_eq!(device.writes(), 2);

    // A writer still holding revision 1 must not win.
    assert_eq!(
        device
            .commit(&id(1), Some(1), a_commit(b"state-stale", 3, 3, b"r3"))
            .unwrap_err(),
        Error::StaleState {
            expected: 1,
            actual: 2
        }
    );
    assert_eq!(device.writes(), 2, "a stale write was durable");
    assert_eq!(
        device.load(&id(1)).unwrap().unwrap().state.as_bytes(),
        b"state-2"
    );
    // The refused request id was not consumed, so the caller can retry it.
    assert_eq!(
        device
            .commit(&id(1), Some(2), a_commit(b"state-3", 3, 3, b"r3"))
            .unwrap(),
        CommitOutcome::Committed(3)
    );
}

#[test]
fn request_ledgers_are_per_device_and_never_shared_between_peers() {
    let mut net = TwoPeers::new();
    let shared_request = 0x5A;

    let on_a = net
        .a
        .device
        .commit(&id(1), None, a_commit(b"a-state", shared_request, 1, b"a"))
        .unwrap();
    let on_b = net
        .b
        .device
        .commit(&id(1), None, a_commit(b"b-state", shared_request, 1, b"b"))
        .unwrap();

    // Same ids on two devices are independent: B must not be answered from
    // A's ledger, and must not conflict with it either.
    assert_eq!(on_a, CommitOutcome::Committed(1));
    assert_eq!(on_b, CommitOutcome::Committed(1));
    assert_eq!(
        net.a.device.load(&id(1)).unwrap().unwrap().state.as_bytes(),
        b"a-state"
    );
    assert_eq!(
        net.b.device.load(&id(1)).unwrap().unwrap().state.as_bytes(),
        b"b-state"
    );
}

// ---------------------------------------------------------------- recovery

#[test]
fn device_state_and_queues_survive_a_core_restart() {
    let mut peer = Peer::new("peer-r", 0xC3);
    let outbound = b"opaque-outbound";
    let event = b"opaque-event";
    peer.device
        .commit(
            &id(9),
            None,
            Commit {
                state: b"sealed-state",
                request: req(1),
                operation: CommandKind::SessionEncrypt.to_byte(),
                args: args(1),
                result: b"result-bytes",
                outbound: Some(outbound),
                events: Some(event),
            },
        )
        .unwrap();

    let before = peer.device.writes();
    peer.restart();
    assert_eq!(
        peer.device.writes(),
        before,
        "a restart wrote to the device"
    );

    // The core is new; the platform is not.
    let record = peer.device.load(&id(9)).unwrap().expect("state survived");
    assert_eq!(record.revision, 1);
    assert_eq!(record.state.as_bytes(), b"sealed-state");

    let pending = peer.device.pending_outbound(&id(9)).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].bytes, outbound);

    let events = peer.device.pending_events(&id(9)).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].seq, 1);
    assert_eq!(events[0].bytes, event);

    // And the acknowledgement the caller may have lost is still recoverable
    // from the ledger rather than re-derived.
    assert_eq!(
        peer.device
            .commit(
                &id(9),
                None,
                Commit {
                    state: b"would-overwrite",
                    request: req(1),
                    operation: CommandKind::SessionEncrypt.to_byte(),
                    args: args(1),
                    result: b"would-overwrite",
                    outbound: None,
                    events: None,
                }
            )
            .unwrap(),
        CommitOutcome::Replayed {
            revision: 1,
            result: b"result-bytes".to_vec(),
        }
    );
    assert_eq!(peer.device.writes(), before);

    // The capability answer is unchanged across a restart: a restart is not
    // a route to a different build's behaviour.
    assert_eq!(capabilities_of(&mut peer).implemented, 0);
}

#[test]
fn a_commit_of_unknown_durability_is_resolved_by_re_presenting_it() {
    // The provider wrote, then lost the acknowledgement: the caller saw
    // `Indeterminate` and does not know whether it is durable. The contract
    // says reload and re-present the same request id, and the answer must be
    // the stored result, committed exactly once.
    let device = SharedStore::new();
    let mut platform_side = device.clone();
    let mut caller_side = device.clone();

    platform_side
        .commit(&id(4), None, a_commit(b"durable", 2, 2, b"the-answer"))
        .unwrap();
    let writes_after_the_lost_ack = caller_side.writes();

    let resolved = caller_side
        .commit(&id(4), None, a_commit(b"durable", 2, 2, b"the-answer"))
        .unwrap();
    assert_eq!(
        resolved,
        CommitOutcome::Replayed {
            revision: 1,
            result: b"the-answer".to_vec(),
        }
    );
    assert_eq!(
        caller_side.writes(),
        writes_after_the_lost_ack,
        "re-presenting the request committed a second time"
    );
    assert_eq!(caller_side.load(&id(4)).unwrap().unwrap().revision, 1);
}

#[test]
fn a_refused_commit_leaves_the_request_id_usable() {
    // The other half of the unknown-durability case: the provider failed
    // before writing, so nothing is durable and the same id must still work.
    let mut device = SharedStore::new();
    assert_eq!(
        device
            .commit(&id(5), Some(1), a_commit(b"state", 6, 6, b"r"))
            .unwrap_err(),
        Error::StaleState {
            expected: 1,
            actual: 0
        }
    );
    assert!(device.is_pristine(), "a refused create left state behind");
    assert_eq!(
        device
            .commit(&id(5), None, a_commit(b"state", 6, 6, b"r"))
            .unwrap(),
        CommitOutcome::Committed(1)
    );
}

// ---------------------------------------------------------------- isolation

#[test]
fn two_peers_share_no_device_no_wrapping_key_and_no_nonce_space() {
    let net = TwoPeers::new();
    let secret = [0x77u8; 32];

    let a_blob = net.a.wrap.wrap(&secret).unwrap();
    let b_blob = net.b.wrap.wrap(&secret).unwrap();
    assert_ne!(a_blob, b_blob, "two peers wrapped one secret identically");
    assert_eq!(
        net.b.wrap.unwrap(&a_blob).unwrap_err(),
        Error::AuthenticationFailed
    );
    assert_eq!(
        net.a.wrap.unwrap(&b_blob).unwrap_err(),
        Error::AuthenticationFailed
    );
    assert_ne!(
        &a_blob[..12],
        &b_blob[..12],
        "the two peers drew from one nonce space"
    );
    assert_eq!(net.a.wrap.unwrap(&a_blob).unwrap().as_slice(), &secret);
}

#[test]
fn a_link_is_one_directional_and_reports_what_it_carried() {
    let mut link = Link::new();
    assert_eq!(link.in_flight(), 0);
    assert_eq!(link.delivered(), 0);
    link.send(frame(CommandKind::Capabilities, &[]));
    assert_eq!(link.in_flight(), 1);
    assert_eq!(link.deliver(Fault::Duplicate).len(), 2);
    assert_eq!(link.in_flight(), 0);
    assert_eq!(link.delivered(), 2);
    assert_eq!(
        link.deliver(Fault::None).len(),
        0,
        "an empty link delivered"
    );
}

#[test]
fn a_core_built_over_a_fresh_device_answers_exactly_like_every_other() {
    // Two cores over two devices must be byte-identical on every command, or
    // the transcript fixtures replayed by the binding layers are not a
    // cross-platform check at all.
    let mut first = Core::new(SharedStore::new(), Peer::new("x", 1).wrap);
    let mut second = Core::new(SharedStore::new(), Peer::new("y", 2).wrap);
    for kind in CommandKind::all() {
        for payload in [&b""[..], b"\x00\xff"] {
            let command = frame(kind, payload);
            assert_eq!(
                first.execute(&command),
                second.execute(&command),
                "{kind:?} differs between two cores"
            );
        }
    }
}
