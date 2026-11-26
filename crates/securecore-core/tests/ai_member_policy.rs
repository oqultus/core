//! The AI-member GroupContext extension `0xF0B1`: its encoding, who may
//! change it, the transition rules every receiver enforces, Welcome delivery, and the listening-sender rule.

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use securecore_core::ai::{AiMemberState, AI_MEMBER_EXTENSION_TYPE};
use securecore_core::group::{self, ADMINS_EXTENSION_TYPE};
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
    fn ai(&self, g: &[u8]) -> Option<AiMemberState> {
        group::ai_member(&self.p, g).unwrap()
    }
}

/// A (admin) creates a group chat with B, C, D; all join.
fn setup() -> (Vec<M>, Vec<u8>) {
    let ms: Vec<M> = (0..4).map(|_| m()).collect();
    let invites: Vec<_> = ms[1..].iter().map(M::invite).collect();
    let created = group::create_group_chat(&ms[0].p, &ms[0].id, &invites).unwrap();
    for x in &ms[1..] {
        assert!(matches!(
            x.recv(&created.welcome, &[ms[0].key()]).unwrap(),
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

fn assert_refused_unchanged(x: &M, g: &[u8], bytes: &[u8]) {
    let before = state(x, g);
    let r = x.recv(bytes, &[]);
    assert!(
        matches!(r, Err(Error::Refused(_)) | Err(Error::Malformed)),
        "{r:?}"
    );
    assert_eq!(state(x, g), before, "refusal changed the stored group");
}

/// A reference set when the AI was turned on at version `at` (its first four bytes are that version).
fn rf(at: u32, b: u8) -> [u8; 32] {
    let mut r = [b; 32];
    r[..4].copy_from_slice(&at.to_be_bytes());
    r
}

/// The AI on at `version`, turned on at version 1 with reference byte `ai_ref`.
fn on(version: u32, ai_ref: u8) -> AiMemberState {
    on_at(1, version, ai_ref)
}

/// The AI on at `version`, turned on at version `at`.
fn on_at(at: u32, version: u32, ai_ref: u8) -> AiMemberState {
    AiMemberState {
        enabled: true,
        version,
        disclosure_version: 1,
        ai_ref: rf(at, ai_ref),
        gateway_key: [0x5A; 32],
        listen: false,
        listen_version: 0,
        listen_sender: None,
    }
}

/// The wire bytes of a state WITHOUT the well-formedness check (what a modified admin client could put on the wire).
fn raw_bytes(s: &AiMemberState) -> Vec<u8> {
    let mut out = vec![1, u8::from(s.enabled)];
    out.extend_from_slice(&s.version.to_be_bytes());
    out.extend_from_slice(&s.disclosure_version.to_be_bytes());
    out.extend_from_slice(&s.ai_ref);
    out.extend_from_slice(&s.gateway_key);
    out.push(u8::from(s.listen));
    out.extend_from_slice(&s.listen_version.to_be_bytes());
    match &s.listen_sender {
        Some(k) => {
            out.push(32);
            out.extend_from_slice(k);
        }
        None => out.push(0),
    }
    out
}

/// Admin A changes the AI state; everyone else applies it.
fn apply(ms: &[M], g: &[u8], s: &AiMemberState) {
    let op = group::set_ai_member(&ms[0].p, &ms[0].id, g, s).unwrap();
    group::confirm_commit(&ms[0].p, &ms[0].id, g).unwrap();
    for x in &ms[1..] {
        assert!(matches!(
            x.recv(&op.commit, &[]).unwrap(),
            Incoming::GroupChanged(_)
        ));
    }
}

fn required_caps() -> Extension {
    Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
        &[
            ExtensionType::Unknown(ADMINS_EXTENSION_TYPE),
            ExtensionType::Unknown(group::PARAMS_CAPABILITY),
            ExtensionType::Unknown(AI_MEMBER_EXTENSION_TYPE),
        ],
        &[],
        &[],
    ))
}

fn admins_ext(keys: &[Vec<u8>]) -> Extension {
    Extension::Unknown(
        ADMINS_EXTENSION_TYPE,
        UnknownExtension(group::encode_admins(keys).unwrap()),
    )
}

/// A raw GCE Commit by admin A carrying `ai` bytes (bypasses set_ai_member's own checks: what a modified admin
/// client could send).
fn raw_ai_commit(ms: &[M], g: &[u8], ai: Option<Vec<u8>>) -> Vec<u8> {
    let mut a = ms[0].raw(g);
    let mut exts = vec![required_caps(), admins_ext(&[ms[0].key()])];
    if let Some(bytes) = ai {
        exts.push(Extension::Unknown(
            AI_MEMBER_EXTENSION_TYPE,
            UnknownExtension(bytes),
        ));
    }
    let (commit, _, _) = a
        .update_group_context_extensions(
            &ms[0].p,
            Extensions::from_vec(exts).unwrap(),
            ms[0].id.key_pair(),
        )
        .unwrap();
    let bytes = commit.tls_serialize_detached().unwrap();
    // Only the bytes are needed; A keeps its group as it was.
    a.clear_pending_commit(ms[0].p.storage()).unwrap();
    bytes
}

fn listen(version: u32, ai_ref: u8, listen_version: u32, sender: Vec<u8>) -> AiMemberState {
    AiMemberState {
        listen: true,
        listen_version,
        listen_sender: Some(sender),
        ..on(version, ai_ref)
    }
}

fn changed(i: Incoming) -> group::GroupChange {
    match i {
        Incoming::GroupChanged(c) => c,
        other => panic!("expected GroupChanged, got {other:?}"),
    }
}

#[test]
fn encoding_is_canonical_and_well_formed() {
    let s = listen(4, 9, 3, vec![7; 32]);
    assert_eq!(AiMemberState::decode(&s.encode().unwrap()).unwrap(), s);
    assert_eq!(raw_bytes(&s), s.encode().unwrap());
    let off = AiMemberState {
        enabled: false,
        ai_ref: [0; 32],
        gateway_key: [0; 32],
        disclosure_version: 0,
        ..on(1, 0)
    };
    assert_eq!(AiMemberState::decode(&off.encode().unwrap()).unwrap(), off);

    let good = on(1, 5).encode().unwrap();
    let mut bad_format = good.clone();
    bad_format[0] = 2;
    let mut bad_flag = good.clone();
    bad_flag[1] = 2;
    let mut trailing = good.clone();
    trailing.push(0);
    for b in [
        bad_format,
        bad_flag,
        trailing,
        good[..good.len() - 1].to_vec(),
        vec![],
    ] {
        assert!(AiMemberState::decode(&b).is_err());
    }
    // Never encoded or decoded: listening without the AI on, listening without a sender, a zero reference or a zero
    // gateway key while on, the AI on with disclosure version 0, version 0.
    let bad = [
        AiMemberState {
            enabled: false,
            ..listen(1, 1, 1, vec![1; 32])
        },
        AiMemberState {
            listen: true,
            ..on(1, 1)
        },
        AiMemberState {
            ai_ref: [0; 32],
            ..on(1, 1)
        },
        AiMemberState {
            gateway_key: [0; 32],
            ..on(1, 1)
        },
        AiMemberState {
            disclosure_version: 0,
            ..on(1, 1)
        },
        on(0, 1),
    ];
    for b in bad {
        assert!(b.encode().is_err(), "{b:?}");
        assert!(AiMemberState::decode(&raw_bytes(&b)).is_err(), "{b:?}");
    }
}

#[test]
fn an_admin_turns_the_ai_on_and_every_member_sees_the_same_state_and_a_change_notice() {
    let (ms, g) = setup();
    assert_eq!(ms[1].ai(&g), None);
    let op = group::set_ai_member(&ms[0].p, &ms[0].id, &g, &on(1, 0x11)).unwrap();
    let own = group::confirm_commit(&ms[0].p, &ms[0].id, &g).unwrap();
    assert!(own.ai_changed && !own.ai_listening);
    for x in &ms[1..] {
        let c = changed(x.recv(&op.commit, &[]).unwrap());
        assert!(c.ai_changed, "every member is told of the AI change");
        assert_eq!(c.ai, Some(on(1, 0x11)));
        assert!(!c.ai_listening);
    }
    for x in &ms {
        assert_eq!(x.ai(&g), Some(on(1, 0x11)));
    }
    // A Commit that does not touch the AI reports no change.
    let op = group::self_update(&ms[0].p, &ms[0].id, &g).unwrap();
    group::confirm_commit(&ms[0].p, &ms[0].id, &g).unwrap();
    let c = changed(ms[2].recv(&op.commit, &[]).unwrap());
    assert!(!c.ai_changed);
}

#[test]
fn a_member_who_joins_later_receives_the_ai_state_in_the_welcome() {
    let (ms, g) = setup();
    apply(&ms, &g, &on(1, 0x22));
    apply(&ms, &g, &listen(2, 0x22, 1, ms[1].key()));
    let e = m();
    let op = group::add_members(&ms[0].p, &ms[0].id, &g, &[e.invite()]).unwrap();
    group::confirm_commit(&ms[0].p, &ms[0].id, &g).unwrap();
    match e.recv(&op.welcome.unwrap(), &[ms[0].key()]).unwrap() {
        Incoming::Joined {
            ai, ai_listening, ..
        } => {
            assert_eq!(ai, Some(listen(2, 0x22, 1, ms[1].key())));
            assert!(
                ai_listening,
                "the joiner is told listening is on before anything else"
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(e.ai(&g), Some(listen(2, 0x22, 1, ms[1].key())));
}

#[test]
fn a_non_admin_cannot_change_the_ai_state() {
    let (ms, g) = setup();
    let r = group::set_ai_member(&ms[1].p, &ms[1].id, &g, &on(1, 0x33));
    assert!(matches!(r, Err(Error::Refused(_))), "{r:?}");
    // A raw GCE from B (a modified client) is refused by everyone else.
    let mut b = ms[1].raw(&g);
    let exts = Extensions::from_vec(vec![
        required_caps(),
        admins_ext(&[ms[0].key()]),
        Extension::Unknown(
            AI_MEMBER_EXTENSION_TYPE,
            UnknownExtension(on(1, 0x33).encode().unwrap()),
        ),
    ])
    .unwrap();
    let (commit, _, _) = b
        .update_group_context_extensions(&ms[1].p, exts, ms[1].id.key_pair())
        .unwrap();
    assert_refused_unchanged(&ms[2], &g, &commit.tls_serialize_detached().unwrap());
}

#[test]
fn receivers_enforce_the_transition_rules() {
    let (ms, g) = setup();
    apply(&ms, &g, &on(1, 0x44));
    let raw = |s: &AiMemberState| raw_ai_commit(&ms, &g, Some(raw_bytes(s)));

    // Removing the extension, malformed bytes: refused.
    assert_refused_unchanged(&ms[1], &g, &raw_ai_commit(&ms, &g, None));
    assert_refused_unchanged(&ms[1], &g, &raw_ai_commit(&ms, &g, Some(vec![1, 2, 3])));
    // The version must step by exactly one: same, +2 and u32::MAX are refused(no lock-in).
    for v in [1, 3, u32::MAX] {
        let s = AiMemberState {
            disclosure_version: 2,
            ..on(v, 0x44)
        };
        assert_refused_unchanged(&ms[1], &g, &raw(&s));
    }
    // disclosure_version: never down, never more than +1.
    for d in [0, 3, u32::MAX] {
        let s = AiMemberState {
            disclosure_version: d,
            ..on(2, 0x44)
        };
        assert_refused_unchanged(&ms[1], &g, &raw(&s));
    }
    // The reference never changes while the AI stays on.
    assert_refused_unchanged(&ms[1], &g, &raw(&on(2, 0x45)));
    // The gateway key may change (admin), version stepped.
    apply(
        &ms,
        &g,
        &AiMemberState {
            gateway_key: [0x6B; 32],
            ..on(2, 0x44)
        },
    );

    // Off keeps the reference; then on again with the same reference is refused, with a new one accepted.
    let off = AiMemberState {
        enabled: false,
        gateway_key: [0x6B; 32],
        ..on(3, 0x44)
    };
    assert_refused_unchanged(
        &ms[1],
        &g,
        &raw(&AiMemberState {
            ai_ref: [0x47; 32],
            ..off.clone()
        }),
    );
    apply(&ms, &g, &off);
    assert_refused_unchanged(
        &ms[1],
        &g,
        &raw(&AiMemberState {
            gateway_key: [0x6B; 32],
            ..on(4, 0x44)
        }),
    );
    apply(
        &ms,
        &g,
        &AiMemberState {
            gateway_key: [0x6B; 32],
            ..on_at(4, 4, 0x55)
        },
    );
    // An OLDER reference never comes back. Off at 5, then on at 6 with the version-1 reference (or any
    // reference not bound to version 6): refused.
    apply(
        &ms,
        &g,
        &AiMemberState {
            enabled: false,
            gateway_key: [0x6B; 32],
            ..on_at(4, 5, 0x55)
        },
    );
    for r in [rf(1, 0x44), rf(4, 0x55), rf(5, 0x99), [0x12; 32]] {
        assert_refused_unchanged(
            &ms[1],
            &g,
            &raw(&AiMemberState {
                ai_ref: r,
                gateway_key: [0x6B; 32],
                ..on(6, 0)
            }),
        );
    }
    apply(
        &ms,
        &g,
        &AiMemberState {
            gateway_key: [0x6B; 32],
            ..on_at(6, 6, 0x44)
        },
    );
}

#[test]
fn listening_versions_cannot_be_exhausted_or_reused() {
    let (ms, g) = setup();
    apply(&ms, &g, &on(1, 0x66));
    let raw = |s: &AiMemberState| raw_ai_commit(&ms, &g, Some(raw_bytes(s)));
    // Listening on must step listen_version by exactly one: 0 (same), 2 and MAX are refused.
    for lv in [0, 2, u32::MAX] {
        assert_refused_unchanged(&ms[1], &g, &raw(&listen(2, 0x66, lv, ms[1].key())));
    }
    apply(&ms, &g, &listen(2, 0x66, 1, ms[1].key()));
    // Changing the sender while on keeps listen_version.
    assert_refused_unchanged(&ms[1], &g, &raw(&listen(3, 0x66, 2, ms[2].key())));
    apply(&ms, &g, &listen(3, 0x66, 1, ms[2].key()));
    // Off (listen_version stays), then on again needs 2 (never reused).
    let quiet = AiMemberState {
        listen_version: 1,
        ..on(4, 0x66)
    };
    apply(&ms, &g, &quiet);
    assert!(
        group::set_ai_member(&ms[0].p, &ms[0].id, &g, &listen(5, 0x66, 1, ms[1].key())).is_err()
    );
    apply(&ms, &g, &listen(5, 0x66, 2, ms[1].key()));
}

#[test]
fn a_named_listening_sender_must_be_a_member() {
    let (ms, g) = setup();
    apply(&ms, &g, &on(1, 0x67));
    assert_refused_unchanged(
        &ms[1],
        &g,
        &raw_ai_commit(
            &ms,
            &g,
            Some(raw_bytes(&listen(2, 0x67, 1, vec![0xEE; 32]))),
        ),
    );
    assert!(
        group::set_ai_member(&ms[0].p, &ms[0].id, &g, &listen(2, 0x67, 1, vec![0xEE; 32])).is_err()
    );
}

/// The listening sender leaves. Its leave, and every later Commit (admin adds, members'
/// rotations), must still go through; listening is suspended on every member alike.
#[test]
fn the_listening_sender_can_leave_and_listening_is_suspended() {
    let (ms, g) = setup();
    apply(&ms, &g, &on(1, 0x70));
    apply(&ms, &g, &listen(2, 0x70, 1, ms[1].key()));
    for x in &ms {
        assert!(group::ai_member(&x.p, &g).unwrap().is_some());
    }
    // B (the sender) asks to leave; everyone stores the request; C commits the pending leaves.
    let proposal = group::leave(&ms[1].p, &ms[1].id, &g).unwrap();
    for x in [&ms[0], &ms[2], &ms[3]] {
        assert!(matches!(
            x.recv(&proposal, &[]).unwrap(),
            Incoming::LeaveRequested { .. }
        ));
    }
    let op = group::commit_leaves(&ms[0].p, &ms[0].id, &g).unwrap();
    let own = group::confirm_commit(&ms[0].p, &ms[0].id, &g).unwrap();
    assert!(own.removed.contains(&ms[1].key()));
    assert!(
        !own.ai_listening,
        "listening is suspended once its sender is gone"
    );
    for x in [&ms[1], &ms[2], &ms[3]] {
        let c = changed(x.recv(&op.commit, &[]).unwrap());
        assert!(c.removed.contains(&ms[1].key()));
        assert!(!c.ai_listening);
        assert!(!c.ai_changed, "the stored AI state itself is unchanged");
    }
    // The group is not wedged: the admin rotates and adds, every member accepts.
    let op = group::self_update(&ms[0].p, &ms[0].id, &g).unwrap();
    group::confirm_commit(&ms[0].p, &ms[0].id, &g).unwrap();
    for x in [&ms[2], &ms[3]] {
        assert!(!changed(x.recv(&op.commit, &[]).unwrap()).ai_listening);
    }
    let e = m();
    let op = group::add_members(&ms[0].p, &ms[0].id, &g, &[e.invite()]).unwrap();
    group::confirm_commit(&ms[0].p, &ms[0].id, &g).unwrap();
    for x in [&ms[2], &ms[3]] {
        changed(x.recv(&op.commit, &[]).unwrap());
    }
    match e.recv(&op.welcome.unwrap(), &[ms[0].key()]).unwrap() {
        Incoming::Joined {
            ai, ai_listening, ..
        } => {
            assert!(ai.unwrap().listen);
            assert!(
                !ai_listening,
                "a joiner sees listening as suspended, not in force"
            );
        }
        other => panic!("{other:?}"),
    }
    // An admin names a new sender (a member): listening is in force again, and everyone is told.
    let op =
        group::set_ai_member(&ms[0].p, &ms[0].id, &g, &listen(3, 0x70, 1, ms[2].key())).unwrap();
    group::confirm_commit(&ms[0].p, &ms[0].id, &g).unwrap();
    for x in [&ms[2], &ms[3], &e] {
        let c = changed(x.recv(&op.commit, &[]).unwrap());
        assert!(c.ai_changed && c.ai_listening);
    }
}

/// An admin removes the listening sender: accepted (listening suspended); re-adding the same device
/// silently would resume listening, so it is refused unless the same Commit changes the AI state.
#[test]
fn removing_the_listening_sender_suspends_and_re_adding_it_needs_an_ai_change() {
    let (ms, g) = setup();
    apply(&ms, &g, &on(1, 0x71));
    apply(&ms, &g, &listen(2, 0x71, 1, ms[1].key()));
    let op = group::remove_members(&ms[0].p, &ms[0].id, &g, &[ms[1].key()]).unwrap();
    group::confirm_commit(&ms[0].p, &ms[0].id, &g).unwrap();
    for x in [&ms[2], &ms[3]] {
        assert!(!changed(x.recv(&op.commit, &[]).unwrap()).ai_listening);
    }
    // B comes back with a fresh KeyPackage under the same identity key: refused while it is still the named sender.
    let r = group::add_members(&ms[0].p, &ms[0].id, &g, &[ms[1].invite()]);
    assert!(matches!(r, Err(Error::Refused(_))), "{r:?}");
    group::discard_commit(&ms[0].p, &g).ok();
    // After an AI change (listening off), B may be re-added.
    apply_to(
        &ms,
        &g,
        &[2, 3],
        &AiMemberState {
            listen_version: 1,
            ..on(3, 0x71)
        },
    );
    let op = group::add_members(&ms[0].p, &ms[0].id, &g, &[ms[1].invite()]).unwrap();
    group::confirm_commit(&ms[0].p, &ms[0].id, &g).unwrap();
    for x in [&ms[2], &ms[3]] {
        changed(x.recv(&op.commit, &[]).unwrap());
    }
}

/// Admin A changes the AI state; only the members at `idx` apply it (others are gone).
fn apply_to(ms: &[M], g: &[u8], idx: &[usize], s: &AiMemberState) {
    let op = group::set_ai_member(&ms[0].p, &ms[0].id, g, s).unwrap();
    group::confirm_commit(&ms[0].p, &ms[0].id, g).unwrap();
    for &i in idx {
        changed(ms[i].recv(&op.commit, &[]).unwrap());
    }
}

/// A Welcome whose AI state does not decode is refused before the group is stored (a modified admin
/// client merged it locally; honest members never accept such a Commit).
#[test]
fn a_welcome_with_a_malformed_ai_state_is_refused() {
    let (ms, g) = setup();
    let mut a = ms[0].raw(&g);
    let exts = Extensions::from_vec(vec![
        required_caps(),
        admins_ext(&[ms[0].key()]),
        Extension::Unknown(AI_MEMBER_EXTENSION_TYPE, UnknownExtension(vec![1, 2, 3])),
    ])
    .unwrap();
    a.update_group_context_extensions(&ms[0].p, exts, ms[0].id.key_pair())
        .unwrap();
    a.merge_pending_commit(&ms[0].p).unwrap();
    let e = m();
    let kp = validated_kp(&ms[0], &e);
    let (_, welcome, _) = a.add_members(&ms[0].p, ms[0].id.key_pair(), &[kp]).unwrap();
    let r = e.recv(&welcome.tls_serialize_detached().unwrap(), &[ms[0].key()]);
    assert!(matches!(r, Err(Error::Malformed)), "{r:?}");
    assert!(group::ai_member(&e.p, &g).is_err(), "nothing was stored");
}

/// A KeyPackage from a 0.3.2 build (it has `0xF0A3`, not `0xF0A4`/`0xF0B1`) is refused with
/// DIFFERENT_PROFILE at add time and at a 1:1 start; so is a leaf that carries the current code but not the AI
/// capability.
#[test]
fn key_packages_from_0_3_2_or_without_the_ai_capability_are_refused() {
    let (ms, g) = setup();
    let cases: [&[ExtensionType]; 2] = [
        &[
            ExtensionType::LastResort,
            ExtensionType::Unknown(ADMINS_EXTENSION_TYPE),
            ExtensionType::Unknown(group::PARAMS_0_3_2_CAPABILITY),
        ],
        &[
            ExtensionType::LastResort,
            ExtensionType::Unknown(ADMINS_EXTENSION_TYPE),
            ExtensionType::Unknown(group::PARAMS_CAPABILITY),
        ],
    ];
    for (i, exts) in cases.iter().enumerate() {
        let old = m();
        let caps = Capabilities::new(
            None,
            Some(&[securecore_core::CIPHERSUITE]),
            Some(exts),
            None,
            Some(&[CredentialType::Basic]),
        );
        let kp = KeyPackage::builder()
            .key_package_lifetime(securecore_core::profile::key_package_lifetime())
            .leaf_node_capabilities(caps)
            .build(
                securecore_core::CIPHERSUITE,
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
        let r = group::add_members(&ms[0].p, &ms[0].id, &g, &[(bytes.clone(), old.key())]);
        assert!(matches!(r, Err(Error::Refused(_))), "case {i}: {r:?}");
        if i == 0 {
            assert!(
                matches!(&r, Err(Error::Refused(m)) if m.contains("different SecureCore profile")),
                "{r:?}"
            );
            let start =
                securecore_core::create_group_with_peer(&ms[0].p, &ms[0].id, &bytes, &old.key());
            assert!(
                matches!(start, Err(Error::Refused(m)) if m.contains("different SecureCore profile")),
                "{start:?}"
            );
        }
        group::discard_commit(&ms[0].p, &g).ok();
    }
}

/// `x`'s KeyPackage, validated by `by` (for raw OpenMLS Commits a modified client builds).
fn validated_kp(by: &M, x: &M) -> KeyPackage {
    match MlsMessageIn::tls_deserialize_exact(x.invite().0)
        .unwrap()
        .extract()
    {
        MlsMessageBodyIn::KeyPackage(k) => {
            k.validate(by.p.crypto(), ProtocolVersion::Mls10).unwrap()
        }
        _ => unreachable!(),
    }
}

/// A Welcome whose AI state no honest history could produce (versions pushed to `u32::MAX`, or a
/// version above the epoch) is refused: it could never be changed again, so listening would be locked on.
#[test]
fn a_welcome_with_an_unreachable_ai_state_is_refused() {
    let cases: [fn(Vec<u8>) -> AiMemberState; 3] = [
        |k| AiMemberState {
            version: u32::MAX,
            listen_version: u32::MAX,
            disclosure_version: u32::MAX,
            ..listen(1, 0x66, 1, k)
        },
        // Version 9 at epoch 2: more changes than Commits.
        |_| on_at(9, 9, 0x66),
        // listen_version above version.
        |k| AiMemberState {
            listen_version: 3,
            ..listen(2, 0x66, 1, k)
        },
    ];
    for case in cases {
        let (ms, g) = setup();
        let st = case(ms[0].key());
        let mut a = ms[0].raw(&g);
        let exts = Extensions::from_vec(vec![
            required_caps(),
            admins_ext(&[ms[0].key()]),
            Extension::Unknown(AI_MEMBER_EXTENSION_TYPE, UnknownExtension(raw_bytes(&st))),
        ])
        .unwrap();
        a.update_group_context_extensions(&ms[0].p, exts, ms[0].id.key_pair())
            .unwrap();
        a.merge_pending_commit(&ms[0].p).unwrap();
        let e = m();
        let kp = validated_kp(&ms[0], &e);
        let (_, welcome, _) = a.add_members(&ms[0].p, ms[0].id.key_pair(), &[kp]).unwrap();
        let r = e.recv(&welcome.tls_serialize_detached().unwrap(), &[ms[0].key()]);
        assert!(matches!(r, Err(Error::Refused(_))), "{st:?}: {r:?}");
        assert!(group::ai_member(&e.p, &g).is_err(), "nothing was stored");
    }
}

/// A modified admin re-adds the suspended listening sender together with an AI change that alters
/// nothing material (version only). Refused: listening may only resume under a new listen_version or another sender.
#[test]
fn a_trivial_ai_change_cannot_carry_the_suspended_sender_back() {
    let (ms, g) = setup();
    apply(&ms, &g, &on(1, 0x71));
    let l = listen(2, 0x71, 1, ms[1].key());
    apply(&ms, &g, &l);
    let op = group::remove_members(&ms[0].p, &ms[0].id, &g, &[ms[1].key()]).unwrap();
    group::confirm_commit(&ms[0].p, &ms[0].id, &g).unwrap();
    for x in [&ms[2], &ms[3]] {
        x.recv(&op.commit, &[]).unwrap();
    }
    let mut a = ms[0].raw(&g);
    let bump = AiMemberState {
        version: 3,
        ..l.clone()
    };
    let exts = Extensions::from_vec(vec![
        required_caps(),
        admins_ext(&[ms[0].key()]),
        Extension::Unknown(
            AI_MEMBER_EXTENSION_TYPE,
            UnknownExtension(bump.encode().unwrap()),
        ),
    ])
    .unwrap();
    let kp = validated_kp(&ms[0], &ms[1]);
    let bundle = a
        .commit_builder()
        .propose_group_context_extensions(exts)
        .unwrap()
        .propose_adds([kp])
        .load_psks(ms[0].p.storage())
        .unwrap()
        .build(
            ms[0].p.rand(),
            ms[0].p.crypto(),
            ms[0].id.key_pair(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&ms[0].p)
        .unwrap();
    let bytes = bundle.into_commit().tls_serialize_detached().unwrap();
    assert_refused_unchanged(&ms[2], &g, &bytes);
}
