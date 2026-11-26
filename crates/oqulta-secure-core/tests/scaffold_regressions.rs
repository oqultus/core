//! Negative regressions from an adversarial review of the scaffold. The
//! original probes passed *when the exposure existed*;
//! these are the same probes inverted, so they pass only while the findings
//! stay fixed. Markers are public synthetic strings.

use oqulta_secure_core::core::{
    Command, CommandKind, Core, Outcome, MAX_COMMAND_LEN, MAX_OUTCOME_LEN,
};
use oqulta_secure_core::primitives::keys::KeyWrap;
use oqulta_secure_core::store::{
    Commit, CommitOutcome, Event, Outbound, Record, RequestId, Revision, SealedState, SessionId,
    SessionStore,
};
use oqulta_secure_core::{Error, Result};
use zeroize::Zeroizing;

const MARKER: &[u8] = b"PUBLIC-TEST-MARKER";

// ------------------------------------------------------------------ R1

#[test]
fn r1_command_debug_does_not_contain_payload() {
    let command = Command {
        kind: CommandKind::SessionEncrypt,
        payload: MARKER,
    };
    let rendered = format!("{command:?}");
    assert!(!rendered.contains(&format!("{MARKER:?}")), "{rendered}");
    assert!(!rendered.contains("PUBLIC"), "{rendered}");
    assert!(rendered.contains("REDACTED"), "{rendered}");
}

#[test]
fn r1_outcome_debug_does_not_contain_payload() {
    let outcome = Outcome::Ok(MARKER.to_vec());
    let rendered = format!("{outcome:?}");
    assert!(!rendered.contains(&format!("{MARKER:?}")), "{rendered}");
    assert!(!rendered.contains("PUBLIC"), "{rendered}");
}

#[test]
fn r1_record_debug_does_not_contain_state_and_state_is_sealed_type() {
    let record = Record {
        state: SealedState::new(b"PUBLIC-TEST-STATE".to_vec()),
        revision: 1,
    };
    let rendered = format!("{record:?}");
    assert!(!rendered.contains("PUBLIC-TEST-STATE"), "{rendered}");
    assert!(rendered.contains("REDACTED"), "{rendered}");
}

#[test]
fn r1_commit_debug_does_not_contain_state_or_ciphertext() {
    let commit = Commit {
        state: b"PUBLIC-TEST-STATE",
        request: RequestId::new([1; 16]),
        operation: 0x21,
        args: oqulta_secure_core::store::ArgsDigest::new([2; 32]),
        result: b"PUBLIC-TEST-RESULT",
        outbound: Some(b"PUBLIC-TEST-CIPHERTEXT"),
        events: Some(b"PUBLIC-TEST-EVENT"),
    };
    let rendered = format!("{commit:?}");
    for m in [
        "PUBLIC-TEST-STATE",
        "PUBLIC-TEST-CIPHERTEXT",
        "PUBLIC-TEST-EVENT",
    ] {
        assert!(!rendered.contains(m), "{rendered}");
    }
}

// ------------------------------------------------------------------ R2

fn command_of_total_len(total: usize) -> Vec<u8> {
    let mut v = vec![0x01, 0x21];
    v.resize(total, 0x41);
    v
}

fn outcome_of_total_len(total: usize) -> Vec<u8> {
    let mut v = vec![0x01, 0x00];
    v.resize(total, 0x41);
    v
}

#[test]
fn r2_decoders_refuse_payload_larger_than_contract_cap() {
    // The reviewer's original probe, inverted.
    let mut command = vec![1, 0x21];
    command.extend(vec![0x41; 1_048_577]);
    assert_eq!(Command::decode(&command).unwrap_err(), Error::LimitExceeded);
    let mut outcome = vec![1, 0];
    outcome.extend(vec![0x41; 1_048_577]);
    assert_eq!(Outcome::decode(&outcome).unwrap_err(), Error::LimitExceeded);
}

#[test]
fn r2_command_decode_boundary_cap_minus_one_cap_cap_plus_one() {
    assert_eq!(MAX_COMMAND_LEN, 1 << 20);
    for total in [MAX_COMMAND_LEN - 1, MAX_COMMAND_LEN] {
        let bytes = command_of_total_len(total);
        let c = Command::decode(&bytes).unwrap_or_else(|e| panic!("len {total}: {e}"));
        assert_eq!(c.payload.len(), total - 2);
    }
    let bytes = command_of_total_len(MAX_COMMAND_LEN + 1);
    assert_eq!(Command::decode(&bytes).unwrap_err(), Error::LimitExceeded);
}

#[test]
fn r2_command_encode_boundary() {
    let payload = vec![0u8; MAX_COMMAND_LEN - 2];
    assert!(Command {
        kind: CommandKind::SessionEncrypt,
        payload: &payload
    }
    .encode()
    .is_ok());
    let payload = vec![0u8; MAX_COMMAND_LEN - 1];
    assert_eq!(
        Command {
            kind: CommandKind::SessionEncrypt,
            payload: &payload
        }
        .encode()
        .unwrap_err(),
        Error::LimitExceeded
    );
}

#[test]
fn r2_outcome_decode_boundary_cap_minus_one_cap_cap_plus_one() {
    assert_eq!(MAX_OUTCOME_LEN, 1 << 20);
    for total in [MAX_OUTCOME_LEN - 1, MAX_OUTCOME_LEN] {
        let bytes = outcome_of_total_len(total);
        match Outcome::decode(&bytes).unwrap_or_else(|e| panic!("len {total}: {e}")) {
            Outcome::Ok(p) => assert_eq!(p.len(), total - 2),
            Outcome::Err(_) => panic!("len {total}: expected Ok"),
        }
    }
    let bytes = outcome_of_total_len(MAX_OUTCOME_LEN + 1);
    assert_eq!(Outcome::decode(&bytes).unwrap_err(), Error::LimitExceeded);
}

#[test]
fn r2_outcome_encode_boundary_and_error_always_encodes() {
    assert!(Outcome::Ok(vec![0u8; MAX_OUTCOME_LEN - 2]).encode().is_ok());
    assert_eq!(
        Outcome::Ok(vec![0u8; MAX_OUTCOME_LEN - 1])
            .encode()
            .unwrap_err(),
        Error::LimitExceeded
    );
    for code in 0..=255u8 {
        assert_eq!(Outcome::Err(code).encode().unwrap().len(), 3);
    }
}

// Platform fakes that panic if the façade ever reaches them with an
// oversized or malformed command: the limit must be enforced before dispatch.
struct Untouchable;
impl SessionStore for Untouchable {
    fn load(&self, _: &SessionId) -> Result<Option<Record>> {
        panic!("store reached")
    }
    fn commit(
        &mut self,
        _: &SessionId,
        _: Option<Revision>,
        _: Commit<'_>,
    ) -> Result<CommitOutcome> {
        panic!("store reached")
    }
    fn pending_outbound(&self, _: &SessionId) -> Result<Vec<Outbound>> {
        panic!("store reached")
    }
    fn ack_outbound(&mut self, _: &SessionId, _: RequestId) -> Result<()> {
        panic!("store reached")
    }
    fn pending_events(&self, _: &SessionId) -> Result<Vec<Event>> {
        panic!("store reached")
    }
    fn ack_events(&mut self, _: &SessionId, _: u64) -> Result<()> {
        panic!("store reached")
    }
    fn delete(&mut self, _: &SessionId, _: Revision) -> Result<()> {
        panic!("store reached")
    }
}
impl KeyWrap for Untouchable {
    fn wrap(&self, _: &[u8]) -> Result<Vec<u8>> {
        panic!("wrapper reached")
    }
    fn unwrap(&self, _: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        panic!("wrapper reached")
    }
}

#[test]
fn r2_core_execute_boundary_through_every_route() {
    let mut facade = Core::new(Untouchable, Untouchable);
    for kind in CommandKind::all() {
        for total in [MAX_COMMAND_LEN - 1, MAX_COMMAND_LEN, MAX_COMMAND_LEN + 1] {
            let mut bytes = vec![0x01, kind.to_byte()];
            bytes.resize(total, 0x41);
            let out = Outcome::decode(&facade.execute(&bytes)).unwrap();
            let expected = if total > MAX_COMMAND_LEN {
                Error::LimitExceeded.code()
            } else if kind == CommandKind::Capabilities {
                // Implemented, but refuses any payload: cap-1 and cap carry one.
                Error::InvalidInput.code()
            } else {
                Error::UnsupportedCapability.code()
            };
            assert_eq!(out, Outcome::Err(expected), "{kind:?} len {total}");
        }
    }
}
