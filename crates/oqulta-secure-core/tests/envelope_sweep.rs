//! Exhaustive and randomised negative tests for the wire-facing decoders.
//!
//! These are the surfaces a hostile relay or a buggy binding can reach:
//! `EnvelopeHeader::decode`, `Command::decode`, `Outcome::decode`, and
//! `Core::execute`. Every byte value of every discriminator is swept so
//! the accepted set is exactly the documented set, and random payloads
//! must round-trip or be refused, never panic.

use oqulta_secure_core::core::{Command, CommandKind, Outcome, ENVELOPE_VERSION};
use oqulta_secure_core::primitives::keys::KeyWrap;
use oqulta_secure_core::primitives::rng::{OsRng, RngCore};
use oqulta_secure_core::store::{
    Commit, CommitOutcome, Event, Outbound, Record, RequestId, Revision, SessionId, SessionStore,
};
use oqulta_secure_core::wire::{EnvelopeHeader, ProtocolVersion, SuiteId};
use oqulta_secure_core::{Error, Result};
use zeroize::Zeroizing;

#[test]
fn protocol_version_accepts_exactly_one_byte_value() {
    let accepted: Vec<u8> = (0..=255u8)
        .filter(|b| ProtocolVersion::from_byte(*b).is_ok())
        .collect();
    assert_eq!(accepted, vec![ProtocolVersion::CURRENT.to_byte()]);
    assert_eq!(ProtocolVersion::CURRENT.to_byte(), 0xE0);
}

#[test]
fn envelope_header_sweep_version_and_suite() {
    for v in 0..=255u8 {
        for s in [0u16, 1, 2, 0x7FFF, 0xFFFF] {
            let [hi, lo] = s.to_be_bytes();
            let bytes = [v, hi, lo, 0xEE];
            let r = EnvelopeHeader::decode(&bytes);
            if v == ProtocolVersion::CURRENT.to_byte() {
                let (h, rest) = r.unwrap();
                assert_eq!(h.version, ProtocolVersion::CURRENT);
                assert_eq!(h.suite, SuiteId::new(s));
                assert_eq!(rest, &[0xEE]);
                assert_eq!(h.encode(), [v, hi, lo]);
            } else {
                assert_eq!(r.unwrap_err(), Error::UnsupportedProtocolVersion(v));
            }
        }
    }
}

#[test]
fn envelope_header_every_short_prefix_is_malformed() {
    let full = [ProtocolVersion::CURRENT.to_byte(), 0x00, 0x01];
    for n in 0..full.len() {
        assert_eq!(
            EnvelopeHeader::decode(&full[..n]).unwrap_err(),
            Error::Malformed,
            "len {n}"
        );
    }
}

#[test]
fn command_kind_sweep_matches_documented_set() {
    let accepted: Vec<u8> = (0..=255u8)
        .filter(|b| CommandKind::from_byte(*b).is_ok())
        .collect();
    let documented: Vec<u8> = CommandKind::all().iter().map(|k| k.to_byte()).collect();
    assert_eq!(accepted, documented);
    assert_eq!(
        documented,
        vec![0x01, 0x10, 0x11, 0x20, 0x21, 0x22, 0x30, 0x31, 0x32, 0x40]
    );
}

#[test]
fn command_version_sweep() {
    for v in 0..=255u8 {
        let bytes = [v, 0x10];
        let r = Command::decode(&bytes);
        if v == ENVELOPE_VERSION {
            assert_eq!(r.unwrap().kind, CommandKind::IdentityCreate);
        } else {
            assert_eq!(r.unwrap_err(), Error::UnsupportedProtocolVersion(v));
        }
    }
}

#[test]
fn outcome_status_sweep() {
    for status in 0..=255u8 {
        let r = Outcome::decode(&[ENVELOPE_VERSION, status, 0x07]);
        match status {
            0x00 => assert_eq!(r.unwrap(), Outcome::Ok(vec![0x07])),
            0xFF => assert_eq!(r.unwrap(), Outcome::Err(0x07)),
            _ => assert_eq!(r.unwrap_err(), Error::Malformed, "status {status:#04x}"),
        }
    }
}

#[test]
fn command_random_payloads_round_trip() {
    let mut rng = OsRng;
    for _ in 0..256 {
        let len = (rng.next_u32() % 300) as usize;
        let mut payload = vec![0u8; len];
        rng.fill_bytes(&mut payload);
        for kind in CommandKind::all() {
            let cmd = Command {
                kind,
                payload: &payload,
            };
            let enc = cmd.encode().unwrap();
            assert_eq!(enc.len(), 2 + len);
            assert_eq!(Command::decode(&enc).unwrap(), cmd);
        }
    }
}

#[test]
fn outcome_random_payloads_round_trip() {
    let mut rng = OsRng;
    for _ in 0..256 {
        let len = (rng.next_u32() % 300) as usize;
        let mut payload = vec![0u8; len];
        rng.fill_bytes(&mut payload);
        let ok = Outcome::Ok(payload);
        assert_eq!(Outcome::decode(&ok.encode().unwrap()).unwrap(), ok);
    }
    for code in 0..=255u8 {
        let err = Outcome::Err(code);
        assert_eq!(Outcome::decode(&err.encode().unwrap()).unwrap(), err);
    }
}

// ----------------------------------------------------------------- Core

/// Minimal fakes so `Core` can be driven from an integration test. The
/// store refuses everything and the wrapper refuses everything: this test
/// proves the façade never reaches them for an unratified capability.
struct RefusingStore;
impl SessionStore for RefusingStore {
    fn load(&self, _: &SessionId) -> Result<Option<Record>> {
        panic!("store must not be touched by an unsupported capability")
    }
    fn commit(
        &mut self,
        _: &SessionId,
        _: Option<Revision>,
        _: Commit<'_>,
    ) -> Result<CommitOutcome> {
        panic!("store must not be touched by an unsupported capability")
    }
    fn pending_outbound(&self, _: &SessionId) -> Result<Vec<Outbound>> {
        panic!("store must not be touched by an unsupported capability")
    }
    fn ack_outbound(&mut self, _: &SessionId, _: RequestId) -> Result<()> {
        panic!("store must not be touched by an unsupported capability")
    }
    fn pending_events(&self, _: &SessionId) -> Result<Vec<Event>> {
        panic!("store must not be touched by an unsupported capability")
    }
    fn ack_events(&mut self, _: &SessionId, _: u64) -> Result<()> {
        panic!("store must not be touched by an unsupported capability")
    }
    fn delete(&mut self, _: &SessionId, _: Revision) -> Result<()> {
        panic!("store must not be touched by an unsupported capability")
    }
}
struct RefusingWrap;
impl KeyWrap for RefusingWrap {
    fn wrap(&self, _: &[u8]) -> Result<Vec<u8>> {
        panic!("wrapper must not be touched by an unsupported capability")
    }
    fn unwrap(&self, _: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        panic!("wrapper must not be touched by an unsupported capability")
    }
}

#[test]
fn core_execute_never_panics_on_random_input_and_never_touches_platform() {
    let mut facade = oqulta_secure_core::core::Core::new(RefusingStore, RefusingWrap);
    let mut rng = OsRng;
    for _ in 0..2048 {
        let len = (rng.next_u32() % 64) as usize;
        let mut input = vec![0u8; len];
        rng.fill_bytes(&mut input);
        let out = facade.execute(&input);
        let decoded = Outcome::decode(&out).expect("core must always emit a decodable outcome");
        match decoded {
            Outcome::Ok(p) => {
                // Only the Capabilities query answers Ok, and only with an empty payload.
                assert_eq!(
                    &input[..],
                    &[0x01, 0x01],
                    "Ok for non-Capabilities input: {input:02x?}"
                );
                assert_eq!(p.len(), 8);
            }
            Outcome::Err(code) => assert!(
                [
                    Error::Malformed.code(),
                    Error::InvalidInput.code(),
                    Error::UnsupportedCapability.code(),
                    Error::UnsupportedProtocolVersion(0).code(),
                ]
                .contains(&code),
                "unexpected code {code} for {input:02x?}"
            ),
        }
    }
}

#[test]
fn core_execute_two_byte_sweep_is_total() {
    // Every (version, kind) pair yields exactly one documented outcome.
    let mut facade = oqulta_secure_core::core::Core::new(RefusingStore, RefusingWrap);
    for v in 0..=255u8 {
        for k in 0..=255u8 {
            let out = Outcome::decode(&facade.execute(&[v, k])).unwrap();
            if v == ENVELOPE_VERSION && k == CommandKind::Capabilities.to_byte() {
                assert!(
                    matches!(out, Outcome::Ok(ref p) if p.len() == 8),
                    "capabilities"
                );
                continue;
            }
            let expected = if v != ENVELOPE_VERSION {
                Error::UnsupportedProtocolVersion(v).code()
            } else if CommandKind::from_byte(k).is_err() {
                Error::InvalidInput.code()
            } else {
                Error::UnsupportedCapability.code()
            };
            assert_eq!(out, Outcome::Err(expected), "v={v:#04x} k={k:#04x}");
        }
    }
}
