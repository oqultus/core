//! Replayable command/outcome transcripts.
//!
//! A transcript is a list of `(command_hex, outcome_hex)` pairs produced by
//! driving `Core::execute` with a fixed command sequence. The same JSON file
//! is meant to be replayed through every binding (native, UniFFI/Kotlin,
//! UniFFI/Swift, wasm) so that cross-platform interop is a
//! byte-for-byte comparison rather than a judgement.
//!
//! There are two golden files. `tests/fixtures/transcript_v1.json` is the
//! original and is **frozen**: its digest is pinned in this file and
//! `UPDATE_TRANSCRIPT=1` no longer touches it, so regenerating v2 cannot
//! rewrite v1 by accident. `tests/fixtures/transcript_v2.json` (DSC-01
//! deliverable 3) extends it: v2's step list begins with v1's, step for step
//! and byte for byte, and then adds the Capabilities query's neighbours and a
//! probe for every error class the envelope can currently produce.
//!
//! Regenerate v2 with `UPDATE_TRANSCRIPT=1 cargo test --test
//! transcript_replay` and commit the diff with the change that caused it.
//! Rewriting v1 needs `UPDATE_TRANSCRIPT_V1=1` as well, and needs a reason:
//! every binding holds a copy.

mod common;

use oqulta_secure_core::core::{
    Capabilities, Command, CommandKind, Core, Outcome, ENVELOPE_VERSION, MAX_COMMAND_LEN,
};
use oqulta_secure_core::primitives::kdf::Hkdf;
use oqulta_secure_core::primitives::keys::KeyWrap;
use oqulta_secure_core::store::{
    Commit, CommitOutcome, Event, Outbound, Record, RequestId, Revision, SessionId, SessionStore,
};
use oqulta_secure_core::Result;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize, PartialEq, Eq, Debug)]
struct Transcript {
    /// Transcript format version, independent of the envelope version.
    format: u32,
    /// What produced it.
    source: String,
    steps: Vec<Step>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Debug)]
struct Step {
    name: String,
    command: String,
    outcome: String,
}

/// Deterministic platform fakes: the transcript must not depend on entropy
/// or on a store's contents, so these refuse everything.
struct NoStore;
impl SessionStore for NoStore {
    fn load(&self, _: &SessionId) -> Result<Option<Record>> {
        Ok(None)
    }
    fn commit(
        &mut self,
        _: &SessionId,
        _: Option<Revision>,
        _: Commit<'_>,
    ) -> Result<CommitOutcome> {
        Err(oqulta_secure_core::Error::StorageFailure)
    }
    fn pending_outbound(&self, _: &SessionId) -> Result<Vec<Outbound>> {
        Ok(Vec::new())
    }
    fn ack_outbound(&mut self, _: &SessionId, _: RequestId) -> Result<()> {
        Ok(())
    }
    fn pending_events(&self, _: &SessionId) -> Result<Vec<Event>> {
        Ok(Vec::new())
    }
    fn ack_events(&mut self, _: &SessionId, _: u64) -> Result<()> {
        Ok(())
    }
    fn delete(&mut self, _: &SessionId, _: Revision) -> Result<()> {
        Err(oqulta_secure_core::Error::StorageFailure)
    }
}
struct NoWrap;
impl KeyWrap for NoWrap {
    fn wrap(&self, _: &[u8]) -> Result<Vec<u8>> {
        Err(oqulta_secure_core::Error::StorageFailure)
    }
    fn unwrap(&self, _: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        Err(oqulta_secure_core::Error::StorageFailure)
    }
}

/// The v1 command sequence. Append-only: adding a step is fine, changing
/// or reordering existing steps invalidates every binding's copy.
fn script_v1() -> Vec<(String, Vec<u8>)> {
    let mut steps = Vec::new();
    for kind in CommandKind::all() {
        steps.push((
            format!("{kind:?}/empty"),
            Command { kind, payload: &[] }.encode().unwrap(),
        ));
        steps.push((
            format!("{kind:?}/payload"),
            Command {
                kind,
                payload: b"\x00\x01\x02\xff",
            }
            .encode()
            .unwrap(),
        ));
    }
    steps.push(("malformed/empty".into(), Vec::new()));
    steps.push(("malformed/version-only".into(), vec![0x01]));
    steps.push(("malformed/foreign-version".into(), vec![0x7f, 0x10]));
    steps.push(("malformed/unknown-kind".into(), vec![0x01, 0x00]));
    // Bytes unchanged from the original "malformed/low-byte-as-kind" step:
    // kind 0x01 was unassigned when the script was written and is now the
    // Capabilities query, so this step's outcome legitimately changed from an
    // error to Ok. Position and bytes are kept; only the name tells the truth.
    steps.push((
        "assigned/0x01-formerly-unknown-kind".into(),
        vec![0x01, 0x01],
    ));
    let mut oversized = vec![0x01, 0x21];
    oversized.resize(MAX_COMMAND_LEN + 1, 0x41);
    steps.push(("limit/command-cap-plus-one".into(), oversized));
    steps
}

/// The v2 sequence: every v1 step unchanged and in order, then one probe per
/// error class the envelope can reach. Keeping v1 as a prefix is what makes
/// "v2 preserves v1" checkable in code rather than by reading a diff.
fn script_v2() -> Vec<(String, Vec<u8>)> {
    let mut steps = script_v1();

    // Capabilities: the one command that answers Ok, with the payload
    // variations around it that must not.
    steps.push((
        "v2/capabilities/one-byte-payload".into(),
        vec![ENVELOPE_VERSION, CommandKind::Capabilities.to_byte(), 0x00],
    ));
    steps.push((
        "v2/capabilities/long-payload".into(),
        Command {
            kind: CommandKind::Capabilities,
            payload: &[0x5A; 64],
        }
        .encode()
        .unwrap(),
    ));

    // One probe per reachable error class, named by the class it elicits.
    steps.push((
        "v2/error/invalid-input/unknown-kind-0x00".into(),
        vec![ENVELOPE_VERSION, 0x00],
    ));
    steps.push((
        "v2/error/invalid-input/unknown-kind-0xff".into(),
        vec![ENVELOPE_VERSION, 0xFF],
    ));
    steps.push((
        "v2/error/unsupported-protocol-version/0x00".into(),
        vec![0x00, CommandKind::Capabilities.to_byte()],
    ));
    steps.push((
        "v2/error/unsupported-protocol-version/0xff".into(),
        vec![0xFF, CommandKind::Capabilities.to_byte()],
    ));
    steps.push(("v2/error/malformed/zero-bytes".into(), Vec::new()));
    steps.push(("v2/error/malformed/one-byte".into(), vec![ENVELOPE_VERSION]));
    steps.push((
        "v2/error/unsupported-capability/session-establish".into(),
        Command {
            kind: CommandKind::SessionEstablish,
            payload: b"peer-bundle",
        }
        .encode()
        .unwrap(),
    ));
    // LimitExceeded is deliberately NOT probed again here: v1's
    // "limit/command-cap-plus-one" step is part of v2's prefix and already
    // elicits it. A second over-cap command would add another megabyte of
    // hex to every binding's copy of this file for no new coverage.

    steps
}

fn drive(script: Vec<(String, Vec<u8>)>, format: u32, source: &str) -> Transcript {
    let mut facade = Core::new(NoStore, NoWrap);
    let steps = script
        .into_iter()
        .map(|(name, command)| {
            let outcome = facade.execute(&command);
            Step {
                name,
                command: hex::encode(&command),
                outcome: hex::encode(outcome),
            }
        })
        .collect();
    Transcript {
        format,
        source: source.into(),
        steps,
    }
}

fn produce_v1() -> Transcript {
    drive(
        script_v1(),
        1,
        "oqulta-secure-core tests/transcript_replay.rs (native)",
    )
}

fn produce_v2() -> Transcript {
    drive(
        script_v2(),
        2,
        "oqulta-secure-core tests/transcript_replay.rs (native, v2)",
    )
}

fn golden_path(name: &str) -> std::path::PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "tests", "fixtures", name]
        .iter()
        .collect()
}

/// Salt for the v1 freeze digest. Changing it invalidates the pinned value.
const V1_SALT: &[u8] = b"oqulta-secure-core/transcript-v1-freeze";

/// `HKDF-Extract(V1_SALT, <v1 command/outcome hex, one per line>)`, computed
/// independently with Python's `hmac`/`hashlib` over the committed file. v1 is
/// frozen: every binding holds a copy, so a change here is a protocol event.
const V1_DIGEST: &str = "0ea9fa0842a59da8e5cc22191fbbbbc8709c5ad7f5469fcf3df433a29cff824e";

fn canonical_steps(t: &Transcript) -> Vec<u8> {
    let mut out = String::new();
    for step in &t.steps {
        out.push_str(&step.name);
        out.push('\n');
        out.push_str(&step.command);
        out.push('\n');
        out.push_str(&step.outcome);
        out.push('\n');
    }
    out.into_bytes()
}

fn write_golden(name: &str, t: &Transcript) {
    std::fs::write(
        golden_path(name),
        serde_json::to_string_pretty(t).unwrap() + "\n",
    )
    .unwrap();
}

fn compare(golden: &Transcript, produced: &Transcript, label: &str) {
    assert_eq!(golden.format, produced.format, "{label}: format");
    assert_eq!(
        golden.steps.len(),
        produced.steps.len(),
        "{label}: step count"
    );
    for (g, p) in golden.steps.iter().zip(&produced.steps) {
        assert_eq!(g.name, p.name, "{label}: step order");
        assert_eq!(g.command, p.command, "{label}: {} command bytes", g.name);
        assert_eq!(g.outcome, p.outcome, "{label}: {} outcome bytes", g.name);
    }
}

#[test]
fn transcript_matches_golden() {
    let produced = produce_v1();
    // v1 is frozen: regenerating it takes a second, explicit opt-in.
    if std::env::var_os("UPDATE_TRANSCRIPT").is_some()
        && std::env::var_os("UPDATE_TRANSCRIPT_V1").is_some()
    {
        write_golden("transcript_v1.json", &produced);
    }
    let golden: Transcript = common::load("transcript_v1.json");
    assert_eq!(golden.format, 1);
    compare(&golden, &produced, "v1");
}

#[test]
fn transcript_v1_is_frozen() {
    // Catches an edit to v1 that a matching edit to `script_v1` would
    // otherwise hide from `transcript_matches_golden`.
    let golden: Transcript = common::load("transcript_v1.json");
    let digest = Hkdf::extract(V1_SALT, &canonical_steps(&golden));
    assert_eq!(
        hex::encode(digest.expose()),
        V1_DIGEST,
        "transcript_v1.json changed. It is frozen: every binding replays this \
         exact file. If the change is deliberate, say so in the commit and \
         re-derive this constant; never update it to silence this test."
    );
}

#[test]
fn transcript_v2_matches_golden() {
    let produced = produce_v2();
    if std::env::var_os("UPDATE_TRANSCRIPT").is_some() {
        write_golden("transcript_v2.json", &produced);
    }
    let golden: Transcript = common::load("transcript_v2.json");
    assert_eq!(golden.format, 2);
    compare(&golden, &produced, "v2");
}

#[test]
fn transcript_v2_begins_with_every_v1_step_unchanged() {
    let v1: Transcript = common::load("transcript_v1.json");
    let v2: Transcript = common::load("transcript_v2.json");
    assert!(
        v2.steps.len() > v1.steps.len(),
        "v2 must add steps, not just restate v1"
    );
    for (i, (a, b)) in v1.steps.iter().zip(&v2.steps).enumerate() {
        assert_eq!(a.name, b.name, "step {i}: name");
        assert_eq!(a.command, b.command, "step {i}: command bytes");
        assert_eq!(a.outcome, b.outcome, "step {i}: outcome bytes");
    }
    // Every added step is namespaced, so a v1 step can never be shadowed.
    for step in &v2.steps[v1.steps.len()..] {
        assert!(
            step.name.starts_with("v2/"),
            "added step {} is not namespaced",
            step.name
        );
    }
}

#[test]
fn transcript_v2_is_deterministic_across_runs() {
    assert_eq!(produce_v2(), produce_v2());
    assert_eq!(produce_v1(), produce_v1());
}

#[test]
fn golden_outcomes_are_all_errors_until_a_protocol_is_ratified() {
    for name in ["transcript_v1.json", "transcript_v2.json"] {
        let golden: Transcript = common::load(name);
        for step in &golden.steps {
            let bytes = hex::decode(&step.outcome).unwrap();
            match Outcome::decode(&bytes).unwrap() {
                Outcome::Ok(p) => {
                    assert!(
                        step.name == "Capabilities/empty"
                            || step.name == "assigned/0x01-formerly-unknown-kind",
                        "{name}/{}: unexpected Ok in golden transcript",
                        step.name
                    );
                    assert_eq!(p.len(), 8, "{name}/{}", step.name);
                }
                Outcome::Err(code) => assert_ne!(code, 0, "{name}/{}", step.name),
            }
        }
    }
}

#[test]
fn transcript_v2_reports_zero_operation_bits() {
    // Review note: v2 must assert the capability bitmap is zero. Read it out
    // of the recorded bytes, not out of the live build, so the golden file
    // itself is the evidence a reviewer replays.
    let golden: Transcript = common::load("transcript_v2.json");
    let mut checked = 0;
    for step in &golden.steps {
        let bytes = hex::decode(&step.outcome).unwrap();
        if let Outcome::Ok(payload) = Outcome::decode(&bytes).unwrap() {
            let capabilities = Capabilities::decode(&payload).expect("capability record");
            assert_eq!(
                capabilities.implemented, 0,
                "{}: the recorded transcript claims an implemented operation",
                step.name
            );
            checked += 1;
        }
    }
    assert_eq!(
        checked, 2,
        "exactly the two Capabilities steps answer Ok today"
    );
}

/// The transcript must agree with the inventory, and the inventory is
/// established by execution elsewhere.
///
/// DSC-A1: this file used to *define* the reachable set
/// and check it against its own golden fixture, which made the claim circular
/// — the fixture proved the fixture. The inventory now lives in
/// `common`, and `tests/reachable_errors.rs` derives the truth by running
/// `Core::execute` over a systematic corpus. What remains here is the narrow
/// question this file can actually answer: does the recorded transcript agree
/// with that inventory?
///
/// The direction matters. A code in the transcript but not in the inventory
/// means the fixture records an outcome the core cannot produce — a stale or
/// hand-edited transcript. The reverse is not an error here: a reachable
/// class with no transcript step is a coverage gap in the fixture, reported
/// by `transcript_v2_covers_every_reachable_error_class` below, and the
/// inventory's completeness is not this file's to judge.
fn transcript_error_codes(name: &str) -> Vec<u8> {
    let golden: Transcript = common::load(name);
    let mut seen: Vec<u8> = golden
        .steps
        .iter()
        .filter_map(
            |s| match Outcome::decode(&hex::decode(&s.outcome).unwrap()).unwrap() {
                Outcome::Err(code) => Some(code),
                Outcome::Ok(_) => None,
            },
        )
        .collect();
    seen.sort_unstable();
    seen.dedup();
    seen
}

#[test]
fn the_transcript_records_no_outcome_the_core_cannot_produce() {
    for name in ["transcript_v1.json", "transcript_v2.json"] {
        for code in transcript_error_codes(name) {
            let reachable = common::REACHABLE_ERROR_PATHS
                .iter()
                .any(|(c, _, _)| *c == code);
            assert!(
                reachable,
                "{name} records error code {code}, which `Core::execute` does                  not produce in this build (see tests/reachable_errors.rs).                  Either the transcript was edited by hand, or it was                  generated against a different build and is stale."
            );
        }
    }
}

#[test]
fn transcript_v2_covers_every_reachable_error_class() {
    // A coverage statement about the fixture, not a reachability claim about
    // the core: the inventory is derived by execution in
    // tests/reachable_errors.rs, and this asks whether v2 exercises all of it.
    let seen = transcript_error_codes("transcript_v2.json");
    let expected = common::reachable_codes();
    assert_eq!(
        seen, expected,
        "transcript v2 no longer exercises every reachable error class. \
         Missing codes need a `v2/` step that elicits them; extra codes are \
         caught by `the_transcript_records_no_outcome_the_core_cannot_produce`."
    );
}
