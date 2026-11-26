//! DSC-A1: the reachable-error inventory, derived by execution.
//!
//! The reviewer's finding: the previous
//! inventory carried a universal claim — "everything else in `Error` is
//! unreachable through the envelope" — and checked it against the golden
//! transcript. That made it a claim about a **file**. Editing the fixture
//! moved the test with it, and making a new class genuinely reachable in
//! `Core::execute` failed nothing unless the fixture happened to contain it.
//! Her correction criterion asks for an exact reachable-path inventory with
//! reviewed probes and a bounded claim, enumerating reachable **execution**
//! errors rather than fabricated `Outcome`s.
//!
//! So this file runs the core. Every assertion below comes from calling
//! `Core::execute` and reading what it returned; nothing here parses a
//! fixture. The inventory lives in `tests/common/mod.rs` because
//! `transcript_replay.rs` depends on it too, and two copies would be two
//! inventories.
//!
//! ## The bounded claim
//!
//! What is established: over the corpus swept below, `Core::execute` produces
//! exactly the five codes in `REACHABLE_ERROR_PATHS`, each is produced by a
//! named probe, and none of the twelve in `UNREACHABLE_ERROR_CLASSES` appears.
//!
//! What is **not** established: that no input anywhere produces another code.
//! The corpus is exhaustive over the two envelope header bytes and systematic
//! over payload shapes, which is why the claim is phrased over the corpus
//! rather than over all inputs. `core_execute_never_panics_on_random_input_and_never_touches_platform`
//! in `envelope_sweep.rs` covers random payloads separately, and the
//! `core_execute` fuzz target covers unstructured input. A universal claim
//! would need the thing this file was written to stop asserting.

mod common;

use std::collections::BTreeMap;

use common::{
    reachable_codes, ERROR_CLASS_COUNT, REACHABLE_ERROR_PATHS, UNREACHABLE_ERROR_CLASSES,
};
use oqulta_secure_core::core::{CommandKind, Core, Outcome, ENVELOPE_VERSION, MAX_COMMAND_LEN};
use oqulta_secure_core::primitives::keys::KeyWrap;
use oqulta_secure_core::store::{
    Commit, CommitOutcome, Event, Outbound, Record, RequestId, Revision, SessionId, SessionStore,
};
use oqulta_secure_core::Result;
use zeroize::Zeroizing;

/// A store that panics if touched. No reachable error in this build may come
/// from the platform: dispatch refuses first. If one did, the panic names it
/// rather than letting a `StorageFailure` quietly join the inventory.
struct RefusingStore;
impl SessionStore for RefusingStore {
    fn load(&self, _: &SessionId) -> Result<Option<Record>> {
        panic!("the store was touched: a platform error could now be reachable")
    }
    fn commit(
        &mut self,
        _: &SessionId,
        _: Option<Revision>,
        _: Commit<'_>,
    ) -> Result<CommitOutcome> {
        panic!("the store was touched: a platform error could now be reachable")
    }
    fn pending_outbound(&self, _: &SessionId) -> Result<Vec<Outbound>> {
        panic!("the store was touched")
    }
    fn ack_outbound(&mut self, _: &SessionId, _: RequestId) -> Result<()> {
        panic!("the store was touched")
    }
    fn pending_events(&self, _: &SessionId) -> Result<Vec<Event>> {
        panic!("the store was touched")
    }
    fn ack_events(&mut self, _: &SessionId, _: u64) -> Result<()> {
        panic!("the store was touched")
    }
    fn delete(&mut self, _: &SessionId, _: Revision) -> Result<()> {
        panic!("the store was touched")
    }
}

struct RefusingWrap;
impl KeyWrap for RefusingWrap {
    fn wrap(&self, _: &[u8]) -> Result<Vec<u8>> {
        panic!("the key wrapper was touched: a key error could now be reachable")
    }
    fn unwrap(&self, _: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        panic!("the key wrapper was touched")
    }
}

fn core() -> Core<RefusingStore, RefusingWrap> {
    Core::new(RefusingStore, RefusingWrap)
}

/// Every known command kind byte.
fn known_kinds() -> Vec<u8> {
    (0..=255u8)
        .filter(|b| CommandKind::from_byte(*b).is_ok())
        .collect()
}

/// Execute `command` and return the error code, or `None` for success.
fn err_code(command: &[u8]) -> Option<u8> {
    match Outcome::decode(&core().execute(command)).expect("the core's own output decodes") {
        Outcome::Err(code) => Some(code),
        Outcome::Ok(_) => None,
    }
}

/// The corpus: every input shape this inventory is claimed over, each labelled
/// with the probe that produced it.
///
/// Exhaustive over both envelope header bytes — all 256 version values and all
/// 256 kind values — and systematic over payload shapes. Listed rather than
/// generated ad hoc so a reader can see exactly what the bounded claim covers.
fn corpus() -> Vec<(String, Vec<u8>)> {
    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();

    // Short buffers: nothing shorter than the two-byte header can be read.
    for len in 0..2usize {
        cases.push((format!("short buffer of {len} bytes"), vec![0u8; len]));
    }

    // Every version byte against a known kind.
    for v in 0..=255u8 {
        cases.push((
            format!("version {v:#04x} with Capabilities"),
            vec![v, CommandKind::Capabilities as u8],
        ));
    }

    // Every kind byte at the accepted version, with and without a payload.
    for k in 0..=255u8 {
        cases.push((
            format!("kind {k:#04x}, empty payload"),
            vec![ENVELOPE_VERSION, k],
        ));
        cases.push((
            format!("kind {k:#04x}, one payload byte"),
            vec![ENVELOPE_VERSION, k, 0xAA],
        ));
    }

    // Known kinds with a larger payload, so a dispatch arm that inspects its
    // payload is exercised rather than only its empty case.
    for k in known_kinds() {
        cases.push((
            format!("kind {k:#04x}, 64-byte payload"),
            [vec![ENVELOPE_VERSION, k], vec![0x5A; 64]].concat(),
        ));
    }

    // At and over the command cap. The over-cap case is checked before
    // anything else is read, so it must win even with a valid header.
    cases.push((
        "command exactly at MAX_COMMAND_LEN".to_string(),
        [
            vec![ENVELOPE_VERSION, CommandKind::Capabilities as u8],
            vec![0u8; MAX_COMMAND_LEN - 2],
        ]
        .concat(),
    ));
    cases.push((
        "command one byte over MAX_COMMAND_LEN".to_string(),
        [
            vec![ENVELOPE_VERSION, CommandKind::Capabilities as u8],
            vec![0u8; MAX_COMMAND_LEN - 1],
        ]
        .concat(),
    ));

    cases
}

#[test]
fn execution_produces_exactly_the_reviewed_reachable_classes() {
    // The inventory, derived rather than declared. Every code below came out
    // of `Core::execute`.
    let mut produced: BTreeMap<u8, String> = BTreeMap::new();
    for (label, command) in corpus() {
        if let Some(code) = err_code(&command) {
            produced.entry(code).or_insert(label);
        }
    }

    let found: Vec<u8> = produced.keys().copied().collect();
    let reviewed = reachable_codes();
    assert_eq!(
        found, reviewed,
        "the set of error codes `Core::execute` actually produces changed.\n\
         produced: {produced:?}\n\
         reviewed: {REACHABLE_ERROR_PATHS:?}\n\
         A code produced but not reviewed means a new class became reachable \
         and needs an entry here with the input that elicits it. A reviewed \
         code no longer produced means its probe stopped working, or the \
         class became unreachable and belongs in the other list."
    );
}

#[test]
fn every_reviewed_class_has_a_probe_that_elicits_it() {
    // The other direction, named per class, so a listed entry cannot sit
    // unexercised. Each probe is the minimal input for its class.
    // One probe per inventory ROW, in the same order. A class with two paths
    // and one probe is one path tested and one path assumed -- which is what
    // a mutation campaign found when disabling the Capabilities payload check
    // left `InvalidInput` still reachable through the unknown-kind path.
    let unknown_kind = (0..=255u8)
        .find(|b| CommandKind::from_byte(*b).is_err())
        .expect("some byte is not a command kind");
    let probes: &[(u8, &str, Vec<u8>)] = &[
        (
            1,
            "a recognised kind refusing its payload",
            vec![ENVELOPE_VERSION, CommandKind::Capabilities as u8, 0x01],
        ),
        (
            1,
            "an unrecognised kind byte",
            vec![ENVELOPE_VERSION, unknown_kind],
        ),
        (
            9,
            "any envelope version byte but the accepted one",
            vec![
                ENVELOPE_VERSION.wrapping_add(1),
                CommandKind::Capabilities as u8,
            ],
        ),
        (
            10,
            "shorter than the two-byte header",
            vec![ENVELOPE_VERSION],
        ),
        (
            14,
            "a ratified-protocol command",
            vec![ENVELOPE_VERSION, CommandKind::SessionEncrypt as u8],
        ),
        (
            15,
            "over the command cap",
            [
                vec![ENVELOPE_VERSION, CommandKind::Capabilities as u8],
                vec![0u8; MAX_COMMAND_LEN - 1],
            ]
            .concat(),
        ),
    ];

    assert_eq!(
        probes.len(),
        REACHABLE_ERROR_PATHS.len(),
        "every reviewed PATH needs its own probe: {} rows, {} probes",
        REACHABLE_ERROR_PATHS.len(),
        probes.len()
    );
    for (i, (expected, label, command)) in probes.iter().enumerate() {
        let (row_code, row_name, row_path) = REACHABLE_ERROR_PATHS[i];
        assert_eq!(
            row_code, *expected,
            "probe {i} ({label}) is out of step with inventory row {i} \
             ({row_name}: {row_path})"
        );
        assert_eq!(
            err_code(command),
            Some(*expected),
            "the probe for {row_name} via {label} no longer elicits it; the \
             path may have closed, which means the inventory row is stale"
        );
    }
}

#[test]
fn no_unreachable_class_is_produced_by_execution() {
    // Asserted by running the core over the corpus, not by reading a
    // transcript. If a protocol is wired in, or an error mapping changes,
    // this is where it surfaces.
    let mut produced: BTreeMap<u8, String> = BTreeMap::new();
    for (label, command) in corpus() {
        if let Some(code) = err_code(&command) {
            produced.entry(code).or_insert(label);
        }
    }
    for (code, name) in UNREACHABLE_ERROR_CLASSES {
        assert!(
            !produced.contains_key(code),
            "{name} ({code}) is now reachable through the envelope, elicited \
             by {:?}. Move it to REACHABLE_ERROR_PATHS with its input shape \
             and add a probe — do not delete this assertion.",
            produced.get(code)
        );
    }
}

#[test]
fn the_two_lists_partition_every_error_code() {
    // Over DISTINCT codes: the reachable list has one row per path, so two
    // rows may share a code and counting rows would overshoot.
    assert_eq!(
        reachable_codes().len() + UNREACHABLE_ERROR_CLASSES.len(),
        ERROR_CLASS_COUNT,
        "every Error code must be classified as reachable or not"
    );
    // And no code is in both, which a hand-maintained pair of lists invites.
    for (code, name, _) in REACHABLE_ERROR_PATHS {
        assert!(
            !UNREACHABLE_ERROR_CLASSES.iter().any(|(c, _)| c == code),
            "{name} ({code}) is in both lists"
        );
    }
    // The unreachable list is class-based, so it must have no duplicates.
    let mut un: Vec<u8> = UNREACHABLE_ERROR_CLASSES.iter().map(|(c, _)| *c).collect();
    let before = un.len();
    un.sort_unstable();
    un.dedup();
    assert_eq!(un.len(), before, "a code is listed twice as unreachable");
    // Every row of the path list names a class consistently.
    for (code, name, _) in REACHABLE_ERROR_PATHS {
        let same: Vec<&str> = REACHABLE_ERROR_PATHS
            .iter()
            .filter(|(c, _, _)| c == code)
            .map(|(_, n, _)| *n)
            .collect();
        assert!(
            same.iter().all(|n| n == name),
            "code {code} is given more than one class name: {same:?}"
        );
    }
}

#[test]
fn the_corpus_is_as_broad_as_the_claim_says() {
    // The bounded claim is only as good as its corpus, so the corpus's own
    // shape is asserted. A silently shrunk sweep would make the inventory
    // pass while covering almost nothing.
    let cases = corpus();
    let versions = cases
        .iter()
        .filter(|(l, _)| l.starts_with("version "))
        .count();
    let kinds = cases
        .iter()
        .filter(|(l, _)| l.contains(", empty payload"))
        .count();
    assert_eq!(versions, 256, "the version sweep is no longer exhaustive");
    assert_eq!(kinds, 256, "the kind sweep is no longer exhaustive");
    assert!(
        cases
            .iter()
            .any(|(l, _)| l.contains("over MAX_COMMAND_LEN")),
        "the over-cap case is gone"
    );
    assert!(
        cases.iter().any(|(l, _)| l.starts_with("short buffer")),
        "the short-buffer cases are gone"
    );
    assert_eq!(
        known_kinds().len(),
        10,
        "the number of command kinds changed; the corpus and the inventory \
         both need re-reading"
    );
}

#[test]
fn capabilities_is_still_the_only_command_that_succeeds() {
    // The premise the whole inventory rests on: nothing but Capabilities
    // answers Ok, so no store, key or AEAD path runs and the twelve
    // unreachable classes stay unreachable. The refusing store and wrapper
    // enforce that by panicking, so this test passing is also evidence that
    // neither was touched.
    let mut succeeded = Vec::new();
    for k in known_kinds() {
        if err_code(&[ENVELOPE_VERSION, k]).is_none() {
            succeeded.push(k);
        }
    }
    assert_eq!(
        succeeded,
        vec![CommandKind::Capabilities as u8],
        "a command other than Capabilities answered Ok, so this build may now \
         reach the platform and the inventory's premise is void"
    );
}
