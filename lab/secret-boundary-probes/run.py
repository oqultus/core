#!/usr/bin/env python3
"""Mutation probes for the SecureCore secret boundary.

`tests/secret_boundary.rs` asserts that no secret-bearing type leaks through
`Debug`, that each erases on drop, that the reviewed inventory is complete,
and that malformed key material is refused. Those assertions are only worth
having if they *fail* when the property they describe stops holding.

Each probe below breaks exactly one property and names the guard that must
catch it. A probe is KILLED only when both hold:

  * cargo exits non-zero, and
  * the kill is of the declared class:
      - class "test":    every named test appears as FAILED in the output
      - class "compile": the build fails and the declared marker appears

The two classes are distinguished deliberately. A compile error is a real
kill, but it is the *compiler* that killed the probe, not the test that
claims to; recording them separately keeps the evidence honest about which
guard is doing the work. A probe that is killed by a compile error while
claiming class "test" is reported as MISATTRIBUTED, not as a pass.

Nothing here is left behind: every mutated file is restored from bytes
captured before the run, and the restore is verified.
"""

from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CRATE = REPO / "crates" / "oqulta-secure-core"
KEYS = CRATE / "src" / "primitives" / "keys.rs"
CORE = CRATE / "src" / "core.rs"
STORE = CRATE / "src" / "store" / "mod.rs"
ERROR = CRATE / "src" / "error.rs"
TEST = CRATE / "tests" / "secret_boundary.rs"
AEAD = CRATE / "src" / "primitives" / "aead.rs"
WRAPC = CRATE / "src" / "primitives" / "wrap_conformance.rs"
MISUSE = CRATE / "tests" / "misuse_resistance.rs"
REACH = CRATE / "tests" / "reachable_errors.rs"
PROV = CRATE / "tests" / "vector_provenance.rs"
FIXREADME = CRATE / "tests" / "fixtures" / "README.md"
FIX7748 = CRATE / "tests" / "fixtures" / "rfc7748_x25519.json"
COMMON = CRATE / "tests" / "common" / "mod.rs"
LAB = REPO / "crates" / "oqulta-dr-lab1"
LABERR = LAB / "src" / "error.rs"
LABWIRE = LAB / "src" / "wire.rs"


@dataclass
class Probe:
    name: str
    why: str
    edits: list[tuple[Path, str, str]]
    kill_class: str
    tests: list[str] = field(default_factory=list)
    marker: str = ""
    # "killed": the guard must catch this mutation.
    # "survives": the mutation must NOT be caught, and that is the point --
    #   it documents a redundancy that would otherwise be invisible.
    expect: str = "killed"


WRAPPED_DEBUG = '''impl fmt::Debug for WrappedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `write!` ignores the alternate flag, so `{:#?}` cannot route around
        // this the way a derived implementation's field-by-field form would.
        write!(
            f,
            "WrappedKey {{ kind: {:?}, blob: [REDACTED; {} bytes] }}",
            self.kind,
            self.blob.len()
        )
    }
}'''

PROBES: list[Probe] = [
    # -------------------------------------------------- erasure on drop
    Probe(
        name="dh-loses-its-zeroize-derive",
        why="the real defect found on 2026-10-18: without the derive, the "
            "X25519 scalar is left in freed memory, because x25519-dalek "
            "ships Zeroize with no Drop of its own",
        edits=[(KEYS,
                "#[derive(ZeroizeOnDrop)]\npub struct DhKeyPair {",
                "pub struct DhKeyPair {")],
        kill_class="compile",
        marker="DhKeyPair: ZeroizeOnDrop",
    ),
    Probe(
        name="identity-loses-its-zeroize-derive",
        why="the Ed25519 side is erased by its dependency, so this asserts "
            "the marker rather than the behaviour -- the tripwire still has "
            "to bite",
        edits=[(KEYS,
                "#[derive(ZeroizeOnDrop)]\npub struct IdentityKeyPair {",
                "pub struct IdentityKeyPair {")],
        kill_class="compile",
        marker="IdentityKeyPair: ZeroizeOnDrop",
    ),
    # ------------------------------------------------- Debug redaction
    Probe(
        name="wrapped-key-returns-to-a-derived-debug",
        why="reproduces the shipped defect exactly: a derived Debug prints "
            "the whole wrapped private key as a decimal byte list",
        edits=[
            (KEYS, WRAPPED_DEBUG, ""),
            (KEYS,
             "#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]\npub struct WrappedKey {",
             "#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]\npub struct WrappedKey {"),
        ],
        kill_class="test",
        tests=["every_secret_bearing_type_redacts_in_both_debug_forms",
               "every_reviewed_sensitive_type_is_classified_and_its_policy_holds"],
    ),
    Probe(
        name="wrapped-key-leaks-as-hex",
        why="a hand-written Debug can leak in hex, which no derive produces; "
            "this is the encoding a decimal-only search would miss",
        edits=[(KEYS,
                '"WrappedKey {{ kind: {:?}, blob: [REDACTED; {} bytes] }}",\n            self.kind,\n            self.blob.len()',
                '"WrappedKey {{ kind: {:?}, blob: {} }}",\n            self.kind,\n            self.blob.iter().map(|b| alloc::format!("{b:02x}")).collect::<alloc::string::String>()')],
        kill_class="test",
        tests=["every_secret_bearing_type_redacts_in_both_debug_forms"],
    ),
    Probe(
        name="wrapped-key-leaks-only-under-the-alternate-flag",
        why="the shape a half-done fix takes: `{:?}` redacts, `{:#?}` prints "
            "one byte per line. Killing this proves both that the pretty "
            "form is rendered and that whitespace is normalised before the "
            "decimal search -- without normalisation the run is split across "
            "lines and the leak is invisible",
        edits=[(KEYS,
                "        // `write!` ignores the alternate flag, so `{:#?}` cannot route around\n        // this the way a derived implementation's field-by-field form would.\n        write!(",
                '        if f.alternate() {\n            return f\n                .debug_struct("WrappedKey")\n                .field("kind", &self.kind)\n                .field("blob", &self.blob)\n                .finish();\n        }\n        write!(')],
        kill_class="test",
        tests=["every_secret_bearing_type_redacts_in_both_debug_forms"],
    ),
    Probe(
        name="sealed-state-prints-its-bytes",
        why="sealed session state is the at-rest form of the session; a log "
            "line carrying it is a log line carrying the session",
        edits=[(STORE,
                'write!(f, "SealedState([REDACTED; {} bytes])", self.0.len())',
                'write!(f, "SealedState({:?})", self.0.as_slice())')],
        kill_class="test",
        tests=["every_secret_bearing_type_redacts_in_both_debug_forms"],
    ),
    Probe(
        name="command-prints-its-payload",
        why="inbound plaintext, reachable by any `{:?}` on a decoded command",
        edits=[(CORE,
                '"Command {{ kind: {:?}, payload: [REDACTED; {} bytes] }}",\n            self.kind,\n            self.payload.len()',
                '"Command {{ kind: {:?}, payload: {:?} }}",\n            self.kind,\n            self.payload')],
        kill_class="test",
        tests=["every_secret_bearing_type_redacts_in_both_debug_forms"],
    ),
    Probe(
        name="record-stops-delegating-and-prints-raw-state",
        why="Record is the one type allowed a derived Debug, because it "
            "delegates to SealedState. The allowance must not survive the "
            "delegation ending",
        edits=[(STORE,
                "/// A loaded record: sealed state plus the revision it was read at.\n#[derive(Debug, PartialEq, Eq)]\npub struct Record {\n    /// Sealed state as the core committed it.\n    pub state: SealedState,",
                "/// A loaded record: sealed state plus the revision it was read at.\n#[derive(PartialEq, Eq)]\npub struct Record {\n    /// Sealed state as the core committed it.\n    pub state: SealedState,")],
        kill_class="compile",
        marker="Record",
    ),
    # ---------------------------------------- inventory completeness
    Probe(
        name="a-new-secret-bearing-type-is-added-unreviewed",
        why="the half that was missing when WrappedKey was written: a type "
            "holding secret material must not be addable without review",
        edits=[(KEYS,
                "/// The platform's key-wrapping boundary",
                "/// A newly added type nobody reviewed.\npub struct UnreviewedCache {\n    /// Secret material.\n    pub inner: crate::primitives::secret::SecretBytes<32>,\n}\n\n/// The platform's key-wrapping boundary")],
        kill_class="test",
        tests=["every_byte_carrying_or_sensitive_declaration_is_reviewed"],
    ),
    Probe(
        name="a-test-only-type-gains-a-debug-and-is-out-of-scope",
        why="Entry lives in `#[cfg(test)] mod memory`, so it is not in the "
            "compiled artifact and the reviewed partition deliberately "
            "excludes it. Recorded as an expected survivor to keep that "
            "scope limit visible: an earlier revision listed Entry as though "
            "it were shipped, and a reader finding no probe here would "
            "reasonably assume test-only code was covered; "
            "completeness claims are narrowed to the actual checked scope",
        edits=[(STORE,
                "    struct Entry {\n        state: Zeroizing<Vec<u8>>,",
                "    #[derive(Debug)]\n    struct Entry {\n        state: Zeroizing<Vec<u8>>,")],
        kill_class="test",
        expect="survives",
    ),
    # ------------------------------------------------ errors and effects
    Probe(
        name="error-gains-an-inline-key-variant",
        why="'no key material enters exceptions' turns out to be enforced by "
            "the compiler before the test ever runs: two exhaustive matches "
            "in error.rs mean a new variant cannot be added silently. That "
            "is a stronger guarantee than the size bound, and it is recorded "
            "here as a compile-class kill rather than credited to the test",
        edits=[(ERROR,
                "    /// Input was syntactically or semantically unusable for the operation.\n    InvalidInput,",
                "    /// Input was syntactically or semantically unusable for the operation.\n    InvalidInput,\n    /// A variant large enough to carry a key inline.\n    Oversized([u8; 32]),")],
        kill_class="compile",
        marker="non-exhaustive patterns",
    ),
    Probe(
        name="error-size-bound-is-live",
        why="the size assertion is a tripwire for a future variant that does "
            "compile. Tightening its threshold proves it is evaluated and "
            "sensitive to the measurement, rather than trivially true",
        edits=[(TEST,
                "    const SHORTEST_KEY_LEN: usize = 32;",
                "    const SHORTEST_KEY_LEN: usize = 8;")],
        kill_class="test",
        tests=["errors_cannot_carry_key_material"],
    ),
    Probe(
        name="an-external-effect-surface-appears-in-the-core",
        why="a text-level guard, probed at the text level: the scan must fire "
            "on a forbidden path in compiling, non-comment code",
        edits=[(KEYS,
                "/// The platform's key-wrapping boundary",
                '/// Probe.\nfn _probe_effect() -> &\'static str {\n    \"std::env\"\n}\n\n/// The platform\'s key-wrapping boundary')],
        kill_class="test",
        tests=["no_secret_leaves_the_crate_through_an_external_effect"],
    ),
    # --------------------------------------------------- fail-closed
    Probe(
        name="agreement-accepts-small-order-points",
        why="without the contributory check, a small-order public key yields "
            "an all-zero shared secret that both sides accept",
        edits=[(KEYS,
                "        if !ss.was_contributory() {\n            return Err(Error::InvalidPublicKey);\n        }\n",
                "")],
        kill_class="test",
        tests=["malformed_and_absent_key_material_is_refused"],
    ),
    Probe(
        name="seed-import-zero-pads-instead-of-refusing",
        why="silent zero-padding turns a truncated seed into a valid, "
            "low-entropy key instead of an error",
        edits=[(KEYS,
                "        check_len(SECRET_KEY_LEN, seed.len())?;\n        let mut arr = Zeroizing::new([0u8; SECRET_KEY_LEN]);\n        arr.copy_from_slice(seed);\n        Ok(Self {\n            signing: ed25519_dalek::SigningKey::from_bytes(&arr),",
                "        let mut arr = Zeroizing::new([0u8; SECRET_KEY_LEN]);\n        let n = seed.len().min(SECRET_KEY_LEN);\n        arr[..n].copy_from_slice(&seed[..n]);\n        Ok(Self {\n            signing: ed25519_dalek::SigningKey::from_bytes(&arr),")],
        kill_class="test",
        tests=["malformed_and_absent_key_material_is_refused"],
    ),
    # ------------------------------- the guards' own anti-vacuity checks
    Probe(
        name="half-the-classifier-is-blinded",
        why="I predicted this would survive, absorbed by the payload-hint "
            "half, and it does not: the floor of MIN_CLASSIFIED = 8 is tight "
            "enough that losing either half alone already drops the "
            "classified count below it. The floor, not the redundancy, is "
            "what makes a half-blinded classifier visible -- worth recording, "
            "because it means raising MIN_CLASSIFIED is a real tightening and "
            "lowering it silently weakens every structural guard here",
        edits=[(TEST,
                'const SENSITIVE_SEEDS: &[&str] = &["SecretBytes", "StaticSecret", "SigningKey", "Zeroizing"];',
                'const SENSITIVE_SEEDS: &[&str] = &["NoSuchTypeName"];')],
        kill_class="test",
        tests=["every_sensitive_alias_resolves_and_is_covered",
               "every_reviewed_sensitive_type_is_classified_and_its_policy_holds"],
    ),
    Probe(
        name="the-whole-classifier-is-blinded",
        why="with both halves blinded nothing is classified, every "
            "structural loop runs over an empty set, and only the "
            "anti-vacuity floors stand between that and a green suite",
        edits=[
            (TEST,
             'const SENSITIVE_SEEDS: &[&str] = &["SecretBytes", "StaticSecret", "SigningKey", "Zeroizing"];',
             'const SENSITIVE_SEEDS: &[&str] = &["NoSuchTypeName"];'),
            (TEST,
             'fn carries_raw_bytes(body: &str) -> bool {\n    body.contains("Vec<u8>") || body.contains("[u8]") || body.contains("[u8;")',
             'fn carries_raw_bytes(body: &str) -> bool {\n    body.contains("NoSuchBytePattern")'),
        ],
        kill_class="test",
        tests=["every_sensitive_alias_resolves_and_is_covered",
               "every_byte_carrying_or_sensitive_declaration_is_reviewed"],
    ),
    Probe(
        name="the-declaration-scanner-parses-nothing",
        why="every structural assertion is built on the scanner; if it stops "
            "finding declarations the scans are vacuous rather than failing",
        edits=[(TEST,
                "            if name.is_empty() {\n                continue;\n            }",
                "            if !name.is_empty() {\n                continue;\n            }")],
        kill_class="test",
        tests=["every_byte_carrying_or_sensitive_declaration_is_reviewed",
               "every_reviewed_sensitive_type_is_classified_and_its_policy_holds",
               "the_record_field_schema_is_pinned",
               "shipped_declarations_have_unique_names"],
    ),
    # ----------------- SB-A1 required witnesses
    Probe(
        name="sba1-fixed-size-array-secret-added-unreviewed",
        why="The reviewer's exact witness. A documented public holder of "
            "`material: [u8; 32]` with a derived Debug passed all ten tests "
            "before this correction: the old raw-byte check looked for "
            "`[u8]`, and that is not a substring of `[u8; 32]`",
        edits=[(KEYS,
                "/// The platform's key-wrapping boundary",
                "/// The reviewer's SB-A1 witness: documented public holder of\n"
                "/// fixed-size key material, with a derived Debug.\n"
                "#[derive(Debug)]\n"
                "pub struct ReviewSecretHolder {\n"
                "    /// Raw secret key material.\n"
                "    pub material: [u8; 32],\n"
                "}\n\n"
                "/// The platform's key-wrapping boundary")],
        kill_class="test",
        tests=["every_byte_carrying_or_sensitive_declaration_is_reviewed"],
    ),
    Probe(
        name="sba1-secret-reached-only-through-a-new-alias",
        why="the alias half: a field typed through a fresh alias mentions no "
            "seed name at all. `Prk`, `Secret32`, `AeadKey` and "
            "`SharedSecret` were invisible to every inventory this way",
        edits=[(KEYS,
                "/// The platform's key-wrapping boundary",
                "/// A new alias to a secret type.\n"
                "pub type LabSessionKey = crate::primitives::secret::SecretBytes<32>;\n\n"
                "/// Holder reachable only through the alias.\n"
                "#[derive(Debug)]\n"
                "pub struct AliasHolder {\n"
                "    /// Key material, named by alias.\n"
                "    pub k: LabSessionKey,\n"
                "}\n\n"
                "/// The platform's key-wrapping boundary")],
        kill_class="test",
        tests=["every_byte_carrying_or_sensitive_declaration_is_reviewed"],
    ),
    Probe(
        name="sba1-secret-two-wrappers-deep",
        why="the nesting half: one pass of field matching cannot see a "
            "secret behind two wrappers, which is why classification is a "
            "fixpoint and not a single sweep",
        edits=[(KEYS,
                "/// The platform's key-wrapping boundary",
                "/// Level one.\n"
                "#[derive(Debug)]\n"
                "pub struct NestedInner {\n"
                "    /// Material.\n"
                "    pub s: crate::primitives::secret::SecretBytes<32>,\n"
                "}\n\n"
                "/// Level two: mentions no secret type by name.\n"
                "#[derive(Debug)]\n"
                "pub struct NestedOuter {\n"
                "    /// Inner holder.\n"
                "    pub i: NestedInner,\n"
                "}\n\n"
                "/// The platform's key-wrapping boundary")],
        kill_class="test",
        tests=["every_byte_carrying_or_sensitive_declaration_is_reviewed"],
    ),
    Probe(
        name="sba1-a-reviewed-inventory-item-is-removed",
        why="removing Record from SENSITIVE must be rejected. Before this "
            "correction its entry was never exercised at all, so deleting it "
            "changed nothing and no test noticed",
        edits=[(TEST,
                '    ("Record", DebugPolicy::DelegatingDerive),\n',
                "")],
        kill_class="test",
        tests=["every_byte_carrying_or_sensitive_declaration_is_reviewed"],
    ),
    Probe(
        name="sba1-record-field-shape-drifts",
        why="Record's derived Debug is sound only because of its field "
            "shape. Reordering compiles everywhere -- struct literals are "
            "name-based -- and no value fixture notices, so the pinned "
            "schema is the only thing that can catch it",
        edits=[(STORE,
                "pub struct Record {\n"
                "    /// Sealed state as the core committed it.\n"
                "    pub state: SealedState,\n"
                "    /// Revision to pass back as `expected` on the next commit.\n"
                "    pub revision: Revision,\n}",
                "pub struct Record {\n"
                "    /// Revision to pass back as `expected` on the next commit.\n"
                "    pub revision: Revision,\n"
                "    /// Sealed state as the core committed it.\n"
                "    pub state: SealedState,\n}")],
        kill_class="test",
        tests=["the_record_field_schema_is_pinned"],
    ),
    # --------- nonce/counter slice: nonce/counter discipline and KeyWrap contract
    Probe(
        name="seal-counted-stops-advancing-the-counter",
        why="the one catastrophic AEAD misuse. If the counted seal reads the "
            "position without advancing it, every message reuses one nonce "
            "and the keystream repeats",
        edits=[(AEAD,
                "    let nonce = counter.checked_next()?;",
                "    let nonce = Nonce::from_counter(counter.prefix(), counter.position());")],
        kill_class="test",
        tests=["the_counted_seal_never_issues_one_nonce_twice"],
    ),
    Probe(
        name="seal-counted-lets-an-exhausted-counter-wrap",
        why="at u64::MAX the refusal is the only thing between the caller and "
            "nonce zero again. Wrapping must not be reachable in either "
            "profile",
        edits=[(AEAD,
                "        if self.is_exhausted() {\n            return Err(Error::Replay);\n        }",
                "        if false {\n            return Err(Error::Replay);\n        }")],
        kill_class="test",
        tests=["counter_wrap_is_replay_error"],
    ),
    Probe(
        name="the-counter-positioning-gate-is-removed",
        why="`MessageCounter::at` behind `test-support` is the whole basis of "
            "the restart statement in `seal_counted`'s documentation: a "
            "default build cannot resume a counter because it cannot position "
            "one. If the gate goes, that documented claim becomes false",
        edits=[(AEAD,
                '    #[cfg(any(test, feature = "test-support"))]\n    #[must_use]\n    pub const fn at(',
                "    #[must_use]\n    pub const fn at(")],
        kill_class="test",
        tests=["a_counter_cannot_be_positioned_in_a_default_build"],
    ),
    Probe(
        name="the-contract-stops-checking-tampering",
        why="the conformance suite's most important case. An unauthenticated "
            "wrapper round-trips and conceals, so if the tamper case is "
            "weakened nothing else in the suite notices it",
        edits=[(WRAPC,
                "            w.unwrap(&bad).is_err(),\n            \"a blob with bit 0 of byte {i} flipped was accepted; the wrapper \\\n             is not authenticated\"",
                "            true,\n            \"a blob with bit 0 of byte {i} flipped was accepted; the wrapper \\\n             is not authenticated\"")],
        kill_class="test",
        tests=["an_unauthenticated_wrapper_fails_the_contract"],
    ),
    Probe(
        name="the-contract-stops-checking-concealment",
        why="a wrapper that stores the plaintext must not pass. Probed "
            "because the assertion is a negative over a byte-window search, "
            "the kind that passes when its needle is wrong",
        edits=[(WRAPC,
                "        !blob.windows(SECRET_KEY_LEN).any(|win| win == SECRET),",
                "        blob.is_empty() || true,")],
        kill_class="test",
        tests=["a_wrapper_that_stores_plaintext_fails_the_contract"],
    ),
    Probe(
        name="the-cross-wrapper-case-loses-its-control",
        why="I expected the control to be load-bearing and it is not. If "
            "`make(0)` and `make(1)` share a key, the case's FIRST assertion "
            "already fails, because `mine.unwrap(&foreign)` succeeds. The "
            "reverse-direction control only adds a clearer message. Recorded "
            "as an expected survivor rather than deleted: the control still "
            "tells a future reader why the case would be meaningless with one "
            "key, and claiming it as tested coverage would be false",
        edits=[(WRAPC,
                "    assert!(\n        theirs.unwrap(&ours).is_err(),",
                "    assert!(\n        true || theirs.unwrap(&ours).is_err(),")],
        kill_class="test",
        expect="survives",
    ),
    Probe(
        name="the-core-stops-checking-the-envelope-revision",
        why="the envelope grammar is what binds a wrapped blob to a version "
            "and a key kind. Dropping the revision check lets a future "
            "format be accepted as the current one",
        edits=[(KEYS,
                "            || env[4] != KEY_WRAP_REVISION",
                "")],
        kill_class="test",
        tests=["the_core_envelope_grammar_is_enforced_through_a_real_wrapper"],
    ),
    # --------------- DSC-A1: the reachable-error inventory
    Probe(
        name="dsca1-a-new-error-class-becomes-reachable",
        why="The reviewer's finding: the old inventory was checked against a JSON "
            "fixture, so making a class genuinely reachable in Core::execute "
            "failed nothing. Here a dispatch arm returns StorageFailure -- a "
            "listed-unreachable class -- and the execution sweep must notice",
        edits=[(CORE,
                "    fn identity_create(&mut self, _payload: &[u8]) -> Result<Vec<u8>> {\n        Err(Error::UnsupportedCapability)",
                "    fn identity_create(&mut self, _payload: &[u8]) -> Result<Vec<u8>> {\n        Err(Error::StorageFailure)")],
        kill_class="test",
        tests=["execution_produces_exactly_the_reviewed_reachable_classes",
               "no_unreachable_class_is_produced_by_execution"],
    ),
    Probe(
        name="dsca1-one-path-to-a-class-is-closed",
        why="THIS PROBE FOUND A REAL DEFECT IN MY OWN INVENTORY. Disabling "
            "the Capabilities payload check closes one path to InvalidInput, "
            "and the class-level comparison still passed because an "
            "unrecognised kind byte reaches the same class through "
            "Command::decode. The reviewer asked for a reachable-PATH inventory and "
            "I had built a class inventory: one path tested, one assumed. "
            "The inventory is now one row per path with one probe per row, "
            "so closing either path fails the path-level test",
        edits=[(CORE,
                "            CommandKind::Capabilities => {\n                if !p.is_empty() {\n                    return Err(Error::InvalidInput);\n                }",
                "            CommandKind::Capabilities => {\n                if false {\n                    return Err(Error::InvalidInput);\n                }")],
        kill_class="test",
        tests=["every_reviewed_class_has_a_probe_that_elicits_it"],
    ),
    Probe(
        name="dsca1-the-execution-corpus-is-silently-shrunk",
        why="the bounded claim is only as strong as its corpus. A sweep "
            "narrowed from 256 version bytes to one would still pass the "
            "inventory comparison while covering almost nothing",
        edits=[(REACH,
                "    for v in 0..=255u8 {",
                "    for v in 0..=0u8 {")],
        kill_class="test",
        tests=["the_corpus_is_as_broad_as_the_claim_says"],
    ),
    Probe(
        name="dsca1-the-transcript-records-an-unproducible-outcome",
        why="the fixture must agree with the executed inventory. A stale or "
            "hand-edited transcript carrying an outcome the core cannot "
            "produce is what the old circular check could not see",
        edits=[(COMMON,
                '    (15, "LimitExceeded", "a command over MAX_COMMAND_LEN"),\n',
                "")],
        kill_class="test",
        tests=["the_transcript_records_no_outcome_the_core_cannot_produce",
               "execution_produces_exactly_the_reviewed_reachable_classes",
               "the_two_lists_partition_every_error_code"],
    ),

    # --------------- DSC-A2: source-digest provenance
    Probe(
        name="dsca2-the-source-digest-is-zeroed-in-the-reviewed-table",
        why="The reviewer's exact mutation. It survived before because the digests "
            "were prose in a README that no test read",
        edits=[(COMMON,
                '        "279ca0ecc5e92e2962e27b846986aeb74729d9dd34bd4a04a362f80dcb596ad3",',
                '        "0000000000000000000000000000000000000000000000000000000000000000",')],
        kill_class="test",
        tests=["every_fixture_agrees_with_the_reviewed_source_digest",
               "a_pinned_source_digest_is_well_formed_and_not_degenerate",
               "the_readme_table_agrees_with_the_reviewed_digests"],
    ),
    Probe(
        name="dsca2-the-source-digest-is-changed-in-the-fixture-alone",
        why="source-digest-only mutation from the data side. The fixture's "
            "content digest is untouched, so only the independent source "
            "pinning can catch it",
        edits=[(FIX7748,
                '"txt_sha256": "279ca0ecc5e92e2962e27b846986aeb74729d9dd34bd4a04a362f80dcb596ad3"',
                '"txt_sha256": "279ca0ecc5e92e2962e27b846986aeb74729d9dd34bd4a04a362f80dcb596ad4"')],
        kill_class="test",
        tests=["every_fixture_agrees_with_the_reviewed_source_digest"],
    ),
    Probe(
        name="dsca2-the-readme-digest-is-changed-alone",
        why="the README is where a human looks, so a divergence there is a "
            "divergence in what the project claims. A README-only edit was "
            "undetectable before",
        edits=[(FIXREADME,
                "| RFC 8032 | `ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3` |",
                "| RFC 8032 | `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` |")],
        kill_class="test",
        tests=["the_readme_table_agrees_with_the_reviewed_digests"],
    ),
    Probe(
        name="dsca2-two-documents-are-given-one-digest",
        why="a copy-paste between table rows. Equality across the three "
            "places would still hold, so distinctness is its own check",
        edits=[(COMMON,
                '        "ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3",',
                '        "279ca0ecc5e92e2962e27b846986aeb74729d9dd34bd4a04a362f80dcb596ad3",')],
        kill_class="test",
        tests=["distinct_documents_have_distinct_digests",
               "every_fixture_agrees_with_the_reviewed_source_digest"],
    ),
    Probe(
        name="dsca2-an-unpinned-source-stops-being-declared",
        why="RFC 5869 has no source digest, and that gap is reviewable only "
            "while it is declared. Removing the declaration must not make "
            "the fixture look pinned",
        edits=[(COMMON,
                "const UNPINNED_SOURCES: &[(&str, &str)] = &[(\n"
                 '    "rfc5869_hkdf_sha256.json",\n'
                 '    "committed before the 2026-10-17 scripted extraction run",\n'
                 ")];",
                "const UNPINNED_SOURCES: &[(&str, &str)] = &[];")],
        kill_class="test",
        tests=["every_fixture_agrees_with_the_reviewed_source_digest"],
    ),
    Probe(
        name="dsca2-the-provenance-url-points-at-another-document",
        why="a digest attached to the wrong URL is provenance pointing "
            "somewhere else; document, URL, prose source and filename must "
            "all name one RFC",
        edits=[(FIX7748,
                '"url": "https://www.rfc-editor.org/rfc/rfc7748.txt"',
                '"url": "https://www.rfc-editor.org/rfc/rfc8032.txt"')],
        kill_class="test",
        tests=["the_provenance_url_matches_the_document_it_claims"],
    ),
    # --------------- DISC-A1 / DISC-A2, dr-lab1
    Probe(
        name="disca1-limit-exceeded-stops-collapsing-after-authentication",
        why="The reviewer's second counterexample. LimitExceeded from the plaintext "
            "recheck states the UNPADDED plaintext length, which padding "
            "exists to hide; the same class in framing states the public wire "
            "length. Reporting it as itself post-authentication is the leak",
        edits=[(LABERR,
                "                | Self::LimitExceeded\n",
                "")],
        kill_class="compile",
        marker="LimitExceeded",
    ),
    Probe(
        name="disca1-the-context-free-accessor-returns",
        why="THIS PROBE FOUND A REAL GAP. The module documentation claimed "
            "the context-free accessor had been removed as the enforcement, "
            "and nothing enforced it: adding a `disclosure(self)` back "
            "compiled and passed everything, because an unused method is not "
            "a failure. A source-level absence guard now exists, so this is "
            "a test-class kill rather than a survivor",
        edits=[(LABERR,
                "    pub const fn disclosure_in(self, context: Context) -> Disclosure {",
                "    /// Context-free.\n    #[must_use]\n    pub const fn disclosure(self) -> Disclosure {\n        Disclosure::PublicOnly\n    }\n\n    /// Context-aware.\n    pub const fn disclosure_in(self, context: Context) -> Disclosure {")],
        kill_class="test",
        tests=["no_context_free_disclosure_accessor_exists"],
    ),
    Probe(
        name="disca1-a-state-dependent-class-is-reported-as-itself",
        why="StaleCounter depends on the receiving index, so the same public "
            "frame is stale for one session and fresh for another. Reporting "
            "it distinctly discloses whether this session consumed that index",
        # Anchor updated for the DISC-A1 fail-closed rewrite: `outward_in`
        # now matches on (context, disclosure), so the old single-pattern
        # anchor stopped occurring and the probe reported ANCHOR rather than
        # guarding anything.
        edits=[(LABERR,
                "            (_, Disclosure::MustCollapse) => Self::OUTWARD_AFTER_AUTHENTICATION,",
                "            (_, Disclosure::MustCollapse) => self,")],
        kill_class="test",
        tests=["the_two_disc_a1_counterexamples_now_collapse",
               "the_collapse_is_executable_not_advisory",
               "every_state_dependent_class_is_indistinguishable_outward"],
    ),
    Probe(
        name="disca1-unreachable-is-folded-into-public",
        why="'cannot arise here' and 'safe to report here' are different "
            "statements. Folding them gives an unreachable class an "
            "accidental classification that becomes wrong the moment it is "
            "reachable",
        edits=[(LABERR,
                "                | Self::AuthenticationFailed => Disclosure::Unreachable,",
                "                | Self::AuthenticationFailed => Disclosure::PublicOnly,")],
        kill_class="test",
        tests=["the_framing_context_reveals_only_public_facts",
               "unreachable_is_distinct_from_safe_to_report"],
    ),
    Probe(
        name="disca1-inconsistent-header-is-unreachable-after-authentication-again",
        why="The reviewer's first reproduced witness. `plan_receive` returns this "
            "class from `state.nr()` against `header.pn` on a new DH key, "
            "after the authentication witness is in hand, so the same frame "
            "is refused by one session and accepted by another. Calling it "
            "unreachable there put a receiving-index oracle outward",
        edits=[(LABERR,
                "                // It was `Unreachable` here, and that was false.\n"
                "                | Self::InconsistentHeader\n",
                "                // It was `Unreachable` here, and that was false.\n"),
               (LABERR,
                "                Self::InvalidHeader | Self::InvalidFraming => Disclosure::Unreachable,",
                "                Self::InvalidHeader\n"
                "                | Self::InconsistentHeader\n"
                "                | Self::InvalidFraming => Disclosure::Unreachable,")],
        kill_class="test",
        # `every_state_dependent_class_is_indistinguishable_outward` is NOT
        # named, and the first run of this probe is why: it kept passing under
        # the mutation. That is the fail-closed rule in `outward_in` doing its
        # job — a class judged `Unreachable` after authentication is collapsed
        # anyway, so the misclassification no longer has an outward
        # consequence for this test to see. Only the guards that assert the
        # classification itself catch it, which is exactly the redundancy
        # worth recording rather than papering over.
        tests=["inconsistent_header_collapses_after_authentication",
               "unreachable_is_distinct_from_safe_to_report"],
    ),
    Probe(
        name="disca1-invalid-provider-output-is-a-build-fact-again",
        why="The reviewer's second reproduced witness. `freeze` returns this class "
            "for `!is_ready()`, which is candidate readiness: two sessions "
            "handed the same frame differ because one planned a skip and the "
            "other did not. Nothing about the build differs between them, so "
            "reporting it distinctly discloses receiving state",
        edits=[(LABERR,
                "                | Self::InvalidProviderOutput => Disclosure::MustCollapse,",
                "                => Disclosure::MustCollapse,"),
               (LABERR,
                "                Self::NoProviderAdmitted => Disclosure::PublicOnly,",
                "                Self::InvalidProviderOutput | Self::NoProviderAdmitted => {\n"
                "                    Disclosure::PublicOnly\n"
                "                }")],
        kill_class="test",
        tests=["invalid_provider_output_collapses_after_authentication",
               "every_state_dependent_class_is_indistinguishable_outward"],
    ),
    Probe(
        name="disca1-an-unreachable-class-is-forwarded-outward-again",
        why="the second half of the reviewer's finding: `outward_in` forwarded "
            "`Unreachable` unchanged, so a class judged unreachable after "
            "authentication and in fact reachable reached a caller as "
            "itself. After authentication the fail-closed answer is the "
            "collapsed class",
        edits=[(LABERR,
                "            (Context::PostAuthentication, Disclosure::Unreachable) => {\n"
                "                Self::OUTWARD_AFTER_AUTHENTICATION\n"
                "            }",
                "            (Context::PostAuthentication, Disclosure::Unreachable) => self,")],
        kill_class="test",
        tests=["the_collapse_is_executable_not_advisory"],
    ),
    Probe(
        name="disca2-a-content-dependent-structural-check-is-added",
        why="the whole point of the content-independence sample. A framing "
            "decision that consults the header's bytes makes the "
            "InvalidFraming split an oracle",
        edits=[(LABWIRE,
                "    let (header_bytes, rest) = bytes.split_at(HEADER_LEN);",
                "    if bytes[0] == 0xAA {\n        return Err(LabError::InvalidFraming);\n    }\n    let (header_bytes, rest) = bytes.split_at(HEADER_LEN);")],
        kill_class="test",
        tests=["no_sampled_content_difference_changes_the_structural_classification",
               "the_structural_classification_is_a_function_of_length_over_the_sample",
               "the_tag_and_header_regions_are_not_consulted_structurally"],
    ),
    Probe(
        name="disca2-the-content-sample-is-shrunk-back-to-four-patterns",
        why="The reviewer's finding: four patterns could not catch a check firing on "
            "an unsampled byte pattern, and hers survived at length 176. The "
            "sample's own width must be guarded",
        edits=[(LABWIRE,
                "        for b in 0..=255u8 {",
                "        for b in 0..=0u8 {")],
        kill_class="test",
        tests=["no_sampled_content_difference_changes_the_structural_classification"],
    ),
    Probe(
        name="disca2-the-universal-claim-returns-in-the-name",
        why="DISC-A2 asked for the CLAIM corrected, not merely the sample "
            "widened. A finite sample cannot establish decidability from "
            "length alone, so the wording is part of the fix",
        edits=[(LABWIRE,
                "    fn no_sampled_content_difference_changes_the_structural_classification() {",
                "    fn structural_decoding_is_decidable_from_length_alone() {")],
        kill_class="test",
        tests=["the_bounded_claim_is_stated_as_bounded"],
    ),
    Probe(
        name="disca2-the-demonstration-of-the-samples-limit-is-deleted",
        why="without it the bounded claim reads as a universal one again. "
            "The reviewer asked to 'demonstrate mutant coverage limits', so the "
            "demonstration itself is load-bearing",
        edits=[(LABWIRE,
                "    fn the_sample_cannot_catch_every_content_dependence() {",
                "    fn disabled_demonstration() {")],
        kill_class="test",
        tests=["the_bounded_claim_is_stated_as_bounded"],
    ),
]


def failed_test_names(out: str) -> set[str]:
    """Bare names of every test cargo reported as FAILED.

    Unit tests print module-qualified (`primitives::aead::tests::name`) while
    integration tests print bare, so a probe naming a lib test by its bare
    name matched nothing and was reported as "did not fail". The last path
    segment is what probes name, so that is what is compared.
    """
    names: set[str] = set()
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("test ") or not line.endswith("FAILED"):
            continue
        middle = line[len("test "):].rsplit("...", 1)[0].strip()
        names.add(middle.rsplit("::", 1)[-1])
    return names


def run_suite() -> tuple[int, str]:
    proc = subprocess.run(
        # `--no-fail-fast` is load-bearing: without it cargo stops after the
        # first failing target, so a probe whose named test lives in a later
        # target is reported as "did not fail" when in truth it never ran.
        # That misread eight probes before it was found.
        # Both crates: the secret-boundary and inventory guards live in
        # oqulta-secure-core, the disclosure and wire-property guards in
        # oqulta-dr-lab1. `--workspace` runs them in one invocation so a
        # probe in either crate is seen.
        ["cargo", "test", "--no-fail-fast", "--workspace", "--all-features",
         "--lib",
         "--test", "secret_boundary", "--test", "misuse_resistance",
         "--test", "reachable_errors", "--test", "vector_provenance",
         "--test", "transcript_replay",
         "--test", "disclosure_boundary",
         # The DISC-A1 reachability witnesses and the fail-closed projection
         # guards live here. Without this target the probes below name tests
         # that never run, which the runner correctly reports as WRONG-TEST.
         "--test", "disclosure_reachability",
         "--test", "receive_binding"],
        cwd=REPO, capture_output=True, text=True, timeout=900,
    )
    return proc.returncode, proc.stdout + proc.stderr


def main() -> int:
    touched = sorted({path for p in PROBES for path, _, _ in p.edits})
    originals = {path: path.read_bytes() for path in touched}

    def restore() -> None:
        for path, data in originals.items():
            path.write_bytes(data)

    print("baseline: the suite must pass before anything is mutated")
    code, out = run_suite()
    if code != 0:
        print("BASELINE FAILED -- not running probes\n" + out[-4000:])
        return 2
    passed = [ln for ln in out.splitlines() if "test result:" in ln]
    print("  " + "; ".join(passed))

    results: list[tuple[str, str, str]] = []
    try:
        for probe in PROBES:
            for path, old, new in probe.edits:
                text = path.read_text(encoding="utf-8")
                if text.count(old) != 1:
                    results.append((probe.name, "ANCHOR",
                                    f"{path.name}: anchor occurs "
                                    f"{text.count(old)} times, expected 1"))
                    break
                path.write_text(text.replace(old, new, 1), encoding="utf-8")
            else:
                code, out = run_suite()
                compiled = "could not compile" not in out and "error[E" not in out
                if probe.expect == "survives":
                    if code == 0:
                        verdict, detail = "SURVIVED-AS-EXPECTED", probe.why
                    else:
                        verdict = "UNEXPECTED-KILL"
                        detail = ("this mutation was expected to be absorbed "
                                  "by the other half of the classifier")
                elif code == 0:
                    verdict, detail = "SURVIVED", "the suite still passes"
                elif probe.kill_class == "compile":
                    if probe.marker in out:
                        verdict, detail = "KILLED", f"compile error names {probe.marker!r}"
                    else:
                        verdict, detail = "WRONG-MARKER", f"{probe.marker!r} absent from output"
                elif not compiled:
                    verdict, detail = ("MISATTRIBUTED",
                                       "killed by the compiler, not by the named test")
                else:
                    failed = failed_test_names(out)
                    missing = [t for t in probe.tests if t not in failed]
                    if missing:
                        verdict = "WRONG-TEST"
                        detail = "did not fail: " + ", ".join(missing)
                    else:
                        verdict = "KILLED"
                        detail = "failed: " + ", ".join(probe.tests)
                results.append((probe.name, verdict, detail))
            restore()
            print(f"  {results[-1][1]:<14} {probe.name}")
    finally:
        restore()
        for path, data in originals.items():
            assert path.read_bytes() == data, f"restore failed for {path}"

    print("\nrestore verified for all %d files\n" % len(originals))
    width = max(len(n) for n, _, _ in results)
    bad = []
    for name, verdict, detail in results:
        print(f"{verdict:<14} {name:<{width}}  {detail}")
        if verdict not in ("KILLED", "SURVIVED-AS-EXPECTED"):
            bad.append(name)

    killed = sum(1 for _, v, _ in results if v == "KILLED")
    expected_survivors = sum(1 for _, v, _ in results if v == "SURVIVED-AS-EXPECTED")
    print(f"\n{killed} killed, {expected_survivors} survived as expected, "
          f"{len(bad)} unresolved, of {len(results)} probes")
    if bad:
        print("NOT KILLED (each is a real finding about the guards):")
        for name in bad:
            print(f"  - {name}")
        return 1
    print("every probe resolved as declared: each kill came from the guard "
          "that claims to catch it")
    return 0


if __name__ == "__main__":
    sys.exit(main())
