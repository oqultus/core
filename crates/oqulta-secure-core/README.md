# `oqulta-secure-core` — earlier scaffold (legacy, non-shipping)

**Not part of the shipped library.** `securecore-ffi`, the crate the Android and
iOS bindings are built from, does not depend on this crate. It is kept because
its primitives, envelope framing, known-answer tests and secret-boundary tests
are still useful references, and because removing it would lose that history.

It predates the decision to build the core on MLS (OpenMLS); the shipped
profile lives in `securecore-core` and `securecore-store`. Several comments and
tests refer to numbered internal design records (for example design record 04,
design record 06) and to review-finding labels (SB-A1, DSC-A2, KW-01 and so on).
Those records are not published; the labels name the finding a
test guards against. The legacy coverage map is
[`docs/threat-model-crosswalk.md`](../../docs/threat-model-crosswalk.md); the
threat model for the shipped core is
[`docs/THREAT-MODEL.md`](../../docs/THREAT-MODEL.md).

## Removed: SC-03 differential script

An earlier `scripts/differential-sc03.sh` compared this crate's SC-03
structural parser with an independent Python model kept in a separate,
internal repository. It could not run from this repository alone, so it was
removed. The SC-03 fixtures and their tests (`tests/sc03_contract.rs`) remain
and run with `cargo test --workspace`.
