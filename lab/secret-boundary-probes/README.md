# secret-boundary-probes

Mutation probes for `crates/oqulta-secure-core/tests/secret_boundary.rs`.

```
python3 lab/secret-boundary-probes/run.py
```

## Why this exists

`tests/secret_boundary.rs` asserts that no secret-bearing type leaks through
`Debug`, that each erases on drop, that the reviewed inventory of such types
is complete, and that malformed or absent key material is refused. Those are
assertions about absence, and an assertion about absence is the easiest kind
to write so that it can never fail.

Two defects found on 2026-10-18 are the reason the file exists at all:

* `WrappedKey` derived `Debug`, so any `{:?}` printed the complete at-rest
  wrapped form of a private key as a decimal byte list.
* `DhKeyPair` did not erase its X25519 scalar on drop, because
  `x25519_dalek::StaticSecret` ships `Zeroize` with no `Drop` of its own and
  leaves the derive to its consumer — the opposite of `ed25519_dalek`.

Both were present while the whole suite was green. So the guards are probed
rather than trusted.

## Kill classes

A probe is KILLED only when cargo exits non-zero **and** the kill is of the
class the probe declares:

| class | requirement |
| --- | --- |
| `test` | the build succeeds and every named test appears as `FAILED` |
| `compile` | the build fails and the declared marker appears in the output |

The distinction is the point. A compile error is a real kill, but it is the
compiler that killed the probe, not the test that claims to. A probe killed by
a compile error while declaring class `test` is reported as `MISATTRIBUTED`,
not as a pass — that check caught two probes crediting the wrong guard, and
`error-gains-an-inline-key-variant` is now recorded honestly as a compile-class
kill by the exhaustive matches in `error.rs`, which is a stronger guarantee
than the size bound the probe was originally written to exercise.

## Coverage

30 probes: **28 killed, 2 expected survivors, 0 unresolved.** They span the
secret boundary (`tests/secret_boundary.rs`), the nonce/counter discipline in
`primitives::aead`, and the `KeyWrap` conformance contract in
`primitives::wrap_conformance`.

Five of them are the witnesses the reviewer required for SB-A1: a
fixed-size `[u8; 32]` holder, a secret reached only through a new alias, a
secret two wrappers deep, removal of a reviewed inventory item, and drift in
`Record`'s field shape.

## What the campaign found

Three probes survived their first run, and each was a real gap:

1. **`no_secret_bearing_type_reaches_debug_through_a_derive` was blind to
   `WrappedKey`** — the one type that actually leaked. Its classifier matched
   secret *type names* only, and `WrappedKey`'s fields are `KeyKind` and
   `Vec<u8>`, neither of which is one. The completeness test used a second,
   broader classifier, so the stricter guard was the weaker one. Both now
   share a single `holds_secret_material`, which is why the probe kills both
   tests today.
2. **The two guards disagreed about what "secret-bearing" means**, with
   different anti-vacuity floors (4 and 6). One classifier, one floor
   (`MIN_CLASSIFIED`).
3. **`errors_cannot_carry_key_material` could not be probed as written** —
   adding a variant to `Error` fails to compile. Split into a compile-class
   probe for the enum and `error-size-bound-is-live`, which tightens the
   threshold to prove the size assertion is evaluated rather than trivially
   true.

Two more rounds of findings came from running it against the SB-A1 rewrite and
the nonce/counter and KeyWrap slice:

4. **The runner itself mis-read eight probes.** `cargo test` stops after the
   first failing target, so a probe whose named test lived in a later target
   was reported as "did not fail" when it had never run. Fixed with
   `--no-fail-fast`.
5. **And mis-read one more.** Unit tests print module-qualified
   (`primitives::aead::tests::name`) while integration tests print bare, so a
   probe naming a lib test by its bare name matched nothing. The runner now
   compares last path segments.
6. **`Commit` was listed as having no `Debug`.** It has a manual redacting one
   at `store/mod.rs:248`. The policy check caught the inventory error.
7. **Classification by type name** let a `#[cfg(test)]` shim named
   `LoseAckOnce` taint the shipped `store::conformance::LoseAckOnce`.
   Declarations are now classified by their own fields.

### Predictions recorded as wrong

Both expected survivors exist because I predicted something load-bearing that
is not, and deleting the probe would have hidden that:

* `half-the-classifier-is-blinded` — I expected the payload-hint half to
  absorb the loss of the type-name half. It does not: the anti-vacuity floor
  catches it first. So the floor, not the redundancy, is what makes a blinded
  classifier visible — which means lowering it silently weakens every
  structural guard here.
* `the-cross-wrapper-case-loses-its-control` — I expected the reverse-direction
  control to be what catches two wrappers sharing a key. It is not: the case's
  first assertion already fails, because `mine.unwrap(&foreign)` succeeds. The
  control only improves the message.

## Safety

Every mutated file is captured as bytes before the run, restored in a
`finally`, and the restore is asserted byte-for-byte. The runner mutates only
the five files it names and never touches git state. Mutating a file updates
its mtime, so cargo rebuilds — a stale test binary would otherwise report the
unmutated result, which is how an earlier campaign in this crate produced a
run of false survivors.
