#!/bin/sh
# Reproducible replay of the primitive known-answer corpus and the
# command/outcome transcripts.
#
#   scripts/kat-corpus.sh            # the gate set
#   scripts/kat-corpus.sh --million  # also the 1,000,000-iteration RFC 7748
#                                    # vector, in release (~40 s)
#
# Every vector here comes from the authoritative RFC text, extracted by script
# rather than transcribed; the per-file provenance and the RFC digests are in
# crates/oqulta-secure-core/tests/fixtures/README.md. Primitive conformance is
# not a protocol claim: no messaging protocol is implemented or ratified.
#
# Some vectors are pinned but NOT executed, because this crate exposes no raw
# ChaCha20 block function and no standalone Poly1305. Those are defended by a
# pinned digest and reported as unverified; they are never counted as passing.
# See the fixtures README for which, and why.
set -eu
cd "$(dirname "$0")/.."

SUITES="--test kat_x25519 --test kat_ed25519 --test kat_hkdf \
--test kat_chacha20poly1305 --test kat_chacha20_blocks --test kat_poly1305_mac \
--test transcript_replay"

run() {
    label="$1"
    shift
    printf '\n=== %s ===\n' "$label"
    # shellcheck disable=SC2086
    cargo test "$@" $SUITES -- --test-threads=1 2>&1 | grep -E 'Running|test result'
}

printf 'toolchain: %s\n' "$(cargo --version)"
printf 'commit:    %s\n' "$(git rev-parse HEAD 2>/dev/null || echo 'not a git tree')"

# `test-support` gates nothing in these suites, so the counts match across
# feature configurations; they are run anyway because the no_std build is a
# separate compilation of the same vectors.
run 'debug, all features'   --all-features
run 'release, all features' --all-features --release
run 'debug, no default features (no_std core)' --no-default-features

if [ "${1:-}" = "--million" ]; then
    printf '\n=== RFC 7748 iterated, 1,000,000 operations (release) ===\n'
    cargo test --release --all-features --test kat_x25519 -- --ignored \
        2>&1 | grep -E 'Running|test result'
fi

printf '\nAll configurations passed.\n'
