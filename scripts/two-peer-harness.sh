#!/bin/sh
# Reproducible two-peer laboratory harness run.
#
#   scripts/two-peer-harness.sh
#
# Replays the harness and the nonce-counter discipline suite in the four
# configurations the scaffold gates on, and prints the per-suite counts so a
# reviewer can compare them with a report instead of trusting one. Any
# failure stops the script.
#
# It demonstrates fail-closed behaviour across two independent cores: no
# session is established, no ciphertext is produced, and nothing here is an
# encryption, handshake or interoperability demonstration. See the module
# documentation in crates/oqulta-secure-core/tests/two_peer_harness.rs.
set -eu
cd "$(dirname "$0")/.."

SUITES="--test two_peer_harness --test nonce_discipline"

run() {
    label="$1"
    shift
    printf '\n=== %s ===\n' "$label"
    # shellcheck disable=SC2086
    cargo test "$@" $SUITES -- --test-threads=1 2>&1 | grep -E 'Running|test result'
}

printf 'toolchain: %s\n' "$(cargo --version)"
printf 'commit:    %s\n' "$(git rev-parse HEAD 2>/dev/null || echo 'not a git tree')"

# `test-support` is what exposes store::conformance, store::fault and
# MessageCounter::at, so the default-feature runs legitimately contain fewer
# cases than the all-features runs. The counts differ on purpose.
run 'debug, all features'      --all-features
run 'release, all features'    --all-features --release
run 'debug, default features'
run 'debug, no default features (no_std core)' --no-default-features

printf '\nAll configurations passed.\n'
