#!/usr/bin/env bash
# Fails if a crate that .cargo/audit.toml treats as "lock-only" (present in
# Cargo.lock, never compiled) is in the resolved dependency graph of the
# workspace for any target with all features. This is what makes those
# audit exceptions safe: the moment one becomes real, CI fails.
#
# Usage (from the repo root): scripts/lock-only-guard.sh
set -euo pipefail
cd "$(dirname "$0")/.."
LOCK_ONLY=(libcrux-hmac-drbg libcrux-kem openmls_libcrux_crypto hpke-rs-libcrux basic-toml uniffi_bindgen)
graph=$(cargo tree --workspace --all-features --target all -e normal,build,dev --prefix none --format '{p}' | awk '{print $1}' | sort -u)
fail=0
for c in "${LOCK_ONLY[@]}"; do
  if grep -qx "$c" <<<"$graph"; then
    echo "lock-only guard: $c is in the compiled graph; its audit exception no longer holds" >&2
    fail=1
  fi
done
[ "$fail" -eq 0 ] && echo "lock-only guard ok (${#LOCK_ONLY[@]} crates absent from the compiled graph)"
exit "$fail"
