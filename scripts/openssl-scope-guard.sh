#!/usr/bin/env bash
# Fails unless vendored OpenSSL is confined to SQLCipher (decided 23 Oct 2026).
# Two checks, for every target with all features:
#  1. no MLS / message-crypto crate appears anywhere in openssl-sys's inverted dependency tree;
#  2. in the whole workspace, the only crate that depends on openssl-sys is libsqlite3-sys
#     (deny.toml `wrappers` says the same; this makes it visible in CI on its own).
#
# Usage (from the repo root): scripts/openssl-scope-guard.sh
set -euo pipefail
cd "$(dirname "$0")/.."
MLS_CRATES=(securecore-core openmls openmls_rust_crypto openmls_basic_credential hpke-rs hpke-rs-rust-crypto)
fail=0
# Everything that depends on openssl-sys, at any depth (the inverted tree). cargo errors fail the guard
# (set -e): an earlier version discarded them and so passed without checking.
inverted=$(cargo tree --workspace --all-features --target all -e normal,build -i openssl-sys --prefix none --format '{p}' \
  | awk '{print $1}' | sort -u)
[ -n "$inverted" ] || { echo "openssl scope guard: empty dependency graph (cargo tree failed?)" >&2; exit 1; }
for c in "${MLS_CRATES[@]}"; do
  if grep -qx "$c" <<<"$inverted"; then
    echo "openssl scope guard: $c depends (transitively) on OpenSSL" >&2
    fail=1
  fi
done
parents=$(cargo tree --workspace --all-features --target all -e normal,build -i openssl-sys --depth 1 --prefix none --format '{p}' \
  | awk '{print $1}' | sort -u | grep -vx openssl-sys || true)
if [ "$parents" != "libsqlite3-sys" ]; then
  echo "openssl scope guard: openssl-sys is depended on by: ${parents:-<nothing>} (expected only libsqlite3-sys)" >&2
  fail=1
fi
[ "$fail" -eq 0 ] && echo "openssl scope guard ok: OpenSSL only under libsqlite3-sys (SQLCipher); ${#MLS_CRATES[@]} MLS crates free of it"
exit "$fail"
