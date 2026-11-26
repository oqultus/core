#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Run the SecureCore core's own Rust test suites on the iOS runtime: the test
# binaries are cross-compiled for aarch64-apple-ios-sim and executed inside a
# booted iOS simulator with `simctl spawn`. Same tests as on the host and in
# Android's evidence (securecore-store/tests/two_device.rs and securecore-ffi/
# tests/adversarial.rs: PQ exchange,
# restart, identity substitution, classical-suite refusal, replay/tamper/
# misroute/oversize fail-closed, relay challenge domain separation).
#
# Usage: ios/run-core-tests-on-simulator.sh <simulator udid>
set -euo pipefail

SIM="${1:?simulator udid}"
HERE="$(cd "$(dirname "$0")" && pwd)"
WS="$(cd "$HERE/.." && pwd)"
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-15.1}"

xcrun simctl boot "$SIM" 2>/dev/null || true
xcrun simctl bootstatus "$SIM" -b >/dev/null

cd "$WS"
echo "workspace_commit=$(git rev-parse HEAD)"
echo "repo_dirty_files=$(git status --porcelain | wc -l | tr -d ' ')"
xcrun simctl list devices -j | python3 -I -c '
import json, sys
for runtime, devs in json.load(sys.stdin)["devices"].items():
    for d in devs:
        if d["udid"] == sys.argv[1]:
            print("simulator=%s runtime=%s" % (d["name"], runtime.rsplit(".", 1)[-1]))
' "$SIM"
echo "rustc=$(rustc -V)"
bins="$(cargo test --release --locked --target aarch64-apple-ios-sim \
          -p securecore-core -p securecore-store -p securecore-ffi --no-run --message-format=json |
        python3 -I -c '
import json, sys
for line in sys.stdin:
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("reason") == "compiler-artifact" and m.get("executable") and m["profile"]["test"]:
        print(m["executable"])
')"
[[ -n "$bins" ]] || { echo "no test binaries built" >&2; exit 1; }

fail=0
while IFS= read -r b; do
  echo "=== $(basename "$b")"
  xcrun simctl spawn "$SIM" "$b" --test-threads 1 || fail=1
done <<< "$bins"
echo "exit=$fail"
exit "$fail"
