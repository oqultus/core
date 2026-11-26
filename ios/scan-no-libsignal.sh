#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Fail if any built iOS artifact contains libsignal. Scans every Mach-O and
# static library under the given paths (an .app, an .xcframework, a .a) for
# libsignal's FFI/JNI/Swift symbol prefixes and identifying strings.
#
# Usage: ios/scan-no-libsignal.sh <path>...
# Exit: 0 clean, 1 libsignal found, 2 nothing to scan.
set -euo pipefail

[[ $# -gt 0 ]] || { echo "usage: $0 <path>..." >&2; exit 2; }

# signal_ffi / LibSignalClient / libsignal_* are libsignal's; the anchors keep
# compiler-rt's atomic_signal_fence and libc signal() out of the match. The
# match is case-insensitive.
PATTERN='(^|[^a-z_])(libsignal|signal_ffi|LibSignalClient|SignalCoreKit|org[./_]signal|_signal_(error|free|identitykey|privatekey|publickey|session|sealed|pre_key|kyber))'

scanned=0
found=0
while IFS= read -r -d '' f; do
  case "$(file -b "$f")" in
    *Mach-O*|*ar\ archive*|*current\ ar\ archive*) ;;
    *) continue ;;
  esac
  scanned=$((scanned + 1))
  echo "scanned $(shasum -a 256 "$f" | awk '{print $1}') ${f#"$PWD"/}"
  hits="$( { nm -a "$f" 2>/dev/null; strings -a "$f" 2>/dev/null; } | grep -iE "$PATTERN" | sort -u | head -5 || true)"
  if [[ -n "$hits" ]]; then
    found=1
    echo "LIBSIGNAL FOUND in $f:"
    echo "$hits" | sed 's/^/  /'
  fi
done < <(find "$@" -type f -print0)

echo "scanned=$scanned binaries"
[[ $scanned -gt 0 ]] || exit 2
if [[ $found -eq 0 ]]; then
  echo "no libsignal"
fi
exit "$found"
