#!/usr/bin/env bash
# HR#1 evidence: fail if an APK contains any trace of libsignal — a native library, a Java/Kotlin
# package, or a symbol/string naming it. Usage: scripts/no-libsignal-scan.sh <apk> [<apk>...]
#
# Checked, case-insensitively, over every entry name and over the strings of every classes*.dex
# and lib/*/*.so: "libsignal", "org/signal/", "org.signal.", "signal_jni", "SignalProtocol",
# "com/pcm/signal" (the legacy app's libsignal bridge). Prints the matches and exits 1 on any hit.
set -euo pipefail
[ "$#" -ge 1 ] || { echo "usage: $0 <apk>..." >&2; exit 2; }
pattern='libsignal|org/signal/|org\.signal\.|signal_jni|signalprotocol|com/pcm/signal'
status=0
for apk in "$@"; do
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  unzip -q -o "$apk" -d "$tmp"
  hits=0
  if (cd "$tmp" && find . -type f | grep -Ei "$pattern"); then hits=1; fi
  while IFS= read -r -d '' f; do
    if strings -a "$f" | grep -Eiq "$pattern"; then
      echo "match in ${f#"$tmp"/}:"; strings -a "$f" | grep -Ei "$pattern" | sort -u | head -20
      hits=1
    fi
  done < <(find "$tmp" -type f \( -name 'classes*.dex' -o -name '*.so' \) -print0)
  n_dex=$(find "$tmp" -name 'classes*.dex' | wc -l); n_so=$(find "$tmp" -name '*.so' | wc -l)
  if [ "$hits" -eq 0 ]; then
    echo "no-libsignal scan PASS: $apk ($n_dex dex, $n_so native libs, sha256 $(sha256sum "$apk" | cut -c1-64))"
  else
    echo "no-libsignal scan FAIL: $apk"; status=1
  fi
  rm -rf "$tmp"; trap - EXIT
done
exit "$status"
