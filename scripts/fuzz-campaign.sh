#!/usr/bin/env bash
# Run every cargo-fuzz target for a bounded time and write a campaign record
# (target, duration, corpus, crashes).
#
# Usage (from the repo root):
#   scripts/fuzz-campaign.sh <seconds-per-target> [record-dir]
#
# The target list comes from `cargo fuzz list`, so a new harness is fuzzed
# without anyone editing the script. The record is written to
# <record-dir>/fuzz-campaign.md and .json (default: fuzz/campaign-record/),
# and names the commit, toolchain, per-target executions, corpus size before
# and after, and every crash/leak/timeout artifact. The script exits non-zero
# if any target failed or left an artifact, after running all targets.
#
# The same script runs short smoke runs and long local campaigns (e.g. `scripts/fuzz-campaign.sh 3600` on a workstation),
# so a release-candidate campaign is reproducible from a clean checkout.
#
# The target list from `cargo fuzz list` must equal fuzz/fuzz_targets/*.rs, or
# the script fails without fuzzing. MAX_TOTAL_SECONDS (optional) refuses a
# campaign that would not finish inside the caller's timeout.
#
# Needs the nightly toolchain named in FUZZ_TOOLCHAIN (default below) and
# cargo-fuzz.
set -uo pipefail

cd "$(dirname "$0")/.."
SECS=${1:?usage: scripts/fuzz-campaign.sh <seconds-per-target> [record-dir]}
[[ "$SECS" =~ ^[0-9]+$ && "$SECS" -gt 0 ]] || { echo "seconds-per-target must be a positive integer" >&2; exit 2; }
OUT=${2:-fuzz/campaign-record}
TOOLCHAIN=${FUZZ_TOOLCHAIN:-nightly-2026-10-09}
TARGET_TRIPLE=x86_64-unknown-linux-gnu
mkdir -p "$OUT"

# The target is pinned: on the hosted runner cargo-fuzz resolved to
# x86_64-unknown-linux-musl, where the sanitizer cannot link against the
# static libc (run 37994593510). libFuzzer wants the glibc target.
cargo "+$TOOLCHAIN" fuzz build --target "$TARGET_TRIPLE" || exit 2

commit=$(git rev-parse HEAD 2>/dev/null || echo unknown)
rustc_v=$(rustc "+$TOOLCHAIN" -V)
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
rows=()
status=0

count_files() { [[ -d "$1" ]] && find "$1" -type f | wc -l | tr -d ' ' || echo 0; }

# The target list must be non-empty and must match the harness files exactly,
# so a broken `cargo fuzz list` can never yield a PASS that fuzzed nothing.
targets=$(cargo "+$TOOLCHAIN" fuzz list) || { echo "cargo fuzz list failed" >&2; exit 2; }
files=$(cd fuzz/fuzz_targets && ls -1 ./*.rs | sed 's|^\./||; s|\.rs$||' | sort)
if [[ -z "$targets" || "$(echo "$targets" | sort)" != "$files" ]]; then
  echo "fuzz target list does not match fuzz/fuzz_targets/*.rs:" >&2
  diff <(echo "$targets" | sort) <(echo "$files") >&2
  exit 2
fi
n_targets=$(echo "$targets" | wc -l | tr -d ' ')

# A campaign that cannot finish inside the caller's time budget would be
# killed before it writes its record; refuse it up front instead.
if [[ -n "${MAX_TOTAL_SECONDS:-}" ]] && (( SECS * n_targets > MAX_TOTAL_SECONDS )); then
  echo "$SECS s x $n_targets targets exceeds MAX_TOTAL_SECONDS=$MAX_TOTAL_SECONDS" >&2
  exit 2
fi

for t in $targets; do
  # Committed seed inputs (fuzz/seeds/<target>/, real MLS messages for the
  # SecureCore targets) are copied into the working corpus before the run.
  if [[ -d "fuzz/seeds/$t" ]]; then
    mkdir -p "fuzz/corpus/$t" && cp -n "fuzz/seeds/$t"/* "fuzz/corpus/$t/"
  fi
  # MLS messages on the post-quantum suite exceed 4 KiB (a Welcome is ~5.6 KiB).
  max_len=4096
  [[ "$t" == mls_* ]] && max_len=16384
  before=$(count_files "fuzz/corpus/$t")
  log="$OUT/$t.log"
  cargo "+$TOOLCHAIN" fuzz run --target "$TARGET_TRIPLE" "$t" -- \
    -max_total_time="$SECS" -max_len="$max_len" -timeout=10 -rss_limit_mb=2048 \
    -print_final_stats=1 >"$log" 2>&1
  rc=$?
  after=$(count_files "fuzz/corpus/$t")
  runs=$(grep -oE '^stat::number_of_executed_units: *[0-9]+' "$log" | grep -oE '[0-9]+$' || true)
  artifacts=$(find "fuzz/artifacts/$t" -type f 2>/dev/null | sort | tr '\n' ' ')
  [[ $rc -ne 0 || -n "$artifacts" ]] && status=1
  echo "== $t exit=$rc runs=${runs:-?} corpus=$before->$after artifacts=[${artifacts% }]"
  rows+=("$t|$rc|${runs:-}|$before|$after|${artifacts% }")
done

finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)
python3 -I - "$OUT" "$commit" "$rustc_v" "$started" "$finished" "$SECS" "$status" "${rows[@]}" <<'PY'
import json, sys
out, commit, rustc, started, finished, secs, status, *rows = sys.argv[1:]
targets = []
for r in rows:
    t, rc, runs, before, after, arts = r.split("|")
    targets.append({
        "target": t, "exit_code": int(rc),
        "executions": int(runs) if runs else None,
        "corpus_before": int(before), "corpus_after": int(after),
        "artifacts": arts.split() if arts else [],
    })
rec = {
    "commit": commit, "toolchain": rustc, "seconds_per_target": int(secs),
    "started_utc": started, "finished_utc": finished,
    "result": "PASS" if status == "0" else "FAIL", "targets": targets,
}
with open(f"{out}/fuzz-campaign.json", "w") as f:
    json.dump(rec, f, indent=2)
with open(f"{out}/fuzz-campaign.md", "w") as f:
    f.write(f"# Fuzz campaign record\n\n- commit: `{commit}`\n- toolchain: `{rustc}`\n"
            f"- duration: {secs} s per target\n- started: {started}\n- finished: {finished}\n"
            f"- result: **{rec['result']}**\n\n"
            "| target | exit | executions | corpus before → after | artifacts |\n|---|---|---|---|---|\n")
    for t in targets:
        f.write(f"| `{t['target']}` | {t['exit_code']} | {t['executions'] if t['executions'] is not None else '?'} | "
                f"{t['corpus_before']} → {t['corpus_after']} | {', '.join(t['artifacts']) or 'none'} |\n")
print(open(f"{out}/fuzz-campaign.md").read())
PY
exit $status
