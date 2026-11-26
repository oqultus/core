#!/usr/bin/env bash
# Security-lint ratchet for SecureCore library code (release criterion 1).
#
# Runs Clippy over the library targets (not tests, examples or fuzzers) with
# extra security-relevant lints enabled as warnings, counts the hits per
# (crate, lint), and compares them with clippy-security-baseline.txt:
#
#   * a count above its baseline fails the run (new panic paths, unchecked
#     indexing or arithmetic, lossy casts, debug output ... in library code);
#   * a lint that is at zero must stay at zero;
#   * a count below its baseline passes, and the script asks for the baseline
#     to be lowered in the same PR so the improvement is locked in.
#
# Inline `#[allow]`/`#[expect]` attributes or `[lints.clippy]` entries that
# would silence a ratcheted lint are refused before counting.
#
# The crates' own [lints] tables and `-D warnings` in CI already deny
# clippy::all and unsafe code; this script covers the restriction lints that
# the existing code base does not yet satisfy everywhere.
#
# Usage (from the repo root):
#   scripts/clippy-security-ratchet.sh            # check against the baseline
#   scripts/clippy-security-ratchet.sh --update   # rewrite the baseline
#
# Lowering the baseline is always allowed. Raising it is a reviewed decision:
# the PR must say why, and a reviewer who did not author it must accept it.
set -euo pipefail

cd "$(dirname "$0")/.."
BASELINE=clippy-security-baseline.txt

LINTS=(
  # panics reachable from untrusted input
  unwrap_used expect_used panic unreachable todo unimplemented
  indexing_slicing string_slice
  # arithmetic and conversions
  arithmetic_side_effects as_conversions cast_possible_truncation
  cast_sign_loss cast_possible_wrap float_arithmetic
  # secret lifetime, process control, output channels
  mem_forget exit dbg_macro print_stdout print_stderr
  # unsafe hygiene (unsafe is forbidden; this keeps the lint armed)
  undocumented_unsafe_blocks
  large_stack_arrays
)

args=()
for l in "${LINTS[@]}"; do args+=(-W "clippy::$l"); done

# An inline #[allow]/#[expect] (or a [lints.clippy] entry) silences a lint
# passed with -W, so such hits would never be counted. Refuse any attribute or
# manifest entry that names a ratcheted lint, or the groups that contain them.
python3 -I - "${LINTS[*]}" <<'PY' || exit 1
import pathlib, re, sys
names = set(sys.argv[1].split()) | {"restriction", "pedantic"}
# Every attribute (one level of nested brackets), including
# cfg_attr(..., allow(...)), that allows or expects something.
attr = re.compile(r"#!?\[((?:[^\[\]]|\[[^\]]*\])*)\]", re.S)
bad = []
for f in sorted(pathlib.Path("crates").glob("*/src/**/*.rs")):
    text = f.read_text()
    for m in attr.finditer(text):
        # Normalise: drop comments and all whitespace, so spellings such as
        # `clippy :: unwrap_used` or `allow /* x */ (` are matched too.
        body = re.sub(r"/\*.*?\*/|//[^\n]*", "", m.group(1), flags=re.S)
        body = re.sub(r"\s+", "", body)
        if not re.search(r"\b(?:allow|expect)\(", body):
            continue
        # `allow(warnings)` silences every -W lint at once.
        if re.search(r"(?<![:\w])warnings\b", body):
            bad.append(f"{f}:{text.count(chr(10), 0, m.start()) + 1}: allow/expect(warnings)")
        for lint in re.findall(r"clippy::(\w+)", body):
            if lint in names:
                bad.append(f"{f}:{text.count(chr(10), 0, m.start()) + 1}: clippy::{lint}")
# Manifests are parsed as TOML, so quoted keys ("clippy::x", "unwrap_used")
# and table forms ({ level = "allow" }) are all seen.
import tomllib
def level(v):
    return v.get("level") if isinstance(v, dict) else v
for f in [pathlib.Path("Cargo.toml"), *sorted(pathlib.Path("crates").glob("*/Cargo.toml"))]:
    doc = tomllib.loads(f.read_text())
    tables = [doc.get("lints", {}), doc.get("workspace", {}).get("lints", {})]
    for t in tables:
        for key, v in t.get("clippy", {}).items():
            lint = key.removeprefix("clippy::")
            if lint in names and level(v) in ("allow", "expect"):
                bad.append(f"{f}: [lints.clippy] {key} = {level(v)}")
for b in bad:
    print(f"FAIL ratcheted lint silenced: {b}")
if bad:
    print("Remove the allow/expect, or justify it in the PR and have it reviewed (then extend this check's exemptions).")
    sys.exit(1)
PY

# Force Clippy to re-check the workspace members so every diagnostic is
# emitted (cargo replays cached diagnostics, but be explicit).
touch crates/*/src/lib.rs

current=$(mktemp)
trap 'rm -f "$current"' EXIT

# The output must be RUSTFLAGS-independent: -D warnings would turn the first
# hit into an error and stop the count, so it is cleared for this run only.
RUSTFLAGS="" cargo clippy --workspace --lib --all-features --message-format=json --quiet -- "${args[@]}" \
  | python3 -I -c '
import collections, json, sys
lints = sys.argv[1].split()
# Library targets, whatever crate-type they declare.
LIB_KINDS = {"lib", "rlib", "dylib", "cdylib", "staticlib"}
crates = set()
counts = collections.Counter()
for line in sys.stdin:
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("reason") != "compiler-message":
        continue
    target = m["target"]["name"]
    if not LIB_KINDS & set(m["target"]["kind"]):
        continue
    crates.add(target)
    code = (m["message"].get("code") or {}).get("code") or ""
    if code.startswith("clippy::") and code[8:] in lints and m["message"]["spans"]:
        counts[(target, code[8:])] += 1
# Every workspace library gets a row for every lint, zeros included.
import subprocess
meta = json.loads(subprocess.check_output(["cargo", "metadata", "--no-deps", "--format-version", "1"]))
for p in meta["packages"]:
    for t in p["targets"]:
        if LIB_KINDS & set(t["kind"]):
            crates.add(t["name"])
for c in sorted(crates):
    for l in sorted(lints):
        print(f"{c} {l} {counts[(c, l)]}")
' "${LINTS[*]}" > "$current"

if [[ "${1:-}" == "--update" ]]; then
  {
    echo "# SecureCore security-lint baseline: <crate> <clippy lint> <max hits in library code>."
    echo "# Generated by scripts/clippy-security-ratchet.sh --update. Counts may only go down."
    cat "$current"
  } > "$BASELINE"
  echo "baseline written to $BASELINE"
  exit 0
fi

python3 -I - "$BASELINE" "$current" <<'PY'
import sys
def load(path):
    out = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            c, l, n = line.split()
            out[(c, l)] = int(n)
    return out
base, cur = load(sys.argv[1]), load(sys.argv[2])
worse, better = [], []
for key, n in sorted(cur.items()):
    b = base.get(key)
    if b is None:
        # A crate or lint the baseline has never seen starts at zero.
        b = 0
    if n > b:
        worse.append((key, b, n))
    elif n < b:
        better.append((key, b, n))
for (c, l), b, n in worse:
    print(f"FAIL {c} clippy::{l}: {n} > baseline {b}")
for (c, l), b, n in better:
    print(f"improved {c} clippy::{l}: {n} < baseline {b} (lower the baseline with --update)")
total = sum(cur.values())
print(f"security-lint hits in library code: {total} (baseline {sum(base.values())})")
if worse:
    print("Security-lint ratchet failed: library code gained the hits listed above.")
    print("Fix them, or justify an exception in the PR and have it reviewed by someone who did not write it.")
    sys.exit(1)
print("security-lint ratchet ok")
PY
