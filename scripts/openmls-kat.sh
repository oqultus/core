#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# KATs / RFC 9420 vectors: run OpenMLS's own known-answer suites — the official
# mls-implementations test vectors (RFC 9420) in openmls/test_vectors — against EXACTLY the OpenMLS we build, with
# the feature SecureCore ships (draft-ietf-mls-pq-ciphersuites) and its RustCrypto provider.
#
#   scripts/openmls-kat.sh [workdir]        (from the repo root; default workdir: a fresh temp dir)
#
# 1. Reads the pinned openmls version from Cargo.lock (exactly one must be locked).
# 2. Takes the source commit from the crates.io crate's .cargo_vcs_info.json, checks out THAT commit (and fails if the
#    v<version> tag points elsewhere).
# 3. Aligns the test clone to OUR semver-compatible versions of every dependency. Then proves:
#    - every crates.io crate of the shipped graph (normal+build edges of openmls, openmls_rust_crypto,
#      openmls_basic_credential, openmls_memory_storage) is a version in our Cargo.lock;
#    - no crate of the test graph comes from git or another registry (our lock is crates.io only);
#    - EVERY path crate of the test graph that we lock (openmls, its providers, traits, serialization helpers, the
#      openmls_test macro) is byte-identical to the crates.io copy we build: src/ both ways, every other packaged file,
#      Cargo.toml.orig = Cargo.toml, and path_in_vcs. A shipped path crate we do not lock fails.
# 4. Runs `cargo test --locked -p openmls --features draft-ietf-mls-pq-ciphersuites,all-ciphersuites kat` with our
#    pinned toolchain and requires each KAT by EXACT test name: the 9 plain KAT tests once, and the 6 #[openmls_test]
#    KATs once per ciphersuite the RustCrypto provider supports (the 12 in $suites below, checked against the
#    provider source), plus OpenMLS's own storage-format KAT for each provider suite that storage-stability.json has
#    data for (10 of 12; the 2 without data are skipped by exact name, from an explicit list). Without
#    `all-ciphersuites` the openmls_test macro emits only the MTI 0x0001 variant. Any other failure under the `kat`
#    filter (2,300+ tests, all suites) fails the run.
#    Exit 0 pass, 1 fail, 2 could not run.
#
# Scope (what the vectors cover — printed per file by step 5): the RFC 9420 vector files contain suites 0x0001-0x0007
# only; the KAT bodies read every vector and skip suites the provider does not support, so the vectors VERIFIED are
# those for 0x0001, 0x0002 and 0x0003. The 0x004E-named test variants re-run those classical vectors (the macro
# parameter does not select vectors). There are no 0x004E (hybrid ML-KEM-768 + X25519) vectors in any file: this
# proves the MLS layers of the library we ship, not the hybrid KEM.
set -euo pipefail
export LC_ALL=C   # one byte order for sort, comm and the Python-sorted lists
here="$(cd "$(dirname "$0")/.." && pwd)"   # repo root
work="${1:-$(mktemp -d)}"
mkdir -p "$work"
cant() { echo "CANNOT RUN: $*" >&2; exit 2; }
fail() { echo "FAIL: $*" >&2; exit 1; }

lockver() { # <lockfile> <crate>: every locked version, one per line
  awk -v n="$2" '/^\[\[package\]\]/{p=0} $0=="name = \""n"\""{p=1} p && /^version = /{gsub(/"/,"",$3); print $3}' "$1"
}
mapfile -t vers < <(lockver "$here/Cargo.lock" openmls)
[[ ${#vers[@]} -eq 1 ]] || cant "expected exactly one openmls in Cargo.lock, found: ${vers[*]:-none}"
ver="${vers[0]}"
echo "pinned openmls $ver"

toolchain="$(awk -F'"' '/^channel/{print $2}' "$here/rust-toolchain.toml")"
[[ -n "$toolchain" ]] || cant "no channel in rust-toolchain.toml"
(cd "$here" && cargo fetch --locked >/dev/null) || cant "cargo fetch failed"
reg="$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/index.crates.io-*/ 2>/dev/null | head -1)"
[[ -d "$reg" ]] || cant "no crates.io registry source directory"
crate="$reg/openmls-$ver"
[[ -f "$crate/.cargo_vcs_info.json" ]] || cant "openmls-$ver has no .cargo_vcs_info.json"
sha="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["git"]["sha1"])' "$crate/.cargo_vcs_info.json")"
echo "crates.io openmls-$ver was published from $sha"

src="$work/openmls"
if [[ ! -d "$src/.git" ]]; then
  git clone --quiet https://github.com/openmls/openmls.git "$src" || cant "clone failed"
fi
git -C "$src" fetch --quiet --force --tags origin || cant "fetch failed"
git -C "$src" -c advice.detachedHead=false checkout --quiet --force "$sha" || cant "commit $sha not found upstream"
tag="$(git -C "$src" rev-parse "v$ver^{commit}" 2>/dev/null || true)"
[[ "$tag" == "$sha" ]] || fail "tag v$ver is '$tag', but the crate was published from $sha"
echo "checked out $sha (= tag v$ver)"

# Every ciphersuite the RustCrypto provider supports with draft-ietf-mls-pq-ciphersuites (openmls_rust_crypto
# provider.rs supported_ciphersuites). Explicit on purpose; the script fails if the provider source disagrees.
suites=(
  MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
  MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519
  MLS_128_DHKEMP256_AES128GCM_SHA256_P256
  MLS_192_MLKEM1024_AES256GCM_SHA384_P384
  MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87
  MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519
  MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519
  MLS_128_MLKEM768_AES256GCM_SHA384_P256
  MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44
  MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65
  MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87
  MLS_128_MLKEM768_AES256GCM_SHA384_Ed25519
)
provider_suites="$(python3 -c '
import re, sys
s = open(sys.argv[1]).read()
i = s.index("fn supported_ciphersuites")
body = s[i:s.index("\n    }", i)]  # the whole fn body; its cfg-gated suites are on (pq feature)
print("\n".join(sorted(re.findall(r"Ciphersuite::(\w+)", body))))
' "$src/openmls_rust_crypto/src/provider.rs")" || cant "cannot read supported_ciphersuites from the provider source"
[[ "$provider_suites" == "$(printf '%s\n' "${suites[@]}" | sort)" ]] || \
  fail "provider supports [$(echo $provider_suites)], the script expects [${suites[*]}]"
echo "provider suites: ${#suites[@]} (openmls_rust_crypto supported_ciphersuites, draft-ietf-mls-pq-ciphersuites)"

# Dependency graphs as "kind name version source" lines (kind: registry = crates.io, path, other = git/other registry).
tree() { # <package> <features> <edges>
  (cd "$src" && RUSTUP_TOOLCHAIN="$toolchain" cargo tree --locked -p "$1" --features "$2" -e "$3" --prefix none \
     --format '{p}' 2>/dev/null) | python3 -c '
import re, sys
for line in sys.stdin:
    m = re.match(r"^(\S+) v(\S+)(.*)$", line.strip())
    if not m: continue
    name, ver, rest = m.groups()
    srcs = [x for x in re.findall(r"\(([^)]*)\)", rest) if x not in ("*", "proc-macro")]
    if not srcs: print("registry", name, ver, "crates.io")
    elif srcs[0].startswith("/"): print("path", name, ver, srcs[0])
    else: print("other", name, ver, srcs[0].replace(" ", "_"))
' | sort -u
}
shipped_graph() { # normal+build closure of the crates we ship from this workspace
  { tree openmls draft-ietf-mls-pq-ciphersuites normal,build
    for p in openmls_rust_crypto openmls_basic_credential openmls_memory_storage; do
      tree "$p" draft-ietf-mls-pq-ciphersuites normal,build; done; } | sort -u
}
test_graph() { tree openmls draft-ietf-mls-pq-ciphersuites,all-ciphersuites normal,build,dev; }
names() { awk -v k="$1" '$1==k{print $2, $3}' | sort -u; }  # stdin: graph; <kind>

# The dependencies the tests resolve must be the ones we ship — every crate, not a hand-picked list.
# 1. Align: each crates.io version in the test graph that we do not lock, but for which we lock a semver-compatible
#    version, is moved to OURS in the test clone (`cargo update --precise`), until nothing changes.
# 2. Check: every crates.io crate of the shipped graph must be a version in our Cargo.lock. Dev-only crates (test
#    harness, benches) may differ; they are listed, not failed.
plan() { # stdin: "name version"; prints "name theirs ours" for each version to align
  python3 -c '
import re, sys
ours = {}
for m in re.finditer(r"\[\[package\]\]\nname = \"([^\"]+)\"\nversion = \"([^\"]+)\"", open(sys.argv[1]).read()):
    ours.setdefault(m.group(1), set()).add(m.group(2))
def key(v):
    p = v.split("-")[0].split("+")[0].split(".")
    p = [int(x) if x.isdigit() else 0 for x in p] + [0, 0, 0]
    return tuple(p[:2]) if p[0] == 0 and p[1] > 0 else ((0, 0, p[2]) if p[0] == 0 else (p[0],))
for line in sys.stdin:
    name, theirs = line.split()
    if theirs in ours.get(name, ()): continue
    same = [v for v in ours.get(name, ()) if key(v) == key(theirs)]
    if same: print(name, theirs, same[0])
' "$here/Cargo.lock"
}
skip=""
for pass in 1 2 3 4; do
  todo="$(test_graph | names registry | plan | while read -r c t o; do grep -qxF "$c $t" <<<"$skip" || echo "$c $t $o"; done)"
  [[ -n "$todo" ]] || break
  while read -r c theirs ours; do
    lockver "$src/Cargo.lock" "$c" | grep -qx "$theirs" || continue   # already moved by an earlier update
    if (cd "$src" && RUSTUP_TOOLCHAIN="$toolchain" cargo update --quiet -p "$c@$theirs" --precise "$ours" 2>/dev/null); then
      echo "  aligned: $c $theirs -> $ours (our version)"
    elif shipped_graph | names registry | grep -qx "$c $theirs"; then
      fail "cannot align $c $theirs -> $ours, and it is in the shipped (normal+build) graph"
    else
      echo "  not aligned (dev-only, pinned by the test harness): $c $theirs (ours $ours)"
      skip+="$c $theirs"$'\n'
    fi
  done <<<"$todo"
done
shipped_all="$(shipped_graph)"
tested_all="$(test_graph)"
[[ -n "$shipped_all" && -n "$tested_all" ]] || cant "empty cargo tree"
shipped="$(names registry <<<"$shipped_all")"
[[ -z "$(plan <<<"$shipped")" ]] || fail "alignment of the shipped (normal+build) graph did not converge"
missing_deps=""
while read -r c v; do
  lockver "$here/Cargo.lock" "$c" | grep -qx "$v" || missing_deps+="$c $v; "
done <<<"$shipped"
[[ -z "$missing_deps" ]] || fail "shipped normal/build deps not in our Cargo.lock: $missing_deps"
echo "  same versions: all $(wc -l <<<"$shipped") crates.io crates of the shipped normal+build graph are in our Cargo.lock"
devonly="$(comm -13 <(echo "$shipped") <(names registry <<<"$tested_all") | while read -r c v; do
  lockver "$here/Cargo.lock" "$c" | grep -qx "$v" || echo "$c $v"; done | tr '\n' ';')"
[[ -z "$devonly" ]] || echo "  dev-only crates not in our lock (test harness, not shipped): $devonly"

# Sources, not just name+version: our lock is crates.io-only, so any git / other-registry crate in
# the test graph is a different source from ours.
! grep -q '^source = "git+' "$here/Cargo.lock" || cant "our Cargo.lock has git sources; extend the source check"
others="$(awk '$1=="other"{print $2, $3, $4}' <<<"$tested_all" | tr '\n' ';')"
[[ -z "$others" ]] || fail "test graph has non-crates.io, non-path crates (ours are crates.io): $others"
echo "  same sources: no git or other-registry crate in the test graph"

# Path crates: every one in the test graph that we lock must be byte-identical to our crates.io copy.
same_crate() { # <registry dir> <clone dir>: prints the first difference and returns 1
  diff -r -q "$1/src" "$2/src" >/dev/null || { echo "src/"; return 1; }
  local f rel other
  while IFS= read -r -d '' f; do
    rel="${f#"$1"/}"
    case "$rel" in
      Cargo.toml|Cargo.lock|.cargo_vcs_info.json|.cargo-ok|src/*) continue ;;
      Cargo.toml.orig) other="$2/Cargo.toml" ;;
      *) other="$2/$rel" ;;
    esac
    cmp -s "$f" "$other" || { echo "$rel"; return 1; }
  done < <(find "$1" \( -type f -o -type l \) -print0)
  # Clone -> registry: what the clone COMPILES from outside src/ must be in the registry copy too —
  # its build script (build.rs, or the `build = "..."` in Cargo.toml), lib/bin target paths, and every literal
  # include!/include_str!/include_bytes!/read_json! target outside src/. The one exception is the KAT input
  # directory test_vectors/ (test data the registry crate does not package; it is what this script tests).
  python3 -c '
import os, re, sys, tomllib, filecmp
reg, cl = sys.argv[1], sys.argv[2]
man = tomllib.load(open(os.path.join(cl, "Cargo.toml"), "rb"))
pkg = man.get("package", {})
need = []
b = pkg.get("build")
if b is None and os.path.exists(os.path.join(cl, "build.rs")): b = "build.rs"
if isinstance(b, str): need.append(b)
for t in [man.get("lib", {})] + man.get("bin", []):
    if "path" in t: need.append(t["path"])
lit = re.compile(r"\b(?:include|include_str|include_bytes|read_json)!\s*\(\s*\"([^\"]+)\"")
for root, _, files in os.walk(os.path.join(cl, "src")):
    for f in files:
        if not f.endswith(".rs"): continue
        for m in lit.finditer(open(os.path.join(root, f), encoding="utf-8", errors="replace").read()):
            need.append(os.path.relpath(os.path.normpath(os.path.join(root, m.group(1))), cl))
bad = []
for rel in sorted(set(need)):
    if rel.startswith("src" + os.sep) or rel.startswith("test_vectors" + os.sep): continue
    if rel.startswith(".."): bad.append(rel + " (outside the crate)"); continue
    r = os.path.join(reg, rel)
    if not os.path.isfile(r): bad.append(rel + " (not in the registry copy)")
    elif not filecmp.cmp(r, os.path.join(cl, rel), shallow=False): bad.append(rel + " (differs)")
if bad: print("clone-only compile input: " + "; ".join(bad)); sys.exit(1)
' "$1" "$2" || return 1
}
# The exact path crates of the test graph: any added, removed or renamed one fails.
expected_paths="openmls openmls_basic_credential openmls_memory_storage openmls_rust_crypto openmls_serialization_helpers openmls_test openmls_traits"
seen_paths=""
shipped_paths="$(names path <<<"$shipped_all")"
while read -r c v p; do
  seen_paths+="$c "
  [[ "$p" == "$src"/* ]] || fail "path crate $c $v outside the clone: $p"
  if ! lockver "$here/Cargo.lock" "$c" | grep -qx "$v"; then
    grep -qx "$c $v" <<<"$shipped_paths" && fail "shipped path crate $c $v is not in our Cargo.lock"
    echo "  test-harness path crate, not in our lock: $c $v"; continue
  fi
  ours="$reg/$c-$v"
  [[ -f "$ours/.cargo_vcs_info.json" ]] || cant "missing $ours/.cargo_vcs_info.json"
  read -r vsha vpath < <(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(d["git"]["sha1"], d["path_in_vcs"])' \
    "$ours/.cargo_vcs_info.json")
  [[ "$src/$vpath" == "$p" ]] || fail "$c-$v path_in_vcs '$vpath' is not ${p#"$src"/}"
  d="$(same_crate "$ours" "$p")" || fail "$c-$v differs from $sha:${p#"$src"/} at $d"
  echo "  identical: $c-$v (src, all packaged files, Cargo.toml, compile inputs) = $sha:${p#"$src"/} (published from ${vsha:0:8})"
done < <(awk '$1=="path"{print $2, $3, $4}' <<<"$tested_all" | sort -u)
[[ "$(tr ' ' '\n' <<<"$seen_paths" | sed '/^$/d' | sort -u | tr '\n' ' ')" == "$expected_paths " ]] || \
  fail "path crates checked [${seen_paths% }], expected exactly [$expected_paths]"

# OpenMLS's own storage-format KAT (storage-stability.json, not RFC 9420) has per-suite data; with all-ciphersuites
# its variants for provider suites WITHOUT data panic upstream (unwrap on a missing key). Those variants — and only
# those, checked against an explicit list so an upstream change is noticed — are skipped; the others are required.
stab=storage::kat_storage_stability::test
stab_gap=(MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44 MLS_128_MLKEM768_AES256GCM_SHA384_Ed25519)
mapfile -t stab_suites < <(python3 -c '
import json, sys
keys = set(json.load(open(sys.argv[1])))
print("\n".join(s for s in sys.argv[2].split() if s in keys))
' "$src/openmls/test_vectors/storage-stability.json" "${suites[*]}") || cant "cannot read storage-stability.json"
nogap="$(comm -23 <(printf '%s\n' "${suites[@]}" | sort) <(printf '%s\n' "${stab_suites[@]}" | sort))"
[[ "$nogap" == "$(printf '%s\n' "${stab_gap[@]}" | sort)" ]] || \
  fail "storage-stability.json lacks data for [$(echo $nogap)], the script expects [${stab_gap[*]}]"
skips=()
for s in "${stab_gap[@]}"; do skips+=(--skip "${stab}_rustcrypto_$s"); done
echo "  skipped (upstream storage-stability.json has no data for these suites): ${stab_gap[*]}"

log="$work/openmls-kat.log"
set +e
(cd "$src" && RUSTUP_TOOLCHAIN="$toolchain" cargo test --locked -p openmls \
   --features draft-ietf-mls-pq-ciphersuites,all-ciphersuites kat -- "${skips[@]}") > "$log" 2>&1
rc=$?
set -e
# The vector-reading KAT tests, by EXACT name (non-vacuity: each must have run and passed).
plain=(  # #[test]: one test each
  binary_tree::array_representation::kat_treemath::read_test_vectors_tm
  ciphersuite::tests_and_kats::kat_crypto_basics::read_test_vectors
  tree::tests_and_kats::kats::kat_encryption::read_test_vectors_encryption
  group::tests_and_kats::kats::messages::read_test_vectors_messages
  group::tests_and_kats::kats::transcript_hashes::read_test_vectors_transcript
  group::mls_group::tests_and_kats::kats::welcome::test_read_vectors
  group::mls_group::tests_and_kats::kats::passive_client::test_read_vectors
  treesync::tests_and_kats::kats::kat_treekem::read_test_vectors_treekem
  kat_vl::read_test_vectors_deserialize
)
param=(  # #[openmls_test]: one test per provider ciphersuite, named <fn>_rustcrypto_<suite>
  schedule::tests_and_kats::kats::key_schedule::read_test_vectors_key_schedule
  schedule::tests_and_kats::kats::psk_secret::read_test_vectors_ps
  tree::tests_and_kats::kats::secret_tree::read_test_vectors_st
  tree::tests_and_kats::kats::kat_message_protection::read_test_vectors_mp
  treesync::tests_and_kats::kats::kat_tree_operations::read_test_vectors_tree_operations
  treesync::tests_and_kats::kats::kat_tree_validation::read_test_vectors_tree_validation
)
required=("${plain[@]}")
for k in "${param[@]}"; do for s in "${suites[@]}"; do required+=("${k}_rustcrypto_$s"); done; done
for s in "${stab_suites[@]}"; do required+=("${stab}_rustcrypto_$s"); done
missing=0
for k in "${plain[@]}"; do
  if grep -qxF "test $k ... ok" "$log"; then echo "  ok   $k"; else echo "  MISSING/FAILED $k"; missing=$((missing + 1)); fi
done
for k in "${param[@]}"; do
  n=0; miss=""
  for s in "${suites[@]}"; do
    if grep -qxF "test ${k}_rustcrypto_$s ... ok" "$log"; then n=$((n + 1)); else miss+=" $s"; missing=$((missing + 1)); fi
  done
  if [[ -z "$miss" ]]; then echo "  ok   $k x $n suites"; else echo "  MISSING/FAILED $k ($n/${#suites[@]}):$miss"; fi
done
n=0; miss=""
for s in "${stab_suites[@]}"; do
  if grep -qxF "test ${stab}_rustcrypto_$s ... ok" "$log"; then n=$((n + 1)); else miss+=" $s"; missing=$((missing + 1)); fi
done
if [[ -z "$miss" ]]; then echo "  ok   $stab x $n suites (OpenMLS storage-format KAT, incl. 0x004E)"
else echo "  MISSING/FAILED $stab ($n/${#stab_suites[@]}):$miss"; fi
echo "  required KAT tests: ${#required[@]} (${#plain[@]} plain + ${#param[@]} KATs x ${#suites[@]} test variants + storage-stability x ${#stab_suites[@]}), missing/failed: $missing"
echo "  tests passed under the kat filter for 0x004E (MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519):" \
  "$(grep -cE '^test .*_rustcrypto_MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519 \.\.\. ok$' "$log" || true)"
grep -E "^test result: .* [1-9][0-9]* passed" "$log" || true

# 5. What the vectors cover: suites present per file, and the ones verified (present AND provider-supported; every
#    KAT body skips unsupported suites).
python3 -c '
import json, re, sys
src, names = sys.argv[1], sys.argv[2].split()
types = open(src + "/traits/src/types.rs").read()
code = {n: int(c, 16) for n, c in re.findall(r"(MLS_\w+) = (0x[0-9A-Fa-f]+)", types)}
supported = {code[n] for n in names}
seen = set()
for f in ["tree-math", "crypto-basics", "key-schedule", "psk_secret", "secret-tree", "message-protection",
          "kat_encryption_openmls", "messages", "transcript-hashes", "welcome", "passive-client-welcome",
          "passive-client-handling-commit", "passive-client-random", "treekem", "tree-operations",
          "tree-validation", "deserialization"]:
    d = json.load(open(f"{src}/openmls/test_vectors/{f}.json"))
    present = sorted({x["cipher_suite"] for x in d if isinstance(x, dict) and "cipher_suite" in x})
    seen |= set(present)
    fmt = lambda s: ",".join(f"0x{c:04X}" for c in s) or "suite-independent"
    ver = fmt([c for c in present if c in supported]) if present else "all"
    print(f"  vectors {f}.json: {len(d)} cases, suites {fmt(present)}; verified {ver}")
print("  RFC 9420 vector suites in any file:", ",".join(f"0x{c:04X}" for c in sorted(seen)),
      "| 0x004E RFC 9420 vectors:", "present" if 0x004E in seen else "none")
' "$src" "${suites[*]}" || cant "cannot read the vector files"

if [[ $rc -ne 0 || $missing -ne 0 ]]; then fail "cargo exit $rc, missing $missing (log $log)"; fi
echo "PASS: OpenMLS $ver (${sha:0:8}) — ${#required[@]} KAT tests by exact name (${#plain[@]} plain + ${#param[@]} KATs x ${#suites[@]} test variants (RFC 9420 vectors verified for 0x0001-0x0003) + storage-stability x ${#stab_suites[@]}), toolchain $toolchain (log $log)"
