#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Advisory gate: fail if any published GitHub security advisory affects the OpenMLS
crates pinned in the lockfiles.

    scripts/openmls-advisory-check.py [Cargo.lock ...]      (from the repo root; default: Cargo.lock fuzz/Cargo.lock)

Why a separate check: cargo-audit / cargo-deny read RustSec, and GitHub's global advisory database carries only
some of OpenMLS's advisories. Measured 25 Oct 2026: the global database lists 2 OpenMLS advisories, the
openmls/openmls REPOSITORY advisories list 7 (including GHSA-94v4-rg25-x625 and GHSA-p276-g3f3-wwgh of 22 Oct).
So this reads BOTH:
  1. GET /repos/openmls/openmls/security-advisories   (published only; ranges evaluated here)
  2. GET /advisories?ecosystem=rust&affects=<crate>@<version>   (server-side matching, every openmls* crate)
Uses GH_TOKEN / GITHUB_TOKEN when set (CI), no `gh` CLI needed. Exit 0 = no advisory affects a pinned version, 1 = affected,
2 = could not check (API error, nothing to check). Never passes on an API failure.
"""
import contextlib
import io
import json
import os
import re
import sys
import urllib.error
import urllib.request

API = "https://api.github.com"


def cannot(msg):
    print(f"CANNOT CHECK: {msg}")
    sys.exit(2)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib would follow a 3xx and copy the Authorization header to the new host: refuse every redirect."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        cannot(f"GET {req.full_url}: refused redirect ({code}) to {newurl}")


_OPENER = urllib.request.build_opener(_NoRedirect)


def gh(path):
    """Every page of a GitHub REST list endpoint (following `Link: rel="next"`), flattened. Any failure is exit 2.

    Plain urllib, no `gh` CLI: the self-hosted CI runners do not have it. Authenticated with GH_TOKEN or GITHUB_TOKEN
    when set (CI); unauthenticated otherwise (60 requests/hour, enough for a local run)."""
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
               "User-Agent": "oqulta-openmls-advisory-check"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    url, items, pages = API + path, [], 0
    while url:
        pages += 1
        if pages > 50:
            cannot(f"GET {path}: more than 50 pages")
        if not url.startswith(API + "/"):
            cannot(f"GET {path}: pagination left {API}")
        try:
            with _OPENER.open(urllib.request.Request(url, headers=headers), timeout=30) as r:
                link = r.headers.get("Link") or ""
                body = r.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            cannot(f"GET {path} failed: HTTP {e.code} {e.read().decode('utf-8', 'replace').strip()[:300]}")
        except (urllib.error.URLError, OSError) as e:
            cannot(f"GET {path} failed: {e}")
        try:
            page = json.loads(body)
        except json.JSONDecodeError as e:
            cannot(f"GET {path} returned invalid JSON: {e}")
        if not isinstance(page, list):
            cannot(f"GET {path} returned a non-list page")
        items.extend(page)
        m = re.search(r'<([^>]+)>;\s*rel="next"', link)
        url = m.group(1) if m else None
    return items


def norm(name):
    """Crate names compare case-insensitively with '-' and '_' equal (crates.io treats them as the same name)."""
    return (name or "").strip().lower().replace("-", "_")


def parse_lock(text):
    found = {}
    for m in re.finditer(r'\[\[package\]\]\nname = "(openmls[A-Za-z0-9_-]*)"\nversion = "([^"]+)"', text):
        found.setdefault(norm(m.group(1)), set()).add(m.group(2))
    return found


def pinned(lockfiles):
    found = {}
    for lf in lockfiles:
        try:
            text = open(lf, encoding="utf-8").read()
        except OSError as e:
            cannot(f"cannot read {lf}: {e}")
        for k, v in parse_lock(text).items():
            found.setdefault(k, set()).update(v)
    for name, versions in found.items():
        for v in versions:
            if not re.fullmatch(r"[0-9]+(\.[0-9]+){0,2}", v):
                cannot(f"{name}@{v}: pre-release/build versions are not compared by this check; pin a release")
    return found


def ver_parts(v):
    v = v.strip()
    if not re.fullmatch(r"[0-9]+(\.[0-9]+){0,2}", v):
        raise ValueError(f"unsupported version {v!r}")
    return [int(x) for x in v.split(".")]


def ver(v):
    parts = ver_parts(v)
    return tuple(parts + [0] * (3 - len(parts)))  # "0.9" == "0.9.0" (only for full versions and lower bounds)


def next_prefix(parts):
    """Smallest full version after every version starting with `parts`: [0, 9] -> (0, 10, 0), [1] -> (2, 0, 0)."""
    bumped = parts[:-1] + [parts[-1] + 1]
    return tuple(bumped + [0] * (3 - len(bumped)))


def in_range(version, rng):
    """GitHub range syntax: comma-separated constraints (`>= 0.9.0, < 0.9.2`), or a bare version (exact)."""
    if not rng or not rng.strip():
        return True  # no range given: treat as affecting everything (fail closed)
    v = ver(version)
    for part in [p.strip() for p in rng.split(",") if p.strip()]:
        m = re.match(r"^(>=|<=|>|<|=)?\s*([0-9][0-9A-Za-z.+-]*)$", part)
        if not m:
            raise ValueError(f"unparseable range part {part!r} in {rng!r}")
        op, parts = m.group(1) or "=", ver_parts(m.group(2))
        bound = ver(m.group(2))
        if len(parts) < 3:
            # A partial bound is read the cautious way (more versions count as affected): "<= 0.9" covers every
            # 0.9.x, a bare "0.9" means any 0.9.x, and "> 0.9" / "< 0.9" / ">= 0.9" pad to 0.9.0 (so "> 0.9"
            # includes 0.9.1+, unlike Cargo's ">0.9" = ">=0.10.0").
            upper = next_prefix(parts)
            ok = {">=": v >= bound, "<=": v < upper, ">": v > bound, "<": v < bound,
                  "=": bound <= v < upper}[op]
        else:
            ok = {">=": v >= bound, "<=": v <= bound, ">": v > bound, "<": v < bound, "=": v == bound}[op]
        if not ok:
            return False
    return True


def self_test():
    """Range evaluation against the real OpenMLS advisory ranges (non-vacuity: each must bite where it should)."""
    cases = [
        ("0.9.2", ">= 0.9.0, < 0.9.2", False), ("0.9.1", ">= 0.9.0, < 0.9.2", True),
        ("0.9.0", "0.9.0", True), ("0.9.2", "0.9.0", False),
        ("0.8.2", " < 0.8.3", True), ("0.8.3", " < 0.8.3", False),
        ("0.7.0", "<= 0.7.0", True), ("0.7.1", "<= 0.7.0", False),
        ("0.9.2", "", True),  # no range: fail closed
    ]
    cases += [("0.9.2", "<0.9.2", False)]
    # Partial bounds are wildcards on the missing parts (fail closed).
    cases += [
        ("0.9.0", "<= 0.9", True), ("0.9.1", "<= 0.9", True), ("0.9.99", "<= 0.9", True), ("0.10.0", "<= 0.9", False),
        ("0.9.5", "> 0.9", True), ("0.9.0", "> 0.9", False), ("0.10.0", "> 0.9", True),
        ("0.9.3", "0.9", True), ("0.10.0", "0.9", False), ("0.8.9", "0.9", False),
        ("0.8.9", "< 0.9", True), ("0.9.0", "< 0.9", False), ("0.9.0", ">= 0.9", True), ("0.8.9", ">= 0.9", False),
        ("1.4.2", "<= 1", True), ("2.0.0", "<= 1", False),
    ]
    for version, rng, want in cases:
        got = in_range(version, rng)
        assert got == want, f"in_range({version!r}, {rng!r}) = {got}, want {want}"
    lock = (
        '[[package]]\nname = "openmls"\nversion = "0.9.1"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
        'checksum = "00"\n\n[[package]]\nname = "openmls_rust_crypto"\nversion = "0.6.0"\nsource = "x"\n'
    )
    crates = parse_lock(lock)
    assert crates == {"openmls": {"0.9.1"}, "openmls_rust_crypto": {"0.6.0"}}, crates
    adv = [{"ghsa_id": "GHSA-test", "severity": "low", "vulnerabilities": [
        {"package": {"name": "OpenMLS"}, "vulnerable_version_range": ">= 0.9.0, < 0.9.2"},
        {"package": {"name": "openmls-rust-crypto"}, "vulnerable_version_range": "< 0.6.1"},
        {"package": {"name": "openmls_memory_storage"}, "vulnerable_version_range": "< 9"}]}]
    quiet = lambda: contextlib.redirect_stdout(io.StringIO())  # noqa: E731 (self-test output stays one line)
    with quiet():
        hits = evaluate_repo(adv, crates)
    assert hits == ["GHSA-test (low) openmls@0.9.1", "GHSA-test (low) openmls_rust_crypto@0.6.0"], hits
    # A withdrawn advisory still counts as a hit, and says so.
    adv[0]["withdrawn_at"] = "2026-10-01T00:00:00Z"
    with quiet():
        hits = evaluate_repo(adv, crates)
    assert hits == ["GHSA-test (low) openmls@0.9.1 [withdrawn_at 2026-10-01T00:00:00Z]",
                    "GHSA-test (low) openmls_rust_crypto@0.6.0 [withdrawn_at 2026-10-01T00:00:00Z]"], hits
    # A published advisory that names no vulnerability cannot be evaluated: exit 2, never "not affected".
    for empty in ({"ghsa_id": "GHSA-empty", "vulnerabilities": []}, {"ghsa_id": "GHSA-missing"},
                  {"ghsa_id": "GHSA-null", "vulnerabilities": None}):
        try:
            with quiet():
                evaluate_repo([empty], crates)
        except SystemExit as e:
            assert e.code == 2, (empty, e.code)
        else:
            raise AssertionError(f"{empty['ghsa_id']}: an advisory with no vulnerabilities was not refused")
    print(f"self-test: {len(cases)} range cases, lockfile parse, name matching, withdrawn and empty-advisory handling pass")


def main():
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        return
    self_test()
    lockfiles = sys.argv[1:] or ["Cargo.lock", "fuzz/Cargo.lock"]
    crates = pinned(lockfiles)
    if "openmls" not in crates:
        print(f"CANNOT CHECK: no openmls package in {lockfiles}")
        sys.exit(2)
    print("pinned:", ", ".join(f"{c}@{'/'.join(sorted(vs))}" for c, vs in sorted(crates.items())))

    hits = []
    repo = gh("/repos/openmls/openmls/security-advisories?per_page=100&state=published")
    print(f"openmls/openmls repository advisories: {len(repo)}")
    hits += evaluate_repo(repo, crates)

    for name, versions in sorted(crates.items()):
        for version in sorted(versions):
            for kind in ("reviewed", "unreviewed"):
                glob = gh(f"/advisories?ecosystem=rust&type={kind}&affects={name}@{version}&per_page=100")
                print(f"global {kind} advisories affecting {name}@{version}: {len(glob)}")
                for adv in glob:
                    hits.append(f"{adv['ghsa_id']} ({adv.get('severity')}) {name}@{version} [global {kind}]"
                                f"{withdrawn(adv)}")

    report(hits)


def withdrawn(adv):
    """Withdrawn advisories still count as hits (fail closed); the output says when they were withdrawn."""
    w = adv.get("withdrawn_at")
    return f" [withdrawn_at {w}]" if w else ""


def evaluate_repo(repo, crates):
    hits = []
    for adv in repo:
        vuls = adv.get("vulnerabilities")
        if not isinstance(vuls, list) or not vuls:
            # Silently skipping it would read as "not affected"; an advisory we cannot evaluate is exit 2.
            cannot(f"{adv.get('ghsa_id')}: a published advisory names no vulnerability (cannot evaluate it)")
        for vul in vuls:
            pkg = vul.get("package") if isinstance(vul, dict) else None
            if not isinstance(pkg, dict):
                cannot(f"{adv.get('ghsa_id')}: a vulnerability entry is malformed (no package object)")
            raw = pkg.get("name")
            name = norm(raw)
            if not name:
                cannot(f"{adv.get('ghsa_id')}: a vulnerability entry names no package")
            if name not in crates:
                # An OpenMLS advisory against a crate we do not lock is fine; one whose name we cannot place is not.
                if name.startswith("openmls"):
                    print(f"  {adv['ghsa_id']}: {raw} is not in our lockfiles (not pinned here)")
                else:
                    cannot(f"{adv.get('ghsa_id')}: unexpected package name {raw!r} in an openmls/openmls advisory")
                continue
            for version in crates[name]:
                try:
                    affected = in_range(version, vul.get("vulnerable_version_range") or "")
                except ValueError as e:
                    cannot(f"{adv.get('ghsa_id')}: {e}")
                print(f"  {adv['ghsa_id']} {adv.get('severity')}: {name} {vul.get('vulnerable_version_range')!r}"
                      f" -> {name}@{version} {'AFFECTED' if affected else 'not affected'}{withdrawn(adv)}")
                if affected:
                    hits.append(f"{adv['ghsa_id']} ({adv.get('severity')}) {name}@{version}{withdrawn(adv)}")
    return hits


def report(hits):
    if hits:
        print("FAIL: advisories affect pinned OpenMLS crates:")
        for h in sorted(set(hits)):
            print("  " + h)
        sys.exit(1)
    print("PASS: no published GitHub advisory affects the pinned OpenMLS crates")


if __name__ == "__main__":
    main()
