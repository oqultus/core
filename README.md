<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/oqulta-logo-dark.png">
    <img src="assets/brand/oqulta-logo-light.png" alt="oQulta" width="276">
  </picture>
</p>

# oQultus

oQultus is the encryption core of the oQulta messenger — https://oqulta.com

Only this core library is open source. The oQulta app, its servers and its other
components are not part of this repository and are not covered by its licence.

Website: https://oqultus.org

**Version: 0.3.0-rc9 (pre-release).** Interfaces, wire formats and profile
parameters may still change before 1.0. The code and crate names still use the
earlier project name, SecureCore (`securecore-*`).

## What it is

oQultus is a Rust library that implements end-to-end encryption for 1:1 and
group conversations as a configuration of established, published building
blocks. It does not invent cryptographic primitives or protocols.

- **Messaging Layer Security (MLS), RFC 9420**, through
  [OpenMLS](https://github.com/openmls/openmls) 0.9.2 (pinned exactly).
- **Post-quantum hybrid ciphersuite 0x004E**,
  `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519`: confidentiality uses the
  X-Wing hybrid KEM (ML-KEM-768 + X25519), authentication is classical Ed25519.
  This suite comes from the IETF Internet-Draft
  `draft-ietf-mls-pq-ciphersuites` and is enabled through OpenMLS's
  `draft-ietf-mls-pq-ciphersuites` feature. It is a draft, not a published
  RFC; its code point is provisional and may change. There is no fallback to a
  classical suite.
- **Encrypted storage at rest** with SQLCipher (bundled, with vendored OpenSSL
  used only as SQLCipher's cipher provider; MLS and message cryptography do not
  use OpenSSL).
- **Platform bindings** through [UniFFI](https://github.com/mozilla/uniffi-rs):
  - Android: Kotlin bindings and a library module (`android/securecore`), plus
    a development test app (`android/lab`).
  - iOS: build scripts that produce an XCFramework with generated Swift
    bindings (`ios/`).
  - Web (WASM): planned, not yet available.

## Security status

Security testing includes automated analysis and AI-assisted code review. oQultus has not undergone an independent external security audit.

oQultus has no certification. It is pre-release software; do not rely on it
for the protection of sensitive data without your own evaluation. To report a
vulnerability, see [SECURITY.md](SECURITY.md).

## Workspace layout

| path | what it is |
|---|---|
| `crates/securecore-core` | The oQulta MLS profile on OpenMLS: group and 1:1 policy, profile parameters, attachment format. No primitive is implemented here. |
| `crates/securecore-store` | Persistent OpenMLS provider for one device (SQLCipher-encrypted storage). |
| `crates/securecore-ffi` | UniFFI surface used by the Kotlin and Swift bindings. Opaque bytes and one device handle; no long-term private key is exported. The store sealing key is passed in, and per-attachment file keys pass in both directions (see `docs/THREAT-MODEL.md`, section 2). |
| `crates/securecore-vault` | Passphrase envelopes bound to a device hardware key (work in progress). |
| `crates/securecore-testkit` | Development-only interop tests against an independent MLS implementation (mls-rs). Never shipped. |
| `crates/oqulta-secure-core` | Earlier non-MLS scaffold (primitives, envelopes, known-answer tests). Not part of the shipped library. |
| `crates/oqulta-dr-lab1` | Laboratory crate, non-shipping. Not part of the shipped library. |
| `fuzz/` | libFuzzer targets (nightly toolchain, separate workspace). |
| `tools/uniffi-bindgen` | Host-only binding generator. |
| `test-vectors/` | Safety-number test vectors (synthetic keys) and their shell generator. |
| `docs/` | Threat model (`THREAT-MODEL.md`), MLS profile and design records (`docs/security/`), API surface, dependency inventory, legacy threat-model crosswalk, Vault design. |

## Building and testing

Requirements: the Rust toolchain pinned in `rust-toolchain.toml` and a C
compiler (SQLCipher and OpenSSL are built from vendored sources).

```sh
cargo build --workspace
cargo test --workspace
```

`cargo test` includes the safety-number vectors in `test-vectors/` (regenerate them with
`sh test-vectors/gen_safety_number.sh`). Licence and supply-chain policy is enforced with
[cargo-deny](https://github.com/EmbarkStudios/cargo-deny), see below.

## Supply-chain checks

CI (`.github/workflows/ci.yml`) runs on every pull request and every push to `main`:

| check | command |
|---|---|
| build and tests | `cargo build --workspace --locked`, `cargo test --workspace --locked` |
| RustSec advisories | `cargo deny check advisories`, on the workspace and on `tools/uniffi-bindgen` |
| licences, bans, sources | `cargo deny check licenses bans sources`, on the workspace and on `tools/uniffi-bindgen` |
| OpenSSL confined to SQLCipher | `scripts/openssl-scope-guard.sh` |
| lock-only crates stay out of the compiled graph | `scripts/lock-only-guard.sh` |
| no new security-relevant Clippy hits | `scripts/clippy-security-ratchet.sh` |

**Accepted advisories.** `deny.toml` ignores a few advisories, each with its reason, its reachability and a
re-decide date. Two of them are open in the compiled graph:

- **RUSTSEC-2026-0459**, `libsqlite3-sys` 0.35.0, whose bundled SQLCipher 4.6.1 is built on SQLite 3.46.1 (the
  fix is in SQLite 3.54.0). A fixed bundle exists (`libsqlite3-sys` 0.40.0 with SQLCipher 4.20.0 / SQLite 3.54.1,
  `rusqlite` 0.42+), but it cannot be used yet: `openmls_sqlite_storage` 0.3.0 requires `rusqlite` 0.37, its next
  release (0.4.0-rc.1) and OpenMLS `main` require 0.41, and only one `libsqlite3-sys` can be linked. Moving to
  `rusqlite` 0.41 would silence the check without fixing anything: `libsqlite3-sys` 0.39.x still bundles SQLite
  3.53.4 for SQLCipher. Exploiting it needs a crafted database and `-wal` pair opened by the victim; under
  `open_sealed`, SQLCipher encrypts and HMAC-checks the WAL under the at-rest key, so forging one also needs that key. The impact is stale
  page-cache bytes returned to the same process. The core does not confine paths: the native caller must pass
  only app-controlled paths to `open_sealed` / `open`. Re-decide by 2027-02-28. Other SQLite fixes missing from
  3.46.1 are covered in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) section 3.4.
- **RUSTSEC-2026-0387**, `crypto-bigint` 0.5.5 (timing variability), reached through `elliptic-curve` 0.13
  (P-256, P-384, k256; for example `p256` -> `hpke-rs-rust-crypto` -> `openmls_rust_crypto`). The fix needs
  `elliptic-curve` 0.14, which the OpenMLS providers do not support yet. Profile 0x004E holds no P-256 / P-384 /
  k256 secret, so no secret-dependent operation runs in the affected code; a peer KeyPackage on another suite is
  refused, at most after a signature check on public inputs. Re-decide by 2027-01-31 or when the providers move to `elliptic-curve` 0.14.

Neither exposes secret data to network input.

RUSTSEC-2026-0374 (`basic-toml`, unmaintained) is also ignored, for the host-only binding generator in
`tools/uniffi-bindgen`; it is never compiled into the library. `askama` has dropped `basic-toml` upstream, but no
release carries that change yet.

The `rustix` and `url` advisories (RUSTSEC-2026-0486, RUSTSEC-2026-0592) are fixed by `rustix` 1.1.6 and `url`
2.5.9 and are no longer ignored.

**Not yet a CI gate:** fuzzing (`fuzz/`, `scripts/fuzz-campaign.sh`) is run by hand, not in CI.

To run the policy checks locally:

```sh
cargo deny check
cargo deny --manifest-path tools/uniffi-bindgen/Cargo.toml check
```

## Licence

oQultus is dual-licensed under either of

- MIT License ([LICENSE-MIT](LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option (`SPDX: MIT OR Apache-2.0`).

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this work by you, as defined in the Apache-2.0 licence, shall
be dual-licensed as above, without any additional terms or conditions.

Third-party dependencies keep their own licences, including MPL-2.0 for
`hpke-rs` and UniFFI; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Trademarks

"oQulta" and "oQultus" and the oQulta and oQultus names and logos (including
the files in `assets/brand/`) are trademarks of oQulta Inc. They are not
covered by the code licence above. The licence does not grant permission to use
these names or logos, except as needed to describe the origin of the software.
