# Dependency and licence inventory

The lockfile (`Cargo.lock`) and `deny.toml` are the source of truth; this file is the human-readable record.
CI runs `cargo deny check licenses bans sources` on the workspace and on `tools/uniffi-bindgen`, so a dependency
whose licence, source or ban status breaks the policy fails the build. CI also runs `cargo deny check
advisories`; accepted advisories are listed with their reachability in `deny.toml` and README.md, "Supply-chain checks".

Regenerate the data below with `scripts/inventory.sh` (`cargo tree` plus `cargo deny list`).

## 1. Shipped library (`securecore-ffi` and everything it links)

Recorded 2026-11-27 from `cargo tree -p securecore-ffi --edges normal,build` on the committed lockfile:
222 crate versions (runtime and build-time), all from crates.io.

### Policy

* **Allowed licences:** Apache-2.0, Apache-2.0 WITH LLVM-exception, MIT, BSD-3-Clause, Unicode-3.0. A crate with
  an SPDX expression is accepted when the expression is satisfied by these (for example `MIT OR Unlicense`).
* **Named exceptions** (per crate, `deny.toml`):
  * **MPL-2.0** for `hpke-rs`, `hpke-rs-crypto`, `hpke-rs-rust-crypto` (HPKE used by OpenMLS's RustCrypto
    provider) and the UniFFI crates `uniffi`, `uniffi_core`, `uniffi_macros`, `uniffi_meta`,
    `uniffi_internal_macros`, `uniffi_pipeline` (plus `uniffi_bindgen`, `uniffi_udl` in the host-only binding
    generator). MPL-2.0 is file-level copyleft: these crates are used unmodified from crates.io, keep their
    licence, and their source is available from crates.io and upstream; attribution is in
    `THIRD_PARTY_NOTICES.md`. Any other MPL-2.0 crate fails the gate.
  * **Zlib** for `foldhash` (hasher under `rusqlite`), **ISC** for `libloading` (host build tooling only).
  * Every other copyleft licence (GPL, LGPL, AGPL, SSPL, EUPL, CDDL) is denied.
* **Sources:** crates.io only; unknown registries and git dependencies are denied.
* **Bans:** the libsignal/zkgroup crates (AGPL-3.0, clean-room rule), `openssl`, `libsodium-sys`,
  `sodiumoxide`. `openssl-sys` is allowed only under `libsqlite3-sys` and `openssl-src` only under `openssl-sys`
  (vendored OpenSSL as SQLCipher's cipher provider; `scripts/openssl-scope-guard.sh` checks in CI that no MLS
  crate depends on it).
* **Own code:** the SecureCore crates are "MIT OR Apache-2.0", with `unsafe_code = "forbid"` (`securecore-ffi`:
  `deny`, for the UniFFI scaffolding).

### Licence counts

| licence expression | crates |
|---|---|
| MIT OR Apache-2.0 (incl. `Apache-2.0 OR MIT`, `MIT/Apache-2.0`) | 156 |
| Unicode-3.0 (ICU4X crates, via `url`/`idna`) | 18 |
| MIT | 17 |
| MPL-2.0 (named exceptions above) | 9 |
| Apache-2.0 | 7 |
| BSD-3-Clause (dalek crates, `subtle`) | 6 |
| Unlicense OR MIT | 4 |
| Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 2 |
| (MIT OR Apache-2.0) AND Unicode-3.0 (`unicode-ident`) | 1 |
| BSD-2-Clause OR Apache-2.0 OR MIT (`zerocopy`) | 1 |
| Zlib (`foldhash`, named exception) | 1 |

### Cryptographic and storage dependencies

| crate | version | licence | role |
|---|---|---|---|
| `openmls` | 0.9.2 | MIT | MLS protocol (RFC 9420) |
| `openmls_rust_crypto`, `openmls_traits`, `openmls_basic_credential` | 0.6.0 | MIT | OpenMLS crypto provider and traits |
| `openmls_sqlite_storage` | 0.3.0 | MIT | OpenMLS storage on SQLite |
| `hpke-rs`, `hpke-rs-crypto`, `hpke-rs-rust-crypto` | 0.7.0 | MPL-2.0 | HPKE (RFC 9180) for MLS |
| `x-wing` | 0.1.1 | Apache-2.0 OR MIT | X-Wing hybrid KEM (suite 0x004E) |
| `ml-kem` | 0.3.3 | Apache-2.0 OR MIT | ML-KEM-768 |
| `ml-dsa` | 0.1.1 | Apache-2.0 OR MIT | in the OpenMLS provider graph; not used by suite 0x004E |
| `x25519-dalek` | 2.0.1, 3.0.0 | BSD-3-Clause | X25519 |
| `ed25519-dalek` | 2.2.0 | BSD-3-Clause | Ed25519 signatures |
| `aes-gcm` | 0.10.3 | Apache-2.0 OR MIT | AES-256-GCM |
| `sha2` | 0.10.9, 0.11.1 | MIT OR Apache-2.0 | SHA-256 / SHA-384 |
| `zeroize` | 1.9.1 | Apache-2.0 OR MIT | clearing secrets from memory |
| `rusqlite` | 0.37.0 | MIT | SQLite access |
| `libsqlite3-sys` | 0.35.0 | MIT | bundled SQLCipher (BSD-3-Clause) amalgamation |
| `openssl-sys`, `openssl-src` | 0.9.117, 300.6.1+3.6.3 | MIT; MIT/Apache-2.0 (OpenSSL itself Apache-2.0) | SQLCipher's cipher provider only |
| `uniffi` | 0.32.2 | MPL-2.0 | Kotlin/Swift bindings |

No audit coverage is claimed for any dependency (see 2, provenance notes, and `docs/security/openmls-selection.md`
for the published OpenMLS audit and what it does not cover).

## 2. Legacy scaffold (`oqulta-secure-core`), recorded 2026-10-10

This section describes the earlier non-MLS scaffold crate only. It is not part of the shipped library and is kept
for its known-answer tests.

### Policy

* **Allowed licenses:** Apache-2.0, Apache-2.0 WITH LLVM-exception, MIT, BSD-3-Clause, Unicode-3.0; plus MPL-2.0 for the named `hpke-rs*` and `uniffi*` crates only (`THIRD_PARTY_NOTICES.md`). Any other SPDX expression, including every other copyleft license (GPL, LGPL, AGPL, MPL elsewhere, SSPL, EUPL, CDDL), fails `cargo deny check licenses`. SecureCore itself is "MIT OR Apache-2.0". Multi-licensed crates are accepted when at least one alternative is on the list (cargo-deny evaluates the SPDX expression).
* **Allowed sources:** crates.io only. No git dependencies, no vendored source.
* **Banned crates:** `libsignal-protocol`, `libsignal-core`, `libsignal-net`, `zkgroup` (AGPL-3.0, clean-room rule); `openssl`, `libsodium-sys`, `sodiumoxide` (C toolchain, not pure Rust). `openssl-sys` and `openssl-src` are admitted only under `libsqlite3-sys` (SQLCipher), see the workspace section above.
* **Unsafe code:** `#![forbid(unsafe_code)]` in this crate. Some dependencies use `unsafe` internally (curve25519-dalek SIMD backends, getrandom syscalls, generic-array); those are widely deployed implementations the policy admits deliberately; no audit coverage is claimed for them (see Provenance notes).

### Summary

| scope | crates |
|---|---|
| runtime + build-time (compiled into or used to build the library) | 37 |
| dev/test only (never linked into the library) | 9 |

### Cryptographic dependencies (runtime)

| crate | version | license | role | upstream |
|---|---|---|---|---|
| `aead` | 0.5.2 | MIT OR Apache-2.0 | AEAD traits | https://github.com/RustCrypto/AEADs |
| `block-buffer` | 0.10.4 | MIT OR Apache-2.0 | hash block buffering | https://github.com/RustCrypto/utils |
| `chacha20` | 0.9.1 | Apache-2.0 OR MIT | ChaCha20 stream cipher (RFC 8439) | https://github.com/RustCrypto/stream-ciphers |
| `chacha20poly1305` | 0.10.1 | Apache-2.0 OR MIT | ChaCha20-Poly1305 AEAD (RFC 8439) | https://github.com/RustCrypto/AEADs |
| `cipher` | 0.4.4 | MIT OR Apache-2.0 (*) | cipher traits | https://github.com/RustCrypto/traits |
| `cpufeatures` | 0.2.17 | MIT OR Apache-2.0 | runtime CPU feature detection for SIMD backends |  |
| `crypto-common` | 0.1.7 | MIT OR Apache-2.0 (*) | RustCrypto common traits | https://github.com/RustCrypto/utils |
| `curve25519-dalek` | 4.1.3 | BSD-3-Clause (*) | Curve25519 arithmetic (backs both dalek crates) | https://github.com/dalek-cryptography/curve25519-dalek |
| `curve25519-dalek-derive` | 0.1.1 | MIT/Apache-2.0 | proc-macro used by curve25519-dalek (build-time) |  |
| `digest` | 0.10.7 | MIT OR Apache-2.0 (*) | hash traits | https://github.com/RustCrypto/utils |
| `ed25519` | 2.2.3 | Apache-2.0 OR MIT | Ed25519 signature type | https://github.com/RustCrypto/signatures |
| `ed25519-dalek` | 2.2.0 | BSD-3-Clause | Ed25519 (RFC 8032) | https://github.com/dalek-cryptography/curve25519-dalek |
| `generic-array` | 0.14.7 | MIT (*) | fixed-size array type |  |
| `getrandom` | 0.2.17 | MIT OR Apache-2.0 | OS entropy binding | https://github.com/rust-random/getrandom |
| `hkdf` | 0.12.4 | MIT OR Apache-2.0 | HKDF (RFC 5869) | https://github.com/RustCrypto/KDFs |
| `hmac` | 0.12.1 | MIT OR Apache-2.0 | HMAC (RFC 2104) | https://github.com/RustCrypto/MACs |
| `inout` | 0.1.4 | MIT OR Apache-2.0 | in-place buffer type | https://github.com/RustCrypto/traits |
| `opaque-debug` | 0.3.1 | MIT OR Apache-2.0 | redacting Debug for cipher state | https://github.com/RustCrypto/utils |
| `poly1305` | 0.8.0 | Apache-2.0 OR MIT | Poly1305 one-time MAC (RFC 8439) | https://github.com/RustCrypto/AEADs |
| `rand_core` | 0.6.4 | MIT OR Apache-2.0 (*) | CSPRNG traits | https://github.com/rust-random/rand |
| `sha2` | 0.10.9 | MIT OR Apache-2.0 (*) | SHA-256 / SHA-512 (FIPS 180-4) | https://github.com/RustCrypto/hashes |
| `signature` | 2.2.0 | Apache-2.0 OR MIT | signature traits | https://github.com/RustCrypto/traits |
| `subtle` | 2.6.1 | BSD-3-Clause | constant-time comparison | https://github.com/dalek-cryptography/subtle |
| `typenum` | 1.20.1 | MIT OR Apache-2.0 | type-level integers |  |
| `universal-hash` | 0.5.1 | MIT OR Apache-2.0 | universal-hash traits | https://github.com/RustCrypto/AEADs |
| `x25519-dalek` | 2.0.1 | BSD-3-Clause | X25519 (RFC 7748) | https://github.com/dalek-cryptography/curve25519-dalek |
| `zeroize` | 1.9.1 | Apache-2.0 OR MIT (*) | secret erasure | https://github.com/RustCrypto/utils |
| `zeroize_derive` | 1.5.0 | Apache-2.0 OR MIT | derive macro for zeroize (build-time) | https://github.com/RustCrypto/utils |

### Other runtime and build-time dependencies

| crate | version | license | note |
|---|---|---|---|
| `cfg-if` | 1.0.5 | MIT OR Apache-2.0 | conditional compilation macro |
| `libc` | 0.2.190 | MIT OR Apache-2.0 | FFI bindings used by getrandom on Unix |
| `proc-macro2` | 1.0.107 | MIT OR Apache-2.0 (*) | proc-macro support (build-time) |
| `quote` | 1.0.47 | MIT OR Apache-2.0 (*) | proc-macro support (build-time) |
| `rustc_version` | 0.4.1 | MIT OR Apache-2.0 | build script of curve25519-dalek (build-time) |
| `semver` | 1.0.28 | MIT OR Apache-2.0 | dependency of rustc_version (build-time) |
| `syn` | 2.0.119 | MIT OR Apache-2.0 (*) | proc-macro support (build-time) |
| `unicode-ident` | 1.0.26 | (MIT OR Apache-2.0) AND Unicode-3.0 | proc-macro support (build-time) |
| `version_check` | 0.9.5 | MIT/Apache-2.0 | build script of generic-array (build-time) |

### Dev/test-only dependencies

Used by the known-answer tests to load JSON fixtures and decode hex. Not part of the library.

| crate | version | license |
|---|---|---|
| `hex` | 0.4.3 | MIT OR Apache-2.0 |
| `itoa` | 1.0.18 | MIT OR Apache-2.0 |
| `memchr` | 2.8.3 | Unlicense OR MIT |
| `serde` | 1.0.229 | MIT OR Apache-2.0 |
| `serde_core` | 1.0.229 | MIT OR Apache-2.0 |
| `serde_derive` | 1.0.229 | MIT OR Apache-2.0 |
| `serde_json` | 1.0.151 | MIT OR Apache-2.0 |
| `syn` | 3.0.6 | MIT OR Apache-2.0 |
| `zmij` | 1.0.23 | MIT |

### Provenance notes

* `curve25519-dalek`, `x25519-dalek`, `ed25519-dalek` and `subtle` are dalek-cryptography crates (BSD-3-Clause). The RustCrypto crates (`chacha20poly1305`, `chacha20`, `poly1305`, `hkdf`, `hmac`, `sha2`, `zeroize` and their trait crates) are Apache-2.0 OR MIT. `getrandom` and `rand_core` are rust-random crates (Apache-2.0 OR MIT); `getrandom` binds the OS entropy source. `fiat-crypto` is generated, formally verified field arithmetic from MIT PLV, pulled in by curve25519-dalek as an optional backend (MIT OR Apache-2.0 OR BSD-1-Clause).
* **No audit coverage is claimed here for any dependency.** Some upstreams publish third-party audit reports; whether a report exists, which revision it covers and what it excludes has not been verified by this project and is therefore not stated. If a reviewer wants an audit claim in this inventory it is added with the exact report, the exact upstream revision it covers, and the gap between that revision and the pinned version. **This crate itself is unaudited.**
* No dependency in this graph is derived from, links to, or vendors `libsignal` or any other GPL/AGPL code. The bans in `deny.toml` make that a build-time property, not a review-time one.
