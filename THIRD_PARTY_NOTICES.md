# Third-party notices — oQultus (SecureCore)

oQultus (SecureCore)'s own source code is dual-licensed under the **MIT License** (`LICENSE-MIT`) or the
**Apache License 2.0** (`LICENSE-APACHE`), at your option (`MIT OR Apache-2.0`). It uses third-party
crates that remain under their own licenses, listed here. Nothing in this file changes those licenses.

The full per-crate inventory of the current dependency graph (name, version, license, source) is
`docs/dependency-inventory.md`. CI (job `supply-chain`) runs `cargo deny check advisories licenses bans sources` on the
workspace and on `tools/uniffi-bindgen` and fails the build if any crate's license is outside `deny.toml`.

## 1. Permissive dependencies (current graph)

Except for the MPL-2.0 crates in section 2 and the single-crate exceptions in section 3 (`foldhash`, Zlib;
`libloading`, ISC), every crate in the current SecureCore graph is under MIT, Apache-2.0 (or Apache-2.0 WITH
LLVM-exception), BSD-3-Clause or Unicode-3.0 (alone or as one alternative of its SPDX expression), mostly dual "MIT OR Apache-2.0" (RustCrypto, rust-random, serde) and
BSD-3-Clause (dalek-cryptography: `curve25519-dalek`, `ed25519-dalek`, `x25519-dalek`, `subtle`). Their
license texts ship inside each crate on crates.io. Before a binary release, the notices bundle is generated
from the resolved graph (e.g. `cargo about generate` or `cargo deny list`) and must include the full text
of each license and any Apache-2.0 `NOTICE` file — this is release-checklist work, not yet automated.

| crate(s) | purpose | license | source |
|---|---|---|---|
| `argon2` 0.5.3 | Vault envelope Argon2id password derivation | MIT OR Apache-2.0 | https://crates.io/crates/argon2/0.5.3 |
| `blake2` 0.10.6 | Argon2's BLAKE2b hash | MIT OR Apache-2.0 | https://crates.io/crates/blake2/0.10.6 |

## 2. MPL-2.0 dependencies (approved by name)

MPL-2.0 is approved **only** for
the crates below, used **unmodified** from crates.io. It is not allowed for any other crate.

| crate(s) | purpose | license | source |
|---|---|---|---|
| `hpke-rs`, `hpke-rs-crypto`, `hpke-rs-rust-crypto` | HPKE (RFC 9180), pulled in by OpenMLS's RustCrypto provider (`openmls_rust_crypto`) | MPL-2.0 | https://crates.io/crates/hpke-rs · upstream repository https://github.com/celabshq/libcrux (as listed on crates.io) |
| `uniffi`, `uniffi_core`, `uniffi_macros`, `uniffi_meta`, `uniffi_internal_macros`, `uniffi_pipeline`, `uniffi_bindgen`, `uniffi_udl` | Kotlin/Swift bindings for Android and iOS | MPL-2.0 | https://crates.io/crates/uniffi · https://github.com/mozilla/uniffi-rs |

**Compiled into the shipped library** (`Cargo.lock`): `hpke-rs`, `hpke-rs-crypto`, `hpke-rs-rust-crypto`
0.7.0 and `uniffi`, `uniffi_core`, `uniffi_macros`, `uniffi_internal_macros`, `uniffi_meta`, `uniffi_pipeline`
0.32.2 (the proc-macro and metadata crates run at build time only). `uniffi_bindgen` and `uniffi_udl` are compiled
only into the host-only binding generator (`tools/uniffi-bindgen`, which has its own lockfile). The root
`Cargo.lock` also lists `hpke-rs-libcrux` (MPL-2.0), `uniffi_bindgen` and `uniffi_udl` as optional dependencies
that no enabled feature compiles; `scripts/lock-only-guard.sh` fails CI if `hpke-rs-libcrux` or `uniffi_bindgen`
enters the compiled graph, and `cargo deny` would reject `hpke-rs-libcrux` because it has no exception. The UniFFI-**generated**
Kotlin bindings are produced at build time and are not committed.

**What MPL-2.0 requires of oQulta (file-level copyleft):**
- The MPL-2.0-covered files stay under MPL-2.0. SecureCore and the oQulta app may be distributed under their
  own licenses (MIT OR Apache-2.0 for SecureCore) because the MPL-covered files are kept separate and unmodified
  ("Larger Work", MPL-2.0 §3.3).
- **Source availability:** anyone receiving a binary that contains these crates must be told where the
  source of the MPL-covered files can be obtained (MPL-2.0 §3.2). For unmodified crates, the crates.io
  download for the exact version in `Cargo.lock`, and the upstream repository, satisfy this. The app's
  third-party notices screen must list each crate, its exact version, "MPL-2.0", and those links.
- **If oQulta ever modifies** an MPL-2.0 file, the modified file must be published under MPL-2.0. Policy:
  do not patch these crates; fix upstream instead.
- MPL-2.0 license text: https://www.mozilla.org/en-US/MPL/2.0/

## 3. Other notice duties

- `openmls`, `openmls_traits`, `openmls_basic_credential`, `openmls_rust_crypto`, `openmls_sqlite_storage`,
  `openmls_memory_storage`: MIT.
- `libcrux-*`, `hax-lib*`, `core-models`: Apache-2.0 only (license text and any `NOTICE` must ship).
- `foldhash` 0.1.5: Zlib (admitted for this crate in `deny.toml`).
- `libloading`: ISC, host build only (not in the Android graph), admitted for this crate in `deny.toml`.
- Bundled C code (at rest): `libsqlite3-sys` 0.35.0 (MIT) compiles its bundled **SQLCipher**
  amalgamation (SQLite 3.46.1, public domain, with SQLCipher 4.6.1 community by Zetetic LLC, **BSD-3-Clause**; the copyright
  notice and conditions in `libsqlite3-sys/sqlcipher/LICENSE` must ship with the binary).
- **OpenSSL 3.6.3** via `openssl-src` 300.6.1+3.6.3 (crate MIT/Apache-2.0; OpenSSL itself **Apache-2.0**) and
  `openssl-sys` 0.9.117 (MIT), vendored and statically linked, **only** as SQLCipher's cipher provider for the
  at-rest store. `deny.toml` `wrappers`
  allow only `libsqlite3-sys` → `openssl-sys` → `openssl-src`, and `scripts/openssl-scope-guard.sh` checks in CI
  that no MLS or message-crypto crate depends on OpenSSL. MLS cryptography is OpenMLS + RustCrypto only.

## 4. Android lab app (Gradle, not Rust)

| artifact | version | license |
|---|---|---|
| net.java.dev.jna:jna (AAR) | 5.17.0 | Apache-2.0 OR LGPL-2.1-or-later — used under **Apache-2.0** |
| com.squareup.okhttp3:okhttp | 4.12.0 | Apache-2.0 |
| com.squareup.okio:okio | 3.6.0 | Apache-2.0 |
| org.jetbrains.kotlin:kotlin-stdlib | 1.9.24 | Apache-2.0 |

No libsignal component is present (`scripts/no-libsignal-scan.sh`; `deny.toml` bans the libsignal crates by
name).

## 5. Full list of the shipped native library's graph (crate, version, declared license)

Generated with `cargo tree -p securecore-ffi --target aarch64-linux-android -e normal` (proc-macro crates
run at build time and are not in the binary). Every crate is the unmodified crates.io release of the listed version
(source: `https://crates.io/crates/<crate>/<version>`; `deny.toml` `[sources]` denies any other registry or git source).

| crate | version | license |
|---|---|---|
| aead | v0.5.2 | MIT OR Apache-2.0 |
| aes-gcm | v0.10.3 | Apache-2.0 OR MIT |
| aes | v0.8.4 | MIT OR Apache-2.0 |
| aho-corasick | v1.1.5 | Unlicense OR MIT |
| anyhow | v1.0.104 | MIT OR Apache-2.0 |
| async-trait | v0.1.92 | MIT OR Apache-2.0 |
| base16ct | v0.2.0 | Apache-2.0 OR MIT |
| base64ct | v1.8.3 | Apache-2.0 OR MIT |
| bitflags | v2.13.2 | MIT OR Apache-2.0 |
| block-buffer | v0.10.4 | MIT OR Apache-2.0 |
| block-buffer | v0.12.1 | MIT OR Apache-2.0 |
| bytes | v1.12.1 | MIT |
| camino | v1.2.6 | MIT OR Apache-2.0 |
| cargo_metadata | v0.23.1 | MIT |
| cargo-platform | v0.3.3 | MIT OR Apache-2.0 |
| cfg-if | v1.0.5 | MIT OR Apache-2.0 |
| chacha20poly1305 | v0.10.1 | Apache-2.0 OR MIT |
| chacha20 | v0.9.1 | Apache-2.0 OR MIT |
| cipher | v0.4.4 | MIT OR Apache-2.0 |
| cmov | v0.5.4 | Apache-2.0 OR MIT |
| const-oid | v0.10.2 | Apache-2.0 OR MIT |
| const-oid | v0.9.6 | Apache-2.0 OR MIT |
| cpufeatures | v0.2.17 | MIT OR Apache-2.0 |
| cpufeatures | v0.3.1 | MIT OR Apache-2.0 |
| crossbeam-deque | v0.8.8 | MIT OR Apache-2.0 |
| crossbeam-epoch | v0.9.21 | MIT OR Apache-2.0 |
| crossbeam-utils | v0.8.23 | MIT OR Apache-2.0 |
| crypto-bigint | v0.5.5 | Apache-2.0 OR MIT |
| crypto-common | v0.1.7 | MIT OR Apache-2.0 |
| crypto-common | v0.2.2 | MIT OR Apache-2.0 |
| ctr | v0.9.2 | MIT OR Apache-2.0 |
| ctutils | v0.4.3 | Apache-2.0 OR MIT |
| curve25519-dalek | v4.1.3 | BSD-3-Clause |
| curve25519-dalek | v5.0.0 | BSD-3-Clause |
| deranged | v0.5.9 | MIT OR Apache-2.0 |
| der | v0.7.10 | Apache-2.0 OR MIT |
| der | v0.8.2 | Apache-2.0 OR MIT |
| digest | v0.10.7 | MIT OR Apache-2.0 |
| digest | v0.11.3 | MIT OR Apache-2.0 |
| displaydoc | v0.2.7 | MIT OR Apache-2.0 |
| ecdsa | v0.16.9 | Apache-2.0 OR MIT |
| ed25519-dalek | v2.2.0 | BSD-3-Clause |
| ed25519 | v2.2.3 | Apache-2.0 OR MIT |
| either | v1.19.0 | MIT OR Apache-2.0 |
| elliptic-curve | v0.13.8 | Apache-2.0 OR MIT |
| equivalent | v1.0.3 | Apache-2.0 OR MIT |
| errno | v0.3.14 | MIT OR Apache-2.0 |
| fallible-iterator | v0.3.0 | MIT/Apache-2.0 |
| fallible-streaming-iterator | v0.1.9 | MIT/Apache-2.0 |
| fastrand | v2.5.0 | Apache-2.0 OR MIT |
| ff | v0.13.1 | MIT/Apache-2.0 |
| foldhash | v0.1.5 | Zlib |
| form_urlencoded | v1.2.3 | MIT OR Apache-2.0 |
| fs-err | v3.3.2 | MIT OR Apache-2.0 |
| generic-array | v0.14.7 | MIT |
| getrandom | v0.2.17 | MIT OR Apache-2.0 |
| getrandom | v0.4.3 | MIT OR Apache-2.0 |
| ghash | v0.5.1 | Apache-2.0 OR MIT |
| group | v0.13.0 | MIT/Apache-2.0 |
| hashbrown | v0.15.5 | MIT OR Apache-2.0 |
| hashbrown | v0.17.1 | MIT OR Apache-2.0 |
| hashlink | v0.10.0 | MIT OR Apache-2.0 |
| hax-lib-macros | v0.3.7 | Apache-2.0 |
| hax-lib | v0.3.7 | Apache-2.0 |
| heck | v0.5.0 | MIT OR Apache-2.0 |
| hkdf | v0.12.4 | MIT OR Apache-2.0 |
| hkdf | v0.13.0 | MIT OR Apache-2.0 |
| hmac | v0.12.1 | MIT OR Apache-2.0 |
| hmac | v0.13.0 | MIT OR Apache-2.0 |
| hpke-rs-crypto | v0.7.0 | MPL-2.0 |
| hpke-rs-rust-crypto | v0.7.0 | MPL-2.0 |
| hpke-rs | v0.7.0 | MPL-2.0 |
| hybrid-array | v0.4.15 | MIT OR Apache-2.0 |
| icu_collections | v2.4.0 | Unicode-3.0 |
| icu_locale_core | v2.4.0 | Unicode-3.0 |
| icu_normalizer_data | v2.4.0 | Unicode-3.0 |
| icu_normalizer | v2.4.0 | Unicode-3.0 |
| icu_properties_data | v2.4.0 | Unicode-3.0 |
| icu_properties | v2.4.0 | Unicode-3.0 |
| icu_provider | v2.4.0 | Unicode-3.0 |
| idna_adapter | v1.2.2 | Apache-2.0 OR MIT |
| idna | v1.1.0 | MIT OR Apache-2.0 |
| indexmap | v2.14.2 | Apache-2.0 OR MIT |
| inout | v0.1.4 | MIT OR Apache-2.0 |
| itoa | v1.0.18 | MIT OR Apache-2.0 |
| k256 | v0.13.4 | Apache-2.0 OR MIT |
| keccak | v0.2.2 | Apache-2.0 OR MIT |
| kem | v0.3.0 | Apache-2.0 OR MIT |
| libcrux-intrinsics | v0.0.8 | Apache-2.0 |
| libcrux-platform | v0.0.3 | Apache-2.0 |
| libcrux-secrets | v0.0.6 | Apache-2.0 |
| libcrux-sha3 | v0.0.10 | Apache-2.0 |
| libcrux-traits | v0.0.8 | Apache-2.0 |
| libc | v0.2.190 | MIT OR Apache-2.0 |
| libsqlite3-sys | v0.35.0 | MIT |
| linux-raw-sys | v0.12.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| litemap | v0.8.3 | Unicode-3.0 |
| log | v0.4.34 | MIT OR Apache-2.0 |
| memchr | v2.8.3 | Unlicense OR MIT |
| ml-dsa | v0.1.1 | Apache-2.0 OR MIT |
| ml-kem | v0.3.3 | Apache-2.0 OR MIT |
| module-lattice | v0.2.3 | Apache-2.0 OR MIT |
| num-conv | v0.2.2 | MIT OR Apache-2.0 |
| num-traits | v0.2.19 | MIT OR Apache-2.0 |
| once_cell | v1.21.4 | MIT OR Apache-2.0 |
| opaque-debug | v0.3.1 | MIT OR Apache-2.0 |
| openmls_basic_credential | v0.6.0 | MIT |
| openmls_memory_storage | v0.6.0 | MIT |
| openmls_rust_crypto | v0.6.0 | MIT |
| openmls_serialization_helpers | v0.1.0 | MIT |
| openmls_sqlite_storage | v0.3.0 | MIT |
| openmls_traits | v0.6.0 | MIT |
| openmls | v0.9.2 | MIT |
| p256 | v0.13.2 | Apache-2.0 OR MIT |
| p384 | v0.13.1 | Apache-2.0 OR MIT |
| pem-rfc7468 | v0.7.0 | Apache-2.0 OR MIT |
| percent-encoding | v2.3.2 | MIT OR Apache-2.0 |
| pkcs8 | v0.10.2 | Apache-2.0 OR MIT |
| pkcs8 | v0.11.0 | Apache-2.0 OR MIT |
| poly1305 | v0.8.0 | Apache-2.0 OR MIT |
| polyval | v0.6.2 | Apache-2.0 OR MIT |
| potential_utf | v0.1.6 | Unicode-3.0 |
| powerfmt | v0.2.1 | MIT OR Apache-2.0 |
| ppv-lite86 | v0.2.21 | MIT OR Apache-2.0 |
| primeorder | v0.13.6 | Apache-2.0 OR MIT |
| proc-macro2 | v1.0.107 | MIT OR Apache-2.0 |
| quote | v1.0.47 | MIT OR Apache-2.0 |
| rand_chacha | v0.10.0 | MIT OR Apache-2.0 |
| rand_chacha | v0.3.1 | MIT OR Apache-2.0 |
| rand_core | v0.10.1 | MIT OR Apache-2.0 |
| rand_core | v0.6.4 | MIT OR Apache-2.0 |
| rand | v0.10.3 | MIT OR Apache-2.0 |
| rayon-core | v1.13.0 | MIT OR Apache-2.0 |
| rayon | v1.12.0 | MIT OR Apache-2.0 |
| refinery-core | v0.9.2 | MIT OR Apache-2.0 |
| refinery-macros | v0.9.2 | MIT OR Apache-2.0 |
| refinery | v0.9.2 | MIT |
| regex-automata | v0.4.18 | MIT OR Apache-2.0 |
| regex-syntax | v0.8.11 | MIT OR Apache-2.0 |
| regex | v1.13.1 | MIT OR Apache-2.0 |
| rfc6979 | v0.4.0 | Apache-2.0 OR MIT |
| rusqlite | v0.37.0 | MIT |
| rustix | v1.1.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| same-file | v1.0.6 | Unlicense/MIT |
| sec1 | v0.7.3 | Apache-2.0 OR MIT |
| semver | v1.0.28 | MIT OR Apache-2.0 |
| serde_bytes | v0.11.19 | MIT OR Apache-2.0 |
| serde_core | v1.0.229 | MIT OR Apache-2.0 |
| serde_derive | v1.0.229 | MIT OR Apache-2.0 |
| serde_json | v1.0.151 | MIT OR Apache-2.0 |
| serde_spanned | v1.1.2 | MIT OR Apache-2.0 |
| serde | v1.0.229 | MIT OR Apache-2.0 |
| sha2 | v0.10.9 | MIT OR Apache-2.0 |
| sha2 | v0.11.1 | MIT OR Apache-2.0 |
| sha3 | v0.12.0 | MIT OR Apache-2.0 |
| shake | v0.1.0 | MIT OR Apache-2.0 |
| signature | v2.2.0 | Apache-2.0 OR MIT |
| signature | v3.0.0 | Apache-2.0 OR MIT |
| siphasher | v1.0.4 | MIT OR Apache-2.0 |
| smallvec | v1.16.3 | MIT OR Apache-2.0 |
| spki | v0.7.3 | Apache-2.0 OR MIT |
| spki | v0.8.1 | Apache-2.0 OR MIT |
| sponge-cursor | v0.1.0 | MIT OR Apache-2.0 |
| stable_deref_trait | v1.2.1 | MIT OR Apache-2.0 |
| static_assertions | v1.1.0 | MIT OR Apache-2.0 |
| subtle | v2.6.1 | BSD-3-Clause |
| synstructure | v0.14.0 | MIT |
| syn | v2.0.119 | MIT OR Apache-2.0 |
| syn | v3.0.6 | MIT OR Apache-2.0 |
| tempfile | v3.27.0 | MIT OR Apache-2.0 |
| thiserror-impl | v2.0.21 | MIT OR Apache-2.0 |
| thiserror | v2.0.21 | MIT OR Apache-2.0 |
| time-core | v0.1.9 | MIT OR Apache-2.0 |
| time | v0.3.55 | MIT OR Apache-2.0 |
| tinystr | v0.8.5 | Unicode-3.0 |
| tls_codec_derive | v0.5.0 | Apache-2.0 OR MIT |
| tls_codec | v0.5.0 | Apache-2.0 OR MIT |
| toml_datetime | v1.1.2+spec-1.1.0 | MIT OR Apache-2.0 |
| toml_parser | v1.1.5+spec-1.1.0 | MIT OR Apache-2.0 |
| toml | v1.1.8+spec-1.1.0 | MIT OR Apache-2.0 |
| toml_writer | v1.1.3+spec-1.1.0 | MIT OR Apache-2.0 |
| typenum | v1.20.1 | MIT OR Apache-2.0 |
| unicode-ident | v1.0.26 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| uniffi_core | v0.32.2 | MPL-2.0 |
| uniffi_internal_macros | v0.32.2 | MPL-2.0 |
| uniffi_macros | v0.32.2 | MPL-2.0 |
| uniffi_meta | v0.32.2 | MPL-2.0 |
| uniffi_pipeline | v0.32.2 | MPL-2.0 |
| uniffi | v0.32.2 | MPL-2.0 |
| universal-hash | v0.5.1 | MIT OR Apache-2.0 |
| url | v2.5.9 | MIT OR Apache-2.0 |
| utf8_iter | v1.0.4 | Apache-2.0 OR MIT |
| walkdir | v2.5.0 | Unlicense/MIT |
| winnow | v1.0.4 | MIT |
| writeable | v0.6.4 | Unicode-3.0 |
| x25519-dalek | v2.0.1 | BSD-3-Clause |
| x25519-dalek | v3.0.0 | BSD-3-Clause |
| x-wing | v0.1.1 | Apache-2.0 OR MIT |
| yoke-derive | v0.8.4 | Unicode-3.0 |
| yoke | v0.8.4 | Unicode-3.0 |
| zerocopy | v0.8.63 | BSD-2-Clause OR Apache-2.0 OR MIT |
| zerofrom-derive | v0.1.8 | Unicode-3.0 |
| zerofrom | v0.1.8 | Unicode-3.0 |
| zeroize_derive | v1.5.0 | Apache-2.0 OR MIT |
| zeroize | v1.9.1 | Apache-2.0 OR MIT |
| zerotrie | v0.2.5 | Unicode-3.0 |
| zerovec-derive | v0.11.7 | Unicode-3.0 |
| zerovec | v0.11.9 | Unicode-3.0 |
| zmij | v1.0.23 | MIT |
