# OpenMLS selection record

**Status:** historical selection record, written 22 Oct 2026 before integration, kept because the shipping
core still pins the release chosen here. Where this record and the code disagree, the code wins. In particular:
- the shipping profile uses ciphersuite **0x004E** (`MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519`), not the
  0x004F candidate recommended in §7 below; see [securecore-mls-profile-0.2.md](securecore-mls-profile-0.2.md)
  and the measurements in [evidence/suite-comparison/](evidence/suite-comparison/README.md);
- licences are as declared in `Cargo.toml` and enforced by `deny.toml` (oQultus's own code is MIT OR Apache-2.0;
  MPL-2.0 is allowed only for the named `hpke-rs*` and `uniffi*` crates).

Requirement this record answers: SecureCore uses MLS (RFC 9420) via a patched OpenMLS release whose security
history and upstream audit findings have been reviewed; that audit does not cover this integration.

## 1. What is pinned

| item | value |
|---|---|
| **OpenMLS** | **`openmls = "=0.9.2"`** (crates.io, published 22 Oct 2026, MIT) |
| companion crates | `openmls_traits =0.6.0`, `openmls_basic_credential =0.6.0`, `openmls_memory_storage =0.6.0` (tests) — all MIT |
| crypto provider | **`openmls_rust_crypto =0.6.0`**; its HPKE dependency `hpke-rs*` is MPL-2.0 (crate-scoped licence exception, unmodified, notices in `THIRD_PARTY_NOTICES.md`); no replacement HPKE provider |
| features | default plus `draft-ietf-mls-pq-ciphersuites`. **Never** `extensions-draft`, `targeted-messages-draft`, `virtual-clients-draft`, `crypto-debug`, `test-utils` in production builds (draft features are outside RFC 9420; `crypto-debug` prints secrets) |
| MSRV | OpenMLS 1.94; this workspace pins toolchain 1.99.0 (`rust-toolchain.toml`) |

**Why 0.9.2:** at selection time it was the only 0.9.x release with fixes for every published OpenMLS advisory
(§2), and 0.9.0 added the `DeserializeBytes` fuzz targets upstream. Advisories published after 22 Oct 2026 are
not reflected here; see §6.

## 2. Security history (OpenMLS GitHub security advisories, read 22 Oct 2026)

| advisory | severity | issue | affected | fixed |
|---|---|---|---|---|
| GHSA-94v4-rg25-x625 | medium | Removed leaves reappear when an external commit truncates and regrows the ratchet tree | ≥0.5.0 <0.8.3; 0.9.0–0.9.1 | 0.8.3, 0.9.2 |
| GHSA-p276-g3f3-wwgh | low | Rejected private messages can advance the sender ratchet and block later messages from that sender | <0.8.3; 0.9.0–0.9.1 | 0.8.3, 0.9.2 |
| GHSA-gc79-23g3-8g52 | **high** | Unbounded recursion while decoding invalid nested extensions can abort the process (remote DoS) | <0.8.2; 0.9.0 | 0.8.2, 0.9.1 |
| GHSA-w62v-gv48-63rh | medium | Pre-authentication extension decoding performs quadratic duplicate detection | <0.9.0 | 0.9.0 |
| GHSA-rrmv-c79f-cf5r | medium | Out-of-bounds panic in manual `DeserializeBytes` impls (remote DoS) | <0.9.0 | 0.9.0 |
| GHSA-8x3w-qj7j-gqhf | **high** | Improper tag validation | <0.7.2 | 0.7.2 |
| GHSA-qr9h-x63w-vqfm | medium | Improper persistence of the secret tree during message processing | 0.7.0 | 0.7.1 |

Other security-relevant fixes in the 0.9.0 changelog (no advisory): treemath helpers accepted a commit from
a sender outside the tree (openmls#2186); `GroupContextExtensions` could bypass `AppDataUpdate` immutability (openmls#2125);
trailing bytes in structured extensions were ignored (openmls#2134); `HpkePrivateKey`/`ExporterSecret` `Debug` no
longer prints secret bytes (openmls#2146). Unreleased (main): exported secrets become zeroizing `ExportedSecret<T>`
(openmls#2202); encoding of a value that would decode as a different variant now fails (openmls#2289).

**Reading of the history.** Seven advisories in about a year (plus the SRLabs audit, §3), three of them in the last two months, mostly
decoding DoS and state-handling bugs; two highs. The library is actively maintained and discloses
properly, but it is still finding parser and state bugs — advisories must be tracked continuously (§6)
and the integration fuzzed (see `fuzz/`).

**Dependencies with advisories (RustSec):** `hpke-rs` RUSTSEC-2026-0069/0070/0071 (incl. *nonce reuse in
HPKE context*) and `hpke-rs-rust-crypto` RUSTSEC-2026-0072 (missing all-zero X25519 check) — all fixed in
≥0.6.0; the pinned graph resolves `hpke-rs 0.7.0`. GHSA-g433-pq76-6cmf (hpke-rs bug fixes, Feb 2026).
`libcrux-*` crates carry many 2026 advisories (§3); the RustCrypto provider's active graph is clean except
the unmaintained-crate notice below.

## 3. Published audits and reviews — what they cover and what they do not

Primary sources: the report itself (https://blog.openmls.tech/SRL-OpenMLS_security_assurance_assessment.pdf,
41 pages, PDF SHA-256 `791eec15208055ac8b7f7268c606a3ee0b974eb184f6a7a181b2f1d854c38647` as downloaded
22 Oct 2026) and the maintainers' post of 27 May 2026
(https://blog.phnx.im/openmls-independent-security-audit/). The report was final on 3 Mar 2026 (v1.1) and
amended on 11 Mar 2026 (v1.2).

**SRLabs findings and status** (report Table 9; the maintainers' post says seven of eight are fixed, "published
with version 8.1 and 7.3", i.e. `openmls` 0.8.1 / 0.7.3, and the remaining Low is "being addressed"):

| ID | finding | severity | status in report | relevance to this core |
|---|---|---|---|---|
| S3-7 | MAC verification accepts truncated/empty tags | **High** | Mitigated (appears to match GHSA-8x3w-qj7j-gqhf "Improper tag validation", fixed 0.7.2) | fixed in any pin ≥ 0.7.2 |
| S2-5 | `MlsGroup.store()` does not check for GroupId collisions | Medium | Mitigated | fixed upstream |
| S2-2 | Past epoch credential lookup may fail after tree updates | Medium | Mitigated | fixed upstream |
| S2-6 | Clients joining MLS group do not fully verify support for group extensions | Medium | Mitigated | fixed upstream |
| S1-4 | Mismatches between documentation status of validations and code | Low | Mitigated | SRLabs still lists missing checks valn0312, valn1602–1604 as recommendations (§2.3) — verify at 0.9.2 |
| S1-3 | Desync between group state and storage provider (state changes are not atomic) | Low | **Acknowledged — not fixed** | **the storage provider must be atomic** — `securecore-store` keeps OpenMLS state and its own records in one SQLite transaction per operation |
| S0-1 | Unbounded allocations may slow down protocol and lead to DoS of group members | Info | **Risk Accepted** | **payload sizes must be bounded** before OpenMLS — the core enforces size limits (e.g. `MAX_WELCOME_BYTES`) before parsing |
| S0-8 | Small spec divergence in proposal list validation | Info | Mitigated | fixed upstream |

SRLabs also recommends strongly typed inputs on the `OpenMlsCrypto` trait (keys are passed as raw `&[u8]`, so a
provider may skip key validation) — relevant only for a custom provider; this core uses `openmls_rust_crypto`.


| review | covers | does not cover |
|---|---|---|
| **SRLabs, "OpenMLS Security Assurance Assessment"** (public, v1.2, 11 Mar 2026; funded by the Sovereign Tech Agency; 12 weeks from 16 Oct 2025) | Threat model (STRIDE), manual code review, static analysis, decoding/stateful/differential fuzzing of the `openmls`, `traits` and `basic_credential` crates **up to commit `a3402f2` of 22 Oct 2025** (the 0.7.x line); mitigation checks in the final report (3 Mar 2026) | **Crypto providers (`openmls_rust_crypto`, `openmls_libcrux_crypto`) and storage providers — explicitly out of scope**; the PoC client and delivery service; **everything added after `a3402f2`** — the whole 0.8 and 0.9 lines, incl. the PQ ciphersuites (0.9.0), targeted messages, virtual clients, the 0.9.x advisory fixes; any integration such as this one |
| NCC Group, public report "XMTP MLS implementation review" (Oct 2024, for Ephemera) | XMTP's `libxmtp`, which is built on OpenMLS | OpenMLS as such; any OpenMLS version after 2024; this core |
| Sovereign Tech Fund investment in OpenMLS (2022–23) | funding for spec alignment and robustness/testing | it is funding, not an audit |
| Least Authority, vodozemac (2022) | Matrix Olm/Megolm — not MLS | OpenMLS |
| `libcrux` (via `hpke-rs` 0.7) | formally verified primitives (HACL*/hax) for some algorithms | its Rust API wrappers, which have their own 2026 RustSec advisories; HPKE composition |
| mls-rs (AWS) | README: "not yet received a full security audit" | — |
| RFC 9420 / RFC 9750 | IETF standards with published academic analyses of TreeKEM and the key schedule | any implementation |

**No upstream audit or review covers this integration, the crypto/storage providers, or the 0.8–0.9 code the
pin uses.** The SRLabs audit covered the OpenMLS core crates as of 22 Oct 2025; about a year of changes (0.8.0
through 0.9.2, incl. the PQ suites and five later advisories) is unaudited. The credential binding, KeyPackage
handling, storage, device lifecycle, relay-ordering rules and the FFI are this repository's code and are covered
only by its own tests, fuzzing and internal AI-assisted review. The public statement is exactly:
*"Security testing includes automated analysis and AI-assisted code review. oQultus has not undergone an
independent external security audit."*

## 6. Continuous tracking

OpenMLS advisories are published as **GitHub security advisories and are not in the RustSec database**
(checked 22 Oct 2026: no `openmls` directory in `advisory-db/crates`), so cargo-audit/cargo-deny will **not**
flag them. Until they are imported into RustSec, they have to be checked separately: `scripts/openmls-advisory-check.py` queries
`GET /repos/openmls/openmls/security-advisories` (public, no token needed) and reports advisories affecting the pinned
version. It is run by hand; this repository has no scheduled CI job for it. A request upstream to publish to RustSec is also worth making.

## 7. Post-quantum suites — evaluation (22 Oct 2026)

**Why it matters.** MLS with a classical suite gives **no protection against harvest-now-decrypt-later**: an
adversary recording relay traffic today could decrypt it with a future quantum computer. Post-quantum
*authentication* is less urgent (signatures cannot be forged retroactively against past sessions).

**Standards status (22 Oct 2026).** `draft-ietf-mls-pq-ciphersuites` is at **-06 (19 Oct 2026), state
"Publication Requested / Submitted to IESG"** — near-final, but its code points are still **TBD1–TBD11**
(IANA assigns them at RFC publication). Its hybrid KEM ID `0x647a` (ML-KEM-768 + X25519 = X-Wing) comes
from `draft-ietf-hpke-pq-05`; X-Wing itself is `draft-connolly-cfrg-xwing-kem-11` (CFRG, not yet an RFC).
ML-KEM is FIPS 203 (final); ML-DSA is FIPS 204 (final).

**What OpenMLS 0.9.2 implements** (feature `draft-ietf-mls-pq-ciphersuites`, off by default;
`openmls_rust_crypto` lists them in `supported_ciphersuites()` only with that feature):

| OpenMLS name | code point used by OpenMLS | draft-06 | KEM | PQ for | notes |
|---|---|---|---|---|---|
| `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` | 0x004F (provisional) | TBD1 | X-Wing (ML-KEM-768+X25519) | confidentiality | hybrid; classical Ed25519 signatures; candidate recommended in this record |
| `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519` | 0x004E (provisional) | TBD2 | X-Wing | confidentiality | hybrid, SHA-384; **the suite the shipping profile uses** |
| `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44` | 0x0052 (provisional) | TBD9 | X-Wing | confidentiality + authentication | ML-DSA-44 signatures (2,420 B each) |
| `MLS_128_MLKEM768_AES256GCM_SHA384_Ed25519` | 0xF042 (private-use) | TBD6 | ML-KEM-768 only | confidentiality | not hybrid — loses classical security if ML-KEM breaks |
| `MLS_128_MLKEM768_AES256GCM_SHA384_P256` | 0x0050 (provisional) | TBD7 | ML-KEM-768 only | confidentiality | not hybrid |
| `MLS_192_MLKEM1024_AES256GCM_SHA384_P384` | 0x0042 (provisional) | TBD8 | ML-KEM-1024 only | confidentiality | not hybrid |
| `MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65` | 0x0051 (provisional) | TBD10 | ML-KEM-768 only | both | not hybrid |
| `MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87` | 0x0907 (provisional) | TBD11 | ML-KEM-1024 only | both | not hybrid |
| `MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87` | 0x0906 | — (not in -06) | ML-KEM-1024 | both | OpenMLS-specific legacy |
| `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` | 0x004D | — (not in -06) | X-Wing draft-01 | confidentiality | legacy experimental; **do not use** |
| draft TBD3/TBD4/TBD5 (ML-KEM + P-256/P-384 hybrids) | — | TBD3–5 | — | — | not implemented in 0.9.2 (commented out) |

OpenMLS's changelog says 0.9.0 uses the "draft v5 code points"; the draft is now at -06. **Every code point
above may change at RFC publication**, which would make a group created today wire-incompatible with
RFC-conformant peers until migrated (MLS can move a group to a new suite with ReInit; both ends run this core, so this is a
planned migration, not a dead end).

**Implementation maturity.** PQ suites arrived in OpenMLS 0.9.0 (Aug 2026) behind a draft feature flag and
are **not covered by the SRLabs audit** (§3). In the RustCrypto provider they rest on `x-wing 0.1.1`,
`ml-kem 0.3.3`, `ml-dsa 0.1.1` (RustCrypto, MIT/Apache, pre-1.0, no published audit found) via `hpke-rs`
0.7.0 (MPL-2.0). The libcrux route has formally verified ML-KEM but its wrappers carry 2026 RustSec
advisories; the shipping graph uses the RustCrypto provider. Current licence and advisory status of the
real graph is whatever `cargo deny check` reports on this repository.

**Interop availability.** mls-rs (the planned interop oracle) has PQ suites only behind its `post-quantum`
feature, with **private-use code points** (`ML_KEM_768_X25519 = 65100`, `ML_KEM_512/768/1024 = 65001–65003`),
its own comment says "there are no official PQ cipher suites", and its PQ KEMs come from the AWS-LC provider
(C; SecureCore's policy bans C crypto — acceptable only as a test-only oracle with a recorded exception).
So **PQ interop is not available out of the box**: it needs a code-point mapping on one side and a
test-only dependency exception, or must wait for both libraries to adopt the IANA values. Classical-suite
interop (0x0003) is unaffected.

**Mobile performance [estimate at the time; measured later in [evidence/suite-comparison/](evidence/suite-comparison/README.md)].** Compute: ML-KEM-768 encapsulation/
decapsulation is in the tens of microseconds on modern ARM phones, below X25519+network costs; ML-DSA-44
signing is ~1 ms. The cost is size: an X-Wing public key is 1,216 B and a ciphertext 1,120 B (vs 32 B), so
each KeyPackage grows by ~1.2 KB and each Commit/Welcome carries ~1.1 KB per encrypted path secret (a
2-device 1:1 conversation adds a few KB per Commit; application messages are unchanged). ML-DSA-44
suites add 2,420 B per signature on every message and 1,312 B per public key — material on mobile data and
for push-sized payloads.

**Risk comparison.**

| option | protects against HNDL | risks |
|---|---|---|
| **A. Hybrid X-Wing + Ed25519 (TBD1/TBD2, OpenMLS 0x004F/0x004E)** — chosen (0x004E) | yes (confidentiality) | draft suite and provisional code point may change → planned ReInit migration; PQ code not audited (SRLabs predates it); pre-1.0 RustCrypto PQ crates; no out-of-the-box interop oracle; classical security retained by the hybrid if ML-KEM fails |
| B. Hybrid + ML-DSA-44 (TBD9) | yes (both) | everything in A, plus ~2.4 KB per message signature and a draft signature profile; little near-term benefit |
| C. Pure ML-KEM suites (TBD6–8, 10–11) | yes | no classical fallback if ML-KEM or its implementation is broken; not recommended |
| D. Classical only (0x0003) | **no** | lowest implementation risk; RFC 9420 suite, the code path covered by OpenMLS's upstream audits (not an audit of this project), full interop with mls-rs |

**Outcome.** Option A was taken. After the measurements in
[evidence/suite-comparison/](evidence/suite-comparison/README.md) the shipping profile uses the SHA-384 variant
0x004E; 0x0001 (classical) remains only as a test comparison. A ReInit migration to the IANA code point is
needed when the RFC is published. Hybrid-suite interop with mls-rs is not available out of the box (see above);
`crates/securecore-testkit/tests/mls_rs_interop.rs` is a classical-suite (0x0003) sanity test of the library only,
not of the profile suite.

## Sources

- OpenMLS advisories: https://github.com/openmls/openmls/security/advisories ; changelog `CHANGELOG.md` on
  `openmls/openmls` main (read 22 Oct 2026)
- crates.io versions/licenses: https://crates.io/crates/openmls , `hpke-rs`, `openmls_rust_crypto`, `mls-rs`, `hpke`
- RustSec advisory DB (local clone used by cargo-audit 0.22.2, 1349 advisories)
- NCC Group, "Public Report – XMTP MLS Implementation Review": https://www.nccgroup.com/research/public-report-xmtp-mls-implementation-review/
- Sovereign Tech Fund, OpenMLS: https://sovereign.tech/tech/openmls
- SRLabs, "OpenMLS Security Assurance Assessment" v1.2 (11 Mar 2026): https://blog.openmls.tech/SRL-OpenMLS_security_assurance_assessment.pdf
- Phoenix R&D, "OpenMLS independent security audit: results, history, and what comes next" (27 May 2026): https://blog.phnx.im/openmls-independent-security-audit/
- IETF draft-ietf-mls-pq-ciphersuites-06 (19 Oct 2026, publication requested): https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/ ; draft-connolly-cfrg-xwing-kem-11; draft-ietf-hpke-pq-05
- OpenMLS `traits/src/types.rs` and `openmls_rust_crypto/src/provider.rs` at tag `v0.9.2`; mls-rs `mls-rs-core/src/crypto/cipher_suite.rs` (main)
