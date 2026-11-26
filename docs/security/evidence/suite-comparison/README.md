# Ciphersuite comparison (October 2026)

This measurement informed the choice of ciphersuite 0x004E for the shipping profile.

Harness: `crates/securecore-ffi/examples/suite_bench.rs`. It runs the same two-member flow as the
SecureCore profile for each suite, under identical conditions:
- OpenMLS 0.9.2 with the RustCrypto provider;
- in-memory storage;
- Ed25519 signatures;
- pure-ciphertext wire format with 256-byte padding;
- 120-byte plaintext.

It measures crypto + protocol only: **no SQLite, no JNI, no network**. Each figure is the median of a warm run
(`*-warm.txt`: 40 iterations, after a discarded 30-iteration run). The first, cold runs (`a07.txt`, `pixel.txt`)
show CPU clock ramp-up: on the Pixel the first suite measured slower.

Devices:
- Samsung Galaxy A07 (SM-A075F, MediaTek MT6789, Android 16), 2026-10-22T21:52Z;
- Google Pixel 9a (Tensor G4, Android 17), 2026-10-22T21:52Z;
- an x86-64 workstation (`host.txt`), for reference.

## Sizes (bytes; identical on every device)

| suite | KeyPackage | Welcome | add Commit | message (120 B plaintext) |
|---|---|---|---|---|
| **0x004F** ML-KEM-768+X25519 (X-Wing), AES-128-GCM, SHA-256, Ed25519 | 2,674 | 5,479 | 5,694 | 318 |
| **0x004E** ML-KEM-768+X25519 (X-Wing), AES-256-GCM, SHA-384, Ed25519 | 2,674 | 5,591 | 5,694 | 318 |
| **0x0001** X25519, AES-128-GCM, SHA-256, Ed25519 (classical) | 304 | 835 | 830 | 318 |

## Latency (ms, median, warm)

| operation | A07 0x004F | A07 0x004E | A07 0x0001 | Pixel 0x004F | Pixel 0x004E | Pixel 0x0001 |
|---|---|---|---|---|---|---|
| KeyPackage generation | 0.96 | 0.94 | 0.42 | 0.29 | 0.28 | 0.11 |
| create group + add peer (incl. KeyPackage validation, merge) | 4.06 | 4.16 | 2.23 | 1.40 | 1.36 | 0.71 |
| join from Welcome | 2.38 | 2.50 | 1.33 | 0.79 | 0.78 | 0.38 |
| encrypt a message | 0.152 | 0.163 | 0.152 | 0.054 | 0.057 | 0.052 |
| decrypt a message | 0.257 | 0.268 | 0.257 | 0.077 | 0.079 | 0.074 |

## iPhone 13 (iOS 26.6.1): 0x004E only, different harness

From an on-device self-test (22 Oct 2026). It ran the SecureCore core through
Swift; the storage path differs from the harness above, so it is **not directly comparable**:
- KeyPackage 2,676 B, Welcome 5,611 B, Commit 5,710 B, message 334 B;
- create group 3.3 ms, join 1.8 ms, encrypt/decrypt about 0.3 ms.

0x004F and 0x0001 have **not** been measured on the iPhone.

## Reading

- **0x004F vs 0x004E.** Same KEM, so the same post-quantum protection and the same KeyPackage size. 0x004F's
  Welcome is 112 B smaller (SHA-256 vs SHA-384 secrets). Latency is within measurement noise on both phones.
- **PQ hybrid vs classical (0x0001).** The PQ suites cost about +2.4 KB per KeyPackage (×21 KeyPackages per
  device on the relay ≈ +50 KB) and +4.6 KB per Welcome, once per new conversation. Creating and joining a group
  takes about 2× as long, but both stay under 5 ms on the low-end A07. Message size and encrypt/decrypt time are
  unchanged: the KEM is only used when keys change.
- **What the user feels is storage, not crypto.** In a lab app with SQLite storage, creating a group took 94–115 ms
  and decrypting a message 20–28 ms on the A07. That is one
  to two orders of magnitude more than the crypto above.
