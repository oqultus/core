# SecureCore attachments — design (`OQA1`)

Status: design record (October 2026). The file format (§3) and the core API (§4) are implemented in
`crates/securecore-core/src/attachment.rs` and exposed by `crates/securecore-ffi`. Sections about the blob
service, the apps and the transfer flows are summarised for context only; those components are not part of this
repository and their behaviour is **not verified by anything in it**.
Scope: photos, files and voice notes in the SecureCore build (1:1 and MLS groups), on the shared Rust core.

## 0. Summary

| Question | Answer in this design |
|---|---|
| Key | 32 random bytes per upload from the OS CSPRNG, inside the core. Never derived from content, never reused (forwarding re-encrypts) |
| Encryption | STREAM (Hoang–Reyhanitabar–Rogaway–Vizár 2015) over ChaCha20-Poly1305, 64 KiB chunks, via RustCrypto `aead::stream::StreamBE32` (`aead 0.5.2` + `chacha20poly1305 0.10.1`, both already in the shipping graph through OpenMLS). STREAM in the style of the age file format (age itself uses an 11-byte counter, a zero nonce and no AAD). No new primitive and no new crate; it does enable a feature that has never shipped before (aead `stream`) and adds direct dependencies of `securecore-core` on `aead`, `chacha20poly1305` and `hkdf` (one hkdf version pinned, §4) |
| Where it runs | In the Rust core, file-to-file, constant memory. JavaScript never holds attachment bytes |
| Storage | Ciphertext only, in an object store (Cloudflare R2), uploaded and downloaded with short-lived presigned URLs issued by a control plane that runs with the relay |
| What the MLS message carries | key, ciphertext SHA-256, plaintext size, MIME, blob id, retrieval secret, store id, and for photos/voice a small inline thumbnail / waveform. All inside the MLS application message, so the relay and the store see none of it |
| Metadata the server still sees | padded ciphertext size (Padmé: size known to within ~12%, exact for small files), upload and download times, IP addresses per object (Cloudflare R2 sees the uploader's and every downloader's IP), the uploader's identity until expiry. The operator of the relay host can link uploader to downloaders in real time (§10). Not: content, type, file name, exact plaintext size |
| Limits | photo ≤ 16 MiB after re-encode, voice ≤ 15 min / 16 MiB, file ≤ 100 MiB; server ceiling 101 MiB; tokens only for identities with standing, per-identity and per-IP quotas, a global daily byte cap (server side) |
| Resumable | Uploads: S3 multipart (8 MiB parts) with resume through the control plane. Downloads: HTTP Range into an app-private temp file |
| Expiry | Sliding window: a blob expires 30 days after its commit or its last download, and at most 90 days after commit (server configuration, not core code) |

## 1. Requirements and non-goals

Must:
1. End-to-end: plaintext and keys exist only on sender and recipient devices.
2. Use the same versioned SecureCore core on Android and iOS (one implementation, no per-platform
   crypto). The attachment format is versioned and tested cross-platform against one core tag.
3. No invented primitives or protocols. The chunked AEAD is an existing, analysed construction in an existing
   RustCrypto crate.
4. Survive app kill, network loss and relaunch in the middle of an upload or download.
5. Fail closed: a recipient never shows or saves bytes that did not pass every check (§4 open order).
6. Keep the legacy (pre-SecureCore) media path separate: the SecureCore build uses only this format.

Not built (designed-for): video playback inside the app (videos travel as files), streaming
playback while downloading, multi-device, "delete for everyone" (the owner-delete endpoint is in the API so
it can be added without a format change), view-once, server-side thumbnails or transcoding (never).

## 2. Threat model

Adversaries: the blob store / Cloudflare, the control plane, the relay, a network attacker, a malicious group
member (has keys for the messages it receives), a malicious sender, a removed group member.

| Attack (brief list) | Defence |
|---|---|
| **Key reuse** | Fresh 32-byte key per upload from `getrandom` in the core. No convergent encryption. Forwarding and "resend" re-encrypt with a new key and a new blob. A unit test asserts that sealing the same file twice yields different keys and ciphertexts. The STREAM nonce prefix is random too (defence in depth; uniqueness already follows from the fresh key) |
| **Truncation** | STREAM's last-chunk flag is in the nonce: dropping trailing chunks makes the new last chunk fail authentication. Plus: the recipient checks ciphertext length and SHA-256 against the descriptor before decrypting, and checks the decrypted length equals the declared plaintext size |
| **Chunk reordering / duplication** | The chunk counter is in the nonce; any reorder, duplicate or splice fails authentication |
| **Blob swap** (store or relay serves another object) | Ciphertext SHA-256 from the MLS message is checked before decryption; a swapped object also fails AEAD under the per-file key. The blob id is opaque and random; the store id in the message selects a configured base URL, never a URL chosen by the sender |
| **Header tampering** | The 16-byte header is authenticated: it is the AAD of every chunk, and it is covered by the ciphertext hash |
| **Malicious sender** (different content for different recipients) | Within one descriptor, the hash pins one ciphertext and the blob is immutable after commit (single PUT is presigned with `If-None-Match: *`, so nothing can overwrite an existing object; multipart objects exist only once CompleteMultipartUpload runs at commit; the control plane refuses new capabilities for a committed id; test: a PUT after commit fails). Key commitment is not needed: the key is per file and the hash pins the ciphertext. **Equivocation across recipients is not prevented by the attachment format:** if an app fans a group message out as separate 1:1 messages, a sender can give each member a different descriptor, exactly as it can give each a different text. In a native MLS group chat (one PrivateMessage for every member, [securecore-groups-design.md](securecore-groups-design.md)) all members receive the same descriptor |
| **MIME sniffing / confused rendering** | The declared MIME is a hint only. The app renders inline only an allowlist (JPEG, PNG, WebP, HEIC → shown as decoded bitmap; M4A/AAC for voice) and only if the decrypted bytes' magic matches the declared type; otherwise the item is a generic file. Never inline: SVG, HTML, PDF, video, anything else. No auto-open. Opening a file hands it to the OS viewer through the existing FileProvider (Android) / `UIDocumentInteractionController` (iOS) after an explicit tap, with the **allowlisted** MIME (never the sender's raw string); installable types (APK, `.mobileconfig`, etc.) are never handed to an install intent, only saved |
| **Zero-click decoder exposure** | Thumbnails and auto-downloaded photos are decoded with no user action. Mitigations: magic-byte check, pixel ceiling, platform decoders only, auto-download limited to photos and voice ≤ 16 MiB from conversation members. Decoding in an isolated process is a later hardening item (not implemented); stated as a residual risk |
| **Path traversal on save** | The file name from the message is display-only. The core writes only to paths created by the native layer inside app-private dirs (`noBackupFilesDir`/`cacheDir` on Android, `Library/Caches` / `Application Support` on iOS), with `create_new` (no overwrite, no symlink follow) and a temp-then-rename. "Save" goes through MediaStore / Storage Access Framework (Android) and the share sheet / document picker (iOS) with a sanitised name: path separators, `..`, NUL and control/bidi characters removed, length ≤ 128, extension from the allowlisted MIME |
| **Decompression bombs / decoder bugs** | Thumbnails ≤ 12 KiB and ≤ 256 px declared; decoded with platform decoders with a pixel ceiling (e.g. 64 MP for full images, refuse above). Platform decoder bugs remain a residual risk shared with every messenger |
| **Server learns who talks to whom** | The control plane gets no recipient list or conversation id, and download needs only blob id + retrieval secret (no identity), so the blob tables hold no uploader↔downloader link. But the relay itself sees every envelope's `to` list and Cloudflare sees per-object IPs, so an operator or an attacker controlling the relay host or R2 logs **can** correlate uploads with recipients by timing and IP. Not claimed as hidden (§10) |
| **Leaked control-plane database** | Gives blob ids and secret hashes, not secrets: cannot mint download URLs. Gives no keys |
| **Removed group member** | Keeps what it already received (unavoidable). New attachments use new keys inside MLS messages it can no longer decrypt |
| **Abuse (storage flooding, free hosting, Sybil identities)** | Identities are free to mint (the relay authenticates any Ed25519 key), so per-identity quotas alone are bypassable. Blob tokens go only to identities with standing; plus per-IP caps, a global daily byte cap with a kill switch, an R2 cost alarm, expiry, exact-size uploads, uncommitted reservations swept (server side) |
| **Replay of an old attachment message** | MLS replay protection already rejects it; a second delivery of the same message deduplicates on message id |

## 3. Ciphertext format (`OQA1`)

```
offset  size  field
0       4     magic "OQA1" (0x4F 0x51 0x41 0x31)
4       1     version = 0x01
5       1     chunk size exponent = 16  (plaintext chunk = 65,536 bytes; any other value is refused)
6       2     reserved = 0x0000 (refused if not zero)
8       7     STREAM nonce prefix, random
15      1     reserved = 0x00
16      ...   chunks: ChaCha20-Poly1305(payload_key, nonce = prefix ‖ counter_be32 ‖ last_flag, aad = header[0..16])
              each full chunk is 65,536 + 16 bytes; the last chunk is 1..65,536 + 16 bytes
```

- `payload_key = HKDF-SHA256(ikm = file_key, salt = header[0..16], info = "oQulta attachment v1 payload")`.
  This domain-separates the file key from any future use (e.g. a thumbnail key) and binds the header.
- Plaintext before chunking = content ‖ zero padding to the **Padmé** length of `len(content)` (Nikitin et al.,
  PURBs, PETS 2019; ≤ 12% overhead, leaks O(log log n) bits of size). The descriptor carries the true size; the
  decryptor checks the padding bytes are all zero and fails closed otherwise.
- Empty files are refused at send. Maximum plaintext 100 MiB; Padmé(100 MiB) is exactly 100 MiB, so the maximum
  ciphertext is 16 + 104,857,600 + 1,600 × 16 bytes ≈ 100.03 MiB. Padmé leaves small sizes nearly exact (e.g.
  sizes under 8 bytes are exact and small sizes are padded by only a few bytes), so it hides size only coarsely.
- `chash = SHA-256(entire ciphertext object, header included)`.

The format is specified here and in the core's rustdoc; KATs (fixed key, prefix and input → exact bytes) are
in the core's tests and run on both platforms through the FFI (cross-platform vector test).

## 4. Core API (Rust, exposed through UniFFI)

Module `securecore-core::attachment` (pure, `Read`/`Write` based, `#![forbid(unsafe_code)]`) and three
FFI functions in `securecore-ffi`:

```rust
/// Seal `src` into `dst` (dst must not exist). Returns the secrets for the descriptor.
fn attachment_seal_file(src_path: String, dst_path: String) -> Result<SealedAttachment, AttachmentError>;
struct SealedAttachment { file_key: Vec<u8> /*32*/, chash: Vec<u8> /*32*/, plain_size: u64, cipher_size: u64 }

/// Verify and open `src` into `dst` (dst must not exist). Writes `dst.part`, fsyncs, renames only after every check.
fn attachment_open_file(src_path: String, dst_path: String, file_key: Vec<u8>, chash: Vec<u8>,
                        plain_size: u64) -> Result<(), AttachmentError>;

/// Padmé length for a plaintext size, so the app can reserve the exact ciphertext size before sealing.
fn attachment_cipher_size(plain_size: u64) -> u64;
```

Open order: size check (file length == expected cipher size for `plain_size`; this also fixes which chunk is
last, by position) → header parse → chunk-by-chunk decrypt, hashing the ciphertext as it is read (one pass),
writing only the first `plain_size` bytes to `dst.part` → every padding byte zero, including padding that
spans chunk boundaries → final SHA-256 compare (constant-time) → fsync → rename with no-replace semantics
(`renameat2(RENAME_NOREPLACE)` on Linux, `renameatx_np(RENAME_EXCL)` on Apple platforms; plain `rename` overwrites).
As implemented, Android uses a check-then-rename instead, because the app seccomp filter on Android 8–10 kills
the process on `renameat2`; destinations there are app-private with random names (see `publish` in
`attachment.rs`).
Nothing is released before the hash and every tag check pass: `dst.part` is not readable by the app until the
rename. Any failure deletes `dst.part` and returns a typed
error (`Truncated`, `HashMismatch`, `BadHeader`, `AuthFailed`, `BadPadding`, `SizeMismatch`, `Io`). Keys are
`Zeroizing` inside Rust; the copy handed to the app crosses into JS to be placed in the MLS app object (the
same exposure the message text itself has — noted, not new).

Memory: two 64 KiB buffers, independent of file size. Tests: round-trip at sizes 1, 65,535, 65,536, 65,537,
multi-MiB, 100 MiB; every mutation class (bit flip in each region, truncate at every chunk boundary, drop last
chunk, swap two chunks, duplicate a chunk, append a chunk, header field changes, wrong key, wrong hash, wrong
size, non-zero padding); `dst` exists / is a symlink → refused; property tests; a fuzz target for
`attachment_open` on arbitrary input. A mutation test confirms each check is load-bearing.

Dependencies: `securecore-core` adds direct dependencies on `aead =0.5.2` (feature `stream`, new in the
shipping feature set), `chacha20poly1305 =0.10.1` and `hkdf =0.12.4` (the graph also has hkdf 0.13.0 via hpke-rs;
the core uses one pinned version); CI runs cargo-deny (advisories, licences, bans, sources) on it.

Code lives in `crates/securecore-core/src/attachment.rs`; FFI additions in their own block of
`crates/securecore-ffi/src/lib.rs`. The attachment format is versioned by its own header, not by the MLS
profile. Android and iOS pin the same core tag.

## 10. Metadata minimisation (honest list)

What is visible, and to whom:
- **Blob tables (control plane):** the uploader's identity, padded size and times, until expiry. No downloader
  identity (download needs no identity); downloads are only counted.
- **The relay process** (the control plane runs in the same service): it also routes the MLS envelopes and sees their `to` lists and
  times. Whoever operates or compromises the relay host can therefore correlate "identity X uploaded a blob"
  with "X then sent envelopes to Y, Z" and with download times — i.e. link uploader to recipients in real time.
  Running `/blob/v2` as a separate service would not remove this for a host-level attacker.
- **Cloudflare R2:** the IP of the uploader and of every downloader for each object, with times — a per-object
  IP graph.
- **Size:** Padmé hides size only to within ~12% (exact for small files).
- **Not visible to any server:** content, type, file name, the key, the retrieval secret (until a download
  presents it), the exact plaintext size, the conversation id, which message referenced the blob.

Public privacy text must not claim more than this list, and must not say attachments are unlinkable. Later
hardening (not implemented): a fetch proxy so R2 sees the relay host instead of device IPs; dropping
the owner link at commit.
