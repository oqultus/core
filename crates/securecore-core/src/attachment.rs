//! Encrypted attachments: the `OQA1` file format.
//!
//! Design: `docs/security/securecore-attachments-design.md` §3–§4.
//! Nothing here is a new primitive or a new
//! protocol:
//!
//! * the chunked AEAD is STREAM (Hoang, Reyhanitabar, Rogaway and Vizár,
//!   "Online Authenticated-Encryption and its Nonce-Reuse
//!   Misuse-Resistance", CRYPTO 2015), as implemented by RustCrypto's
//!   `aead::stream::StreamBE32`, over ChaCha20-Poly1305 (RFC 8439);
//! * the payload key comes from HKDF-SHA-256 (RFC 5869);
//! * the padding is Padmé (Nikitin et al., "Reducing Metadata Leakage from
//!   Encrypted Files and Communication with PURBs", PETS 2019).
//!
//! Format:
//!
//! ```text
//! header (16 bytes, the AAD of every chunk and the HKDF salt):
//!   "OQA1" | version 0x01 | chunk exponent 16 | 0x0000 | nonce prefix (7) | 0x00
//! chunks: ChaCha20-Poly1305(payload_key,
//!                           nonce = prefix | counter_be32 | last_flag,
//!                           aad = header)
//!   over content || zero padding up to padme(len(content)),
//!   in 65,536-byte plaintext chunks; the last chunk is 1..=65,536 bytes.
//! chash = SHA-256(header || all chunks)
//! ```
//!
//! A fresh 32-byte file key and a fresh nonce prefix come from the OS CSPRNG
//! for every seal. Nothing is derived from the content, so sealing the same
//! file twice gives unrelated ciphertexts.
//!
//! Opening checks, in order: the ciphertext length is exactly the length the
//! declared plaintext size implies (this fixes which chunk is last); the
//! header; every chunk tag, in order, with the last-chunk flag only on the
//! final chunk; every padding byte is zero; the SHA-256 of the whole object
//! equals the expected hash. Only then is the plaintext made visible at the
//! destination path (a no-replace rename from a random 0600 staging file).
//! Destination directories must be app-private and neither indexed nor
//! backed up (Android `filesDir`/`noBackupFilesDir`; iOS Application Support
//! or Caches, excluded from backup), because unverified plaintext sits in a
//! staging file there while an operation runs.
//! Any failure removes the staging file; [`sweep_staging`] removes those left
//! by a killed process.
//!
//! The plaintext size is not inside the ciphertext (the store must not learn
//! it); it is declared by the sender inside the MLS message next to the key.
//! A declared size within the same Padmé bucket as the true one therefore
//! opens with padding zeros exposed or content cut off; only the sender, who
//! holds the key anyway, can declare it.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::stream::{DecryptorBE32, EncryptorBE32};
use chacha20poly1305::aead::{KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore as _};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Magic bytes at the start of every attachment object.
pub const MAGIC: [u8; 4] = *b"OQA1";
/// Format version in byte 4.
pub const VERSION: u8 = 1;
/// Plaintext chunk size exponent in byte 5. No other value is accepted.
pub const CHUNK_EXPONENT: u8 = 16;
/// Plaintext bytes per chunk (2^[`CHUNK_EXPONENT`]).
pub const CHUNK_BYTES: usize = 65_536;
const CHUNK_U64: u64 = 65_536;
/// ChaCha20-Poly1305 tag length.
pub const TAG_BYTES: usize = 16;
/// Header length.
pub const HEADER_BYTES: usize = 16;
const HEADER_U64: u64 = 16;
const TAG_U64: u64 = 16;
/// Length of the STREAM nonce prefix (12-byte nonce minus 4-byte counter and 1-byte flag).
pub const NONCE_PREFIX_BYTES: usize = 7;
/// File key length.
pub const KEY_BYTES: usize = 32;
/// SHA-256 length.
pub const HASH_BYTES: usize = 32;
/// Largest plaintext accepted (design §9: files ≤ 100 MiB).
pub const MAX_PLAINTEXT_BYTES: u64 = 100 * 1024 * 1024;

/// HKDF info for the payload key.
const PAYLOAD_INFO: &[u8] = b"oQulta attachment v1 payload";

/// Errors. Every one is final; no partial plaintext is ever left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachmentError {
    /// Plaintext is empty (refused at send).
    Empty,
    /// Plaintext larger than [`MAX_PLAINTEXT_BYTES`].
    TooLarge,
    /// The source changed size while it was being sealed.
    SourceChanged,
    /// A key or hash argument has the wrong length.
    BadArgument,
    /// The ciphertext length does not match the declared plaintext size.
    SizeMismatch,
    /// The header is not a valid `OQA1` v1 header.
    BadHeader,
    /// A chunk failed authentication (tamper, truncation, reordering, wrong key).
    AuthFailed,
    /// Padding bytes are not all zero.
    BadPadding,
    /// The ciphertext hash does not match the expected hash.
    HashMismatch,
    /// The destination (or its `.part` file) already exists.
    DestinationExists,
    /// Filesystem error.
    Io(String),
}

impl std::fmt::Display for AttachmentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for AttachmentError {}

impl From<io::Error> for AttachmentError {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::AlreadyExists {
            Self::DestinationExists
        } else {
            Self::Io(e.kind().to_string())
        }
    }
}

/// What the sender puts in the descriptor after sealing.
pub struct Sealed {
    /// The per-file key. Message content: it rides only inside the MLS message.
    pub file_key: Zeroizing<[u8; KEY_BYTES]>,
    /// SHA-256 of the whole ciphertext object.
    pub chash: [u8; HASH_BYTES],
    /// Plaintext bytes.
    pub plain_size: u64,
    /// Ciphertext bytes (equals [`cipher_size`] of `plain_size`).
    pub cipher_size: u64,
}

impl std::fmt::Debug for Sealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sealed")
            .field("file_key", &"<redacted>")
            .field("chash", &self.chash)
            .field("plain_size", &self.plain_size)
            .field("cipher_size", &self.cipher_size)
            .finish()
    }
}

/// Padmé length for `len` bytes (PURBs, PETS 2019, Algorithm 1).
///
/// Lengths 0 and 1 are returned unchanged. Defined for every `len` up to
/// [`MAX_PLAINTEXT_BYTES`] (callers check the limit first); larger values
/// saturate instead of wrapping.
pub fn padme(len: u64) -> u64 {
    if len < 2 {
        return len;
    }
    let e = (u64::BITS - 1).saturating_sub(len.leading_zeros()); // floor(log2 len) ≥ 1
    let s = u32::BITS.saturating_sub(e.leading_zeros()); // floor(log2 e) + 1
    let z = e.saturating_sub(s);
    let mask = (1u64 << z).saturating_sub(1); // z ≤ 62
    len.saturating_add(mask) & !mask
}

/// Number of chunks for a padded plaintext length (at least one).
fn chunk_count(padded: u64) -> u64 {
    padded.div_ceil(CHUNK_U64)
}

/// Exact ciphertext length for a plaintext of `plain_size` bytes, or `None`
/// if `plain_size` is 0 or above [`MAX_PLAINTEXT_BYTES`].
pub fn cipher_size(plain_size: u64) -> Option<u64> {
    if plain_size == 0 || plain_size > MAX_PLAINTEXT_BYTES {
        return None;
    }
    let padded = padme(plain_size);
    let tags = chunk_count(padded).checked_mul(TAG_U64)?;
    HEADER_U64.checked_add(padded)?.checked_add(tags)
}

fn header(prefix: &[u8; NONCE_PREFIX_BYTES]) -> [u8; HEADER_BYTES] {
    let [p0, p1, p2, p3, p4, p5, p6] = *prefix;
    let [m0, m1, m2, m3] = MAGIC;
    [
        m0,
        m1,
        m2,
        m3,
        VERSION,
        CHUNK_EXPONENT,
        0,
        0,
        p0,
        p1,
        p2,
        p3,
        p4,
        p5,
        p6,
        0,
    ]
}

fn parse_header(h: &[u8; HEADER_BYTES]) -> Result<[u8; NONCE_PREFIX_BYTES], AttachmentError> {
    let [m0, m1, m2, m3, v, c, r0, r1, p0, p1, p2, p3, p4, p5, p6, r2] = *h;
    if [m0, m1, m2, m3] != MAGIC
        || v != VERSION
        || c != CHUNK_EXPONENT
        || r0 != 0
        || r1 != 0
        || r2 != 0
    {
        return Err(AttachmentError::BadHeader);
    }
    Ok([p0, p1, p2, p3, p4, p5, p6])
}

fn cipher_for(
    file_key: &[u8; KEY_BYTES],
    header: &[u8; HEADER_BYTES],
) -> Result<ChaCha20Poly1305, AttachmentError> {
    let hk = Hkdf::<Sha256>::new(Some(header), file_key);
    let mut okm = Zeroizing::new([0u8; KEY_BYTES]);
    hk.expand(PAYLOAD_INFO, okm.as_mut())
        .map_err(|_| AttachmentError::Io("hkdf".into()))?;
    Ok(ChaCha20Poly1305::new(okm.as_ref().into()))
}

fn internal(what: &str) -> AttachmentError {
    AttachmentError::Io(format!("internal: {what}"))
}

/// Length of chunk `i`'s plaintext slice (padded) and of its content part.
/// `remaining_padded ≥ 1` and `remaining_content ≤ remaining_padded` hold
/// for every chunk by construction.
fn chunk_lens(
    remaining_padded: u64,
    remaining_content: u64,
) -> Result<(usize, usize), AttachmentError> {
    let this_len = remaining_padded.min(CHUNK_U64);
    let content_len = remaining_content.min(this_len);
    let this_len = usize::try_from(this_len).map_err(|_| internal("chunk length"))?;
    let content_len = usize::try_from(content_len).map_err(|_| internal("content length"))?;
    Ok((this_len, content_len))
}

fn as_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Seal exactly `plain_size` bytes from `src` into `dst` with a caller-chosen
/// key and nonce prefix. Fails if `src` has more or fewer bytes.
///
/// Only for known-answer tests and fuzzing (feature `kat`): a caller-chosen
/// key makes key reuse possible, so the app surface only has [`seal_file`],
/// which draws the key and prefix from the OS CSPRNG.
#[cfg(any(test, feature = "kat"))]
#[doc(hidden)]
pub fn seal_with<R: Read, W: Write>(
    src: R,
    plain_size: u64,
    dst: W,
    file_key: &[u8; KEY_BYTES],
    prefix: &[u8; NONCE_PREFIX_BYTES],
) -> Result<[u8; HASH_BYTES], AttachmentError> {
    seal_inner(src, plain_size, dst, file_key, prefix)
}

fn seal_inner<R: Read, W: Write>(
    src: R,
    plain_size: u64,
    dst: W,
    file_key: &[u8; KEY_BYTES],
    prefix: &[u8; NONCE_PREFIX_BYTES],
) -> Result<[u8; HASH_BYTES], AttachmentError> {
    if plain_size == 0 {
        return Err(AttachmentError::Empty);
    }
    if plain_size > MAX_PLAINTEXT_BYTES {
        return Err(AttachmentError::TooLarge);
    }
    let padded = padme(plain_size);
    let chunks = chunk_count(padded);
    let header = header(prefix);
    let mut enc = Some(EncryptorBE32::from_aead(
        cipher_for(file_key, &header)?,
        prefix.into(),
    ));
    let mut hasher = Sha256::new();
    let mut src = src;
    let mut dst = dst;

    dst.write_all(&header)?;
    hasher.update(header);

    let mut remaining_content = plain_size;
    let mut remaining_padded = padded;
    let mut buf = Zeroizing::new(vec![0u8; CHUNK_BYTES]);
    for i in 1..=chunks {
        let (this_len, content_len) = chunk_lens(remaining_padded, remaining_content)?;
        let chunk = buf
            .get_mut(..this_len)
            .ok_or_else(|| internal("chunk slice"))?;
        let (content, padding) = chunk.split_at_mut(content_len);
        read_exact_or_changed(&mut src, content)?;
        padding.fill(0);
        let payload = Payload {
            msg: chunk,
            aad: &header,
        };
        // The last chunk consumes the encryptor (STREAM last-block flag).
        let ct = match (i == chunks, enc.take()) {
            (true, Some(e)) => e.encrypt_last(payload),
            (false, Some(mut e)) => {
                let r = e.encrypt_next(payload);
                enc = Some(e);
                r
            }
            (_, None) => return Err(internal("encryptor state")),
        }
        .map_err(|_| internal("encrypt"))?;
        dst.write_all(&ct)?;
        hasher.update(&ct);
        remaining_content = remaining_content.saturating_sub(as_u64(content_len));
        remaining_padded = remaining_padded.saturating_sub(as_u64(this_len));
    }
    // The source must end exactly here.
    let mut probe = [0u8; 1];
    if src.read(&mut probe)? != 0 {
        return Err(AttachmentError::SourceChanged);
    }
    dst.flush()?;
    Ok(hasher.finalize().into())
}

fn read_exact_or_changed<R: Read>(src: &mut R, buf: &mut [u8]) -> Result<(), AttachmentError> {
    src.read_exact(buf).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            AttachmentError::SourceChanged
        } else {
            AttachmentError::from(e)
        }
    })
}

/// Verify and open `ciphertext` (exactly `cipher_size(plain_size)` bytes)
/// into `dst`, writing only the `plain_size` content bytes.
///
/// `dst` receives plaintext as chunks verify, so callers must not expose it
/// until this returns `Ok`; [`open_file`] guarantees that with a `.part` file.
pub fn open_with<R: Read, W: Write>(
    ciphertext: R,
    dst: W,
    file_key: &[u8; KEY_BYTES],
    chash: &[u8; HASH_BYTES],
    plain_size: u64,
) -> Result<(), AttachmentError> {
    cipher_size(plain_size).ok_or(AttachmentError::SizeMismatch)?;
    let mut src = ciphertext;
    let mut dst = dst;
    let mut hasher = Sha256::new();

    let mut header = [0u8; HEADER_BYTES];
    read_exact_or_size(&mut src, &mut header)?;
    hasher.update(header);
    let prefix = parse_header(&header)?;

    let padded = padme(plain_size);
    let chunks = chunk_count(padded);
    let mut dec = Some(DecryptorBE32::from_aead(
        cipher_for(file_key, &header)?,
        (&prefix).into(),
    ));

    let mut remaining_content = plain_size;
    let mut remaining_padded = padded;
    let mut buf = vec![0u8; CHUNK_BYTES.saturating_add(TAG_BYTES)];
    for i in 1..=chunks {
        let (this_len, content_len) = chunk_lens(remaining_padded, remaining_content)?;
        let ct = buf
            .get_mut(..this_len.saturating_add(TAG_BYTES))
            .ok_or_else(|| internal("chunk slice"))?;
        read_exact_or_size(&mut src, ct)?;
        hasher.update(&*ct);
        let payload = Payload {
            msg: &*ct,
            aad: &header,
        };
        // The last-block flag is expected exactly on the final chunk, whose
        // position is fixed by the declared size.
        let pt = match (i == chunks, dec.take()) {
            (true, Some(d)) => d.decrypt_last(payload),
            (false, Some(mut d)) => {
                let r = d.decrypt_next(payload);
                dec = Some(d);
                r
            }
            (_, None) => return Err(internal("decryptor state")),
        }
        .map_err(|_| AttachmentError::AuthFailed)?;
        let pt = Zeroizing::new(pt);
        if pt.len() < content_len {
            return Err(AttachmentError::AuthFailed);
        }
        let (content, padding) = pt.split_at(content_len);
        if padding.iter().fold(0u8, |acc, b| acc | b) != 0 {
            return Err(AttachmentError::BadPadding);
        }
        dst.write_all(content)?;
        remaining_content = remaining_content.saturating_sub(as_u64(content_len));
        remaining_padded = remaining_padded.saturating_sub(as_u64(this_len));
    }
    // Every chunk length was fixed by the declared size, so reaching here
    // means exactly `expected_len` bytes were read; any byte after them is
    // refused.
    let mut probe = [0u8; 1];
    if src.read(&mut probe)? != 0 {
        return Err(AttachmentError::SizeMismatch);
    }
    let got: [u8; HASH_BYTES] = hasher.finalize().into();
    if !bool::from(got.ct_eq(chash)) {
        return Err(AttachmentError::HashMismatch);
    }
    dst.flush()?;
    Ok(())
}

fn read_exact_or_size<R: Read>(src: &mut R, buf: &mut [u8]) -> Result<(), AttachmentError> {
    src.read_exact(buf).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            AttachmentError::SizeMismatch
        } else {
            AttachmentError::from(e)
        }
    })
}

/// Prefix of the staging files that hold output until it is verified and
/// published. They live in the destination's directory (so the final rename
/// stays on one filesystem), have random names, mode 0600, and are removed by
/// [`sweep_staging`] if the process dies mid-operation.
pub const STAGING_PREFIX: &str = ".oqa-staging-";

fn random_bytes<const N: usize>() -> Result<[u8; N], AttachmentError> {
    let mut b = [0u8; N];
    OsRng
        .try_fill_bytes(&mut b)
        .map_err(|_| AttachmentError::Io("os rng".into()))?;
    Ok(b)
}

fn parent_dir(dst: &Path) -> &Path {
    match dst.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Create a new staging file next to `dst`.
fn create_staging(dst: &Path) -> Result<(PathBuf, File), AttachmentError> {
    let name: String = random_bytes::<16>()?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let path = parent_dir(dst).join(format!("{STAGING_PREFIX}{name}"));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let file = opts.open(&path)?;
    Ok((path, file))
}

/// Publish `staged` at `dst` without replacing an existing `dst` (a symlink
/// at `dst` counts as existing). The rename is the commit point; the
/// directory is then synced so the new name survives a crash. A failed
/// directory sync after the commit is not reported as a failure, because the
/// file is already published and must not be treated as lost.
///
/// * Linux and Apple: one atomic no-replace rename (`renameat2` with
///   `RENAME_NOREPLACE`, `renameatx_np` with `RENAME_EXCL`, via rustix).
///   Expected errors: `EEXIST` → [`AttachmentError::DestinationExists`];
///   `EINVAL` (filesystem without no-replace support) and `ENOSYS` → `Io`,
///   failing closed.
/// * Android: [`rename_checked`]. The app seccomp filter on Android 8–10
///   (the app supports API 24+) does not allow `renameat2`, and a blocked
///   syscall kills the process instead of returning an error. Destinations
///   are app-private with random names, so the only writer that could race
///   the check is this app itself.
fn publish(staged: &Path, dst: &Path) -> Result<(), AttachmentError> {
    #[cfg(not(target_os = "android"))]
    rename_noreplace(staged, dst)?;
    #[cfg(target_os = "android")]
    rename_checked(staged, dst)?;
    if let Ok(dir) = File::open(parent_dir(dst)) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn rename_error(e: rustix::io::Errno) -> AttachmentError {
    if e == rustix::io::Errno::EXIST {
        AttachmentError::DestinationExists
    } else {
        AttachmentError::Io(format!("rename: {}", io::Error::from(e).kind()))
    }
}

#[cfg(not(target_os = "android"))]
fn rename_noreplace(staged: &Path, dst: &Path) -> Result<(), AttachmentError> {
    use rustix::fs::{renameat_with, RenameFlags, CWD};
    renameat_with(CWD, staged, CWD, dst, RenameFlags::NOREPLACE).map_err(rename_error)
}

/// Existence check, then a plain `renameat` (allowed by every Android
/// seccomp policy). Also compiled for host tests.
#[cfg(any(test, target_os = "android"))]
fn rename_checked(staged: &Path, dst: &Path) -> Result<(), AttachmentError> {
    if dst.symlink_metadata().is_ok() {
        return Err(AttachmentError::DestinationExists);
    }
    rustix::fs::renameat(rustix::fs::CWD, staged, rustix::fs::CWD, dst).map_err(rename_error)
}

/// Remove staging files left in `dir` by a process that died mid-operation.
/// Call it at app start for **every directory used as a destination**,
/// before any transfer starts: a staging file
/// removed while its operation runs makes that operation fail (closed).
/// Only regular files with the [`STAGING_PREFIX`] are touched; symlinks and
/// everything else are left alone. Returns how many were removed.
pub fn sweep_staging(dir: &Path) -> Result<u32, AttachmentError> {
    let mut removed = 0u32;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let is_staging = entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with(STAGING_PREFIX));
        if is_staging && entry.file_type()?.is_file() {
            std::fs::remove_file(entry.path())?;
            removed = removed.saturating_add(1);
        }
    }
    Ok(removed)
}

/// Seal the file at `src` into a new file at `dst` (which must not exist)
/// under a fresh random key and nonce prefix.
pub fn seal_file(src: &Path, dst: &Path) -> Result<Sealed, AttachmentError> {
    let file_key = Zeroizing::new(random_bytes::<KEY_BYTES>()?);
    let prefix = random_bytes::<NONCE_PREFIX_BYTES>()?;

    let input = File::open(src)?;
    let plain_size = input.metadata()?.len();
    let cipher_size = cipher_size(plain_size).ok_or(if plain_size == 0 {
        AttachmentError::Empty
    } else {
        AttachmentError::TooLarge
    })?;
    if dst.symlink_metadata().is_ok() {
        return Err(AttachmentError::DestinationExists);
    }

    let (staged, mut out) = create_staging(dst)?;
    let result = (|| {
        let chash = seal_inner(&input, plain_size, &mut out, &file_key, &prefix)?;
        out.sync_all()?;
        publish(&staged, dst)?;
        Ok(chash)
    })();
    match result {
        Ok(chash) => Ok(Sealed {
            file_key,
            chash,
            plain_size,
            cipher_size,
        }),
        Err(e) => {
            let _ = std::fs::remove_file(&staged);
            Err(e)
        }
    }
}

/// Verify the ciphertext at `src` and open it into a new file at `dst`
/// (which must not exist). Plaintext is written to a random staging file
/// (mode 0600) and becomes visible at `dst` only after every check of the
/// module docs has passed.
pub fn open_file(
    src: &Path,
    dst: &Path,
    file_key: &[u8],
    chash: &[u8],
    plain_size: u64,
) -> Result<(), AttachmentError> {
    let file_key: &[u8; KEY_BYTES] = file_key
        .try_into()
        .map_err(|_| AttachmentError::BadArgument)?;
    let chash: &[u8; HASH_BYTES] = chash.try_into().map_err(|_| AttachmentError::BadArgument)?;
    let expected = cipher_size(plain_size).ok_or(AttachmentError::SizeMismatch)?;
    let input = File::open(src)?;
    // Early refusal; open_with checks the length again while reading, so a
    // file that changes size after this point still fails.
    if input.metadata()?.len() != expected {
        return Err(AttachmentError::SizeMismatch);
    }
    if dst.symlink_metadata().is_ok() {
        return Err(AttachmentError::DestinationExists);
    }
    let (staged, mut out) = create_staging(dst)?;
    let result = (|| {
        open_with(&input, &mut out, file_key, chash, plain_size)?;
        out.sync_all()?;
        publish(&staged, dst)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    result
}

#[cfg(test)]
mod tests;
