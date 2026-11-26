//! The `Core` handle and its versioned command/outcome envelopes.
//!
//! This is the one entry point a binding layer (`UniFFI`, `wasm-bindgen`)
//! will call. It takes a [`Command`] as bytes and always returns an
//! [`Outcome`] as bytes.
//!
//! **Every protocol capability currently answers
//! [`Error::UnsupportedCapability`].** No messaging, group or media protocol
//! has been selected and ratified yet, and this crate will not produce mock
//! ciphertext and call it secure. The envelope, the dispatch, the error
//! codes, the size limits and the three API traits are real and tested so
//! that the binding layers, storage adapters and harnesses can be built now
//! and the protocol slotted in behind them later.
//!
//! ## Envelope layout
//!
//! ```text
//! Command: version(u8) || kind(u8) || payload(...)     total <= MAX_COMMAND_LEN
//! Outcome: version(u8) || status(u8) || payload(...)   total <= MAX_OUTCOME_LEN
//!          status 0x00 = ok, payload is the result
//!          status 0xFF = error, payload is one byte: Error::code()
//! ```
//!
//! ## What "never panics" means here
//!
//! [`Core::execute`] contains no panic path in this crate's own code: every
//! decode failure and every limit breach is an error outcome, verified by
//! exhaustive sweeps. It does not catch panics from a platform provider, and
//! allocation failure aborts the process (Rust's default). The binding crate
//! is responsible for catching provider panics at the FFI boundary and
//! poisoning the affected handle; the core does not pretend to.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::error::{Error, Result};
use crate::primitives::keys::KeyWrap;
use crate::store::SessionStore;

/// Version of the command/outcome envelope (not the protocol version).
pub const ENVELOPE_VERSION: u8 = 0x01;

/// Maximum encoded command size, header included (1 MiB). Checked before any
/// parsing or allocation.
pub const MAX_COMMAND_LEN: usize = 1 << 20;

/// Maximum encoded outcome size, header included (1 MiB). An outcome the core
/// cannot encode within this limit is replaced by an
/// [`Error::LimitExceeded`] outcome.
pub const MAX_OUTCOME_LEN: usize = 1 << 20;

const HEADER_LEN: usize = 2;
const STATUS_OK: u8 = 0x00;
const STATUS_ERROR: u8 = 0xFF;

/// What a command asks for. Grouped by API: identity, session/group, media.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum CommandKind {
    /// Query what this build implements. The only command that answers `Ok`
    /// before a protocol is ratified; it reports built support, never remote
    /// peer support or review status.
    Capabilities = 0x01,
    /// Identity API: create a device identity (explicit user intent only).
    IdentityCreate = 0x10,
    /// Identity API: produce this device's public bundle for publication.
    IdentityPublish = 0x11,
    /// Session API: establish a session with a peer from its bundle.
    SessionEstablish = 0x20,
    /// Session API: encrypt a message in an existing session.
    SessionEncrypt = 0x21,
    /// Session API: decrypt a received message.
    SessionDecrypt = 0x22,
    /// Group API: create a group.
    GroupCreate = 0x30,
    /// Group API: encrypt to a group.
    GroupEncrypt = 0x31,
    /// Group API: decrypt a group message.
    GroupDecrypt = 0x32,
    /// Media API: install a native media context for a session or group
    /// epoch. Answers with an opaque [`MediaContextId`], never key bytes.
    MediaContextInstall = 0x40,
}

impl CommandKind {
    /// Decode a kind byte, refusing anything not listed.
    pub fn from_byte(b: u8) -> Result<Self> {
        Ok(match b {
            0x01 => Self::Capabilities,
            0x10 => Self::IdentityCreate,
            0x11 => Self::IdentityPublish,
            0x20 => Self::SessionEstablish,
            0x21 => Self::SessionEncrypt,
            0x22 => Self::SessionDecrypt,
            0x30 => Self::GroupCreate,
            0x31 => Self::GroupEncrypt,
            0x32 => Self::GroupDecrypt,
            0x40 => Self::MediaContextInstall,
            _ => return Err(Error::InvalidInput),
        })
    }

    /// Encoded byte.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self as u8
    }

    /// Every kind this build knows about, for exhaustive tests.
    #[must_use]
    pub const fn all() -> [Self; 10] {
        [
            Self::Capabilities,
            Self::IdentityCreate,
            Self::IdentityPublish,
            Self::SessionEstablish,
            Self::SessionEncrypt,
            Self::SessionDecrypt,
            Self::GroupCreate,
            Self::GroupEncrypt,
            Self::GroupDecrypt,
            Self::MediaContextInstall,
        ]
    }
}

/// A decoded command. `Debug` shows the kind and payload length only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Command<'a> {
    /// What is being asked.
    pub kind: CommandKind,
    /// Kind-specific payload; opaque at this layer and possibly plaintext.
    pub payload: &'a [u8],
}

impl<'a> Command<'a> {
    /// Decode `version || kind || payload`.
    ///
    /// Fails closed, in this order: [`Error::LimitExceeded`] if the buffer
    /// exceeds [`MAX_COMMAND_LEN`] (checked before anything else is read),
    /// [`Error::Malformed`] on a short buffer,
    /// [`Error::UnsupportedProtocolVersion`] on a foreign envelope version,
    /// [`Error::InvalidInput`] on an unknown kind.
    pub fn decode(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > MAX_COMMAND_LEN {
            return Err(Error::LimitExceeded);
        }
        let (&[version, kind], payload) = bytes
            .split_first_chunk::<HEADER_LEN>()
            .ok_or(Error::Malformed)?;
        if version != ENVELOPE_VERSION {
            return Err(Error::UnsupportedProtocolVersion(version));
        }
        Ok(Self {
            kind: CommandKind::from_byte(kind)?,
            payload,
        })
    }

    /// Encode as `version || kind || payload`, refusing to build an envelope
    /// over [`MAX_COMMAND_LEN`].
    pub fn encode(&self) -> Result<Vec<u8>> {
        let total = self
            .payload
            .len()
            .checked_add(HEADER_LEN)
            .ok_or(Error::LimitExceeded)?;
        if total > MAX_COMMAND_LEN {
            return Err(Error::LimitExceeded);
        }
        let mut out = Vec::with_capacity(total);
        out.push(ENVELOPE_VERSION);
        out.push(self.kind.to_byte());
        out.extend_from_slice(self.payload);
        Ok(out)
    }
}

impl fmt::Debug for Command<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Command {{ kind: {:?}, payload: [REDACTED; {} bytes] }}",
            self.kind,
            self.payload.len()
        )
    }
}

/// The result of executing a command, in its decoded form. `Debug` shows the
/// status and payload length only.
#[derive(Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Success with a kind-specific result payload (possibly plaintext).
    Ok(Vec<u8>),
    /// Failure, carrying only the stable error code (never a message, never
    /// detail that could act as an oracle).
    Err(u8),
}

impl Outcome {
    /// Encode as `version || status || payload`, refusing an `Ok` payload
    /// that would exceed [`MAX_OUTCOME_LEN`]. Error outcomes always encode.
    pub fn encode(&self) -> Result<Vec<u8>> {
        match self {
            Self::Ok(payload) => {
                let total = payload
                    .len()
                    .checked_add(HEADER_LEN)
                    .ok_or(Error::LimitExceeded)?;
                if total > MAX_OUTCOME_LEN {
                    return Err(Error::LimitExceeded);
                }
                let mut out = Vec::with_capacity(total);
                out.push(ENVELOPE_VERSION);
                out.push(STATUS_OK);
                out.extend_from_slice(payload);
                Ok(out)
            }
            Self::Err(code) => Ok(vec![ENVELOPE_VERSION, STATUS_ERROR, *code]),
        }
    }

    /// Decode an encoded outcome. [`Error::LimitExceeded`] is checked before
    /// any allocation.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_OUTCOME_LEN {
            return Err(Error::LimitExceeded);
        }
        let (&[version, status], payload) = bytes
            .split_first_chunk::<HEADER_LEN>()
            .ok_or(Error::Malformed)?;
        if version != ENVELOPE_VERSION {
            return Err(Error::UnsupportedProtocolVersion(version));
        }
        match (status, payload) {
            (STATUS_OK, p) => Ok(Self::Ok(p.to_vec())),
            (STATUS_ERROR, &[code]) => Ok(Self::Err(code)),
            _ => Err(Error::Malformed),
        }
    }

    fn from_result(r: Result<Vec<u8>>) -> Self {
        match r {
            Ok(p) => Self::Ok(p),
            Err(e) => Self::Err(e.code()),
        }
    }

    /// Encode, substituting a `LimitExceeded` error outcome if this one
    /// cannot be encoded. Infallible by construction: the fallback is 3 bytes.
    fn encode_or_limit(&self) -> Vec<u8> {
        self.encode()
            .unwrap_or_else(|e| vec![ENVELOPE_VERSION, STATUS_ERROR, e.code()])
    }
}

impl fmt::Debug for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok(p) => write!(f, "Outcome::Ok([REDACTED; {} bytes])", p.len()),
            Self::Err(c) => write!(f, "Outcome::Err({c})"),
        }
    }
}

/// Opaque handle to a native media context installed by the core. Carries a
/// generation tag so a stale handle is rejected rather than reused. Never
/// contains or derives key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MediaContextId {
    /// Slot identifier.
    pub id: u32,
    /// Generation of that slot; incremented on every reinstall.
    pub generation: u32,
}

impl MediaContextId {
    /// Encoded length in bytes.
    pub const LEN: usize = 8;

    /// Encode as `id_be || generation_be`.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; Self::LEN] {
        let i = self.id.to_be_bytes();
        let g = self.generation.to_be_bytes();
        [i[0], i[1], i[2], i[3], g[0], g[1], g[2], g[3]]
    }
}

/// Answer to [`CommandKind::Capabilities`]: a fixed 8-byte record.
///
/// ```text
/// envelope_version(u8) || crate major(u8) || minor(u8) || patch(u8)
/// || implemented bitmap (u16 BE) || reserved (u16 BE, zero)
/// ```
///
/// Bitmap bits: 0 identity, 1 session, 2 group, 3 media. A set bit means the
/// operation is implemented *and* ratified in this build; the scaffold
/// reports all zero. Remote peer support, audit status and release
/// authorisation are not expressible here and must not be inferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    /// Implemented-and-ratified operations as a bitmap.
    pub implemented: u16,
}

impl Capabilities {
    /// Encoded length.
    pub const LEN: usize = 8;

    /// What this build implements. The scaffold implements no operation.
    #[must_use]
    pub const fn of_this_build() -> Self {
        Self { implemented: 0 }
    }

    /// Encode as documented above.
    #[must_use]
    pub fn encode(self) -> [u8; Self::LEN] {
        let [maj, min, pat] = crate_version_triple();
        let b = self.implemented.to_be_bytes();
        [ENVELOPE_VERSION, maj, min, pat, b[0], b[1], 0, 0]
    }

    /// Decode. Fails closed on length, envelope version or non-zero reserved.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let &[v, _maj, _min, _pat, b0, b1, r0, r1] = bytes else {
            return Err(Error::Malformed);
        };
        if v != ENVELOPE_VERSION {
            return Err(Error::UnsupportedProtocolVersion(v));
        }
        if (r0, r1) != (0, 0) {
            return Err(Error::Malformed);
        }
        Ok(Self {
            implemented: u16::from_be_bytes([b0, b1]),
        })
    }
}

fn crate_version_triple() -> [u8; 3] {
    let mut out = [0u8; 3];
    for (slot, part) in out.iter_mut().zip(crate::CRATE_VERSION.split('.')) {
        *slot = part.parse::<u8>().unwrap_or(u8::MAX);
    }
    out
}

// ---------------------------------------------------------------- APIs

/// Device identity operations.
pub trait IdentityApi {
    /// Create this device's identity. Explicit user intent only; never
    /// called implicitly because a load failed.
    fn identity_create(&mut self, payload: &[u8]) -> Result<Vec<u8>>;
    /// Produce the public bundle to publish for this device.
    fn identity_publish(&mut self, payload: &[u8]) -> Result<Vec<u8>>;
}

/// Pairwise session and group messaging operations.
pub trait SessionApi {
    /// Establish a session with a peer.
    fn session_establish(&mut self, payload: &[u8]) -> Result<Vec<u8>>;
    /// Encrypt in a session.
    fn session_encrypt(&mut self, payload: &[u8]) -> Result<Vec<u8>>;
    /// Decrypt in a session.
    fn session_decrypt(&mut self, payload: &[u8]) -> Result<Vec<u8>>;
    /// Create a group.
    fn group_create(&mut self, payload: &[u8]) -> Result<Vec<u8>>;
    /// Encrypt to a group.
    fn group_encrypt(&mut self, payload: &[u8]) -> Result<Vec<u8>>;
    /// Decrypt a group message.
    fn group_decrypt(&mut self, payload: &[u8]) -> Result<Vec<u8>>;
}

/// Call-media context operations.
///
/// Transport (WebRTC, DTLS-SRTP) is untouched. When implemented, this
/// installs keys into a native context owned by the core and returns only an
/// opaque [`MediaContextId`]; raw media keys never cross this façade, and
/// per-frame `seal_frame`/`open_frame` is a separate native bounded-buffer
/// API, not a command. Media end-to-end encryption is reported unavailable.
pub trait MediaApi {
    /// Install a media context for a session or group epoch.
    fn media_context_install(&mut self, payload: &[u8]) -> Result<MediaContextId>;
}

// ---------------------------------------------------------------- Core

/// The Secure Core handle: owns protocol state, borrows platform services.
///
/// `S` is the platform's transactional store, `W` its key-wrapping service.
/// Both are generic so the test suite can substitute fakes without runtime
/// indirection. The type system does **not** stop a production build from
/// being constructed over a fake: `Core::new` is public and accepts any
/// implementation. What prevents that is the binding crate, which is the
/// only place a production `Core` is constructed and which wires the real
/// platform store and wrapper; that wiring is reviewed there, not here.
pub struct Core<S: SessionStore, W: KeyWrap> {
    store: S,
    wrap: W,
}

impl<S: SessionStore, W: KeyWrap> Core<S, W> {
    /// Construct a core over the platform's store and key wrapper.
    pub fn new(store: S, wrap: W) -> Self {
        Self { store, wrap }
    }

    /// Execute one encoded command and return the encoded outcome.
    ///
    /// This is the binding-layer entry point. Every failure, including a
    /// malformed or oversized command, becomes an error outcome; see the
    /// module docs for exactly what that promise covers.
    pub fn execute(&mut self, command: &[u8]) -> Vec<u8> {
        let outcome = match Command::decode(command) {
            Ok(cmd) => Outcome::from_result(self.dispatch(cmd)),
            Err(e) => Outcome::Err(e.code()),
        };
        outcome.encode_or_limit()
    }

    fn dispatch(&mut self, cmd: Command<'_>) -> Result<Vec<u8>> {
        let p = cmd.payload;
        match cmd.kind {
            CommandKind::Capabilities => {
                if !p.is_empty() {
                    return Err(Error::InvalidInput);
                }
                Ok(Capabilities::of_this_build().encode().to_vec())
            }
            CommandKind::IdentityCreate => self.identity_create(p),
            CommandKind::IdentityPublish => self.identity_publish(p),
            CommandKind::SessionEstablish => self.session_establish(p),
            CommandKind::SessionEncrypt => self.session_encrypt(p),
            CommandKind::SessionDecrypt => self.session_decrypt(p),
            CommandKind::GroupCreate => self.group_create(p),
            CommandKind::GroupEncrypt => self.group_encrypt(p),
            CommandKind::GroupDecrypt => self.group_decrypt(p),
            CommandKind::MediaContextInstall => self
                .media_context_install(p)
                .map(|id| id.to_bytes().to_vec()),
        }
    }

    /// The platform store (for adapters and tests).
    pub fn store(&self) -> &S {
        &self.store
    }

    /// The platform key wrapper (for adapters and tests).
    pub fn key_wrap(&self) -> &W {
        &self.wrap
    }
}

// No protocol is ratified: every capability is refused honestly. Each body
// is replaced, one milestone at a time, by the reviewed implementation.
impl<S: SessionStore, W: KeyWrap> IdentityApi for Core<S, W> {
    fn identity_create(&mut self, _payload: &[u8]) -> Result<Vec<u8>> {
        Err(Error::UnsupportedCapability)
    }
    fn identity_publish(&mut self, _payload: &[u8]) -> Result<Vec<u8>> {
        Err(Error::UnsupportedCapability)
    }
}

impl<S: SessionStore, W: KeyWrap> SessionApi for Core<S, W> {
    fn session_establish(&mut self, _payload: &[u8]) -> Result<Vec<u8>> {
        Err(Error::UnsupportedCapability)
    }
    fn session_encrypt(&mut self, _payload: &[u8]) -> Result<Vec<u8>> {
        Err(Error::UnsupportedCapability)
    }
    fn session_decrypt(&mut self, _payload: &[u8]) -> Result<Vec<u8>> {
        Err(Error::UnsupportedCapability)
    }
    fn group_create(&mut self, _payload: &[u8]) -> Result<Vec<u8>> {
        Err(Error::UnsupportedCapability)
    }
    fn group_encrypt(&mut self, _payload: &[u8]) -> Result<Vec<u8>> {
        Err(Error::UnsupportedCapability)
    }
    fn group_decrypt(&mut self, _payload: &[u8]) -> Result<Vec<u8>> {
        Err(Error::UnsupportedCapability)
    }
}

impl<S: SessionStore, W: KeyWrap> MediaApi for Core<S, W> {
    fn media_context_install(&mut self, _payload: &[u8]) -> Result<MediaContextId> {
        Err(Error::UnsupportedCapability)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::memory::MemoryStore;
    use alloc::format;
    use zeroize::Zeroizing;

    /// Test-only wrapper that refuses everything: the façade tests must not
    /// depend on wrapping working, only on it being present.
    struct NoWrap;
    impl KeyWrap for NoWrap {
        fn wrap(&self, _: &[u8]) -> Result<Vec<u8>> {
            Err(Error::StorageFailure)
        }
        fn unwrap(&self, _: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
            Err(Error::StorageFailure)
        }
    }

    fn facade() -> Core<MemoryStore, NoWrap> {
        Core::new(MemoryStore::default(), NoWrap)
    }

    #[test]
    fn command_round_trip() {
        let c = Command {
            kind: CommandKind::SessionEncrypt,
            payload: b"abc",
        };
        let enc = c.encode().unwrap();
        assert_eq!(enc, [0x01, 0x21, b'a', b'b', b'c']);
        assert_eq!(Command::decode(&enc).unwrap(), c);
    }

    #[test]
    fn command_decode_fails_closed() {
        assert_eq!(Command::decode(&[]).unwrap_err(), Error::Malformed);
        assert_eq!(Command::decode(&[0x01]).unwrap_err(), Error::Malformed);
        assert_eq!(
            Command::decode(&[0x02, 0x10]).unwrap_err(),
            Error::UnsupportedProtocolVersion(0x02)
        );
        assert_eq!(
            Command::decode(&[0x01, 0x00]).unwrap_err(),
            Error::InvalidInput
        );
        assert_eq!(
            Command::decode(&[0x01, 0x99]).unwrap_err(),
            Error::InvalidInput
        );
    }

    #[test]
    fn command_kind_bytes_round_trip() {
        for k in CommandKind::all() {
            assert_eq!(CommandKind::from_byte(k.to_byte()).unwrap(), k);
        }
    }

    #[test]
    fn outcome_round_trip() {
        let ok = Outcome::Ok(b"xyz".to_vec());
        assert_eq!(ok.encode().unwrap(), [0x01, 0x00, b'x', b'y', b'z']);
        assert_eq!(Outcome::decode(&ok.encode().unwrap()).unwrap(), ok);
        let err = Outcome::Err(Error::Replay.code());
        assert_eq!(err.encode().unwrap(), [0x01, 0xFF, 11]);
        assert_eq!(Outcome::decode(&err.encode().unwrap()).unwrap(), err);
    }

    #[test]
    fn outcome_decode_fails_closed() {
        assert_eq!(Outcome::decode(&[0x01]).unwrap_err(), Error::Malformed);
        assert_eq!(
            Outcome::decode(&[0x01, 0xFF]).unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            Outcome::decode(&[0x01, 0xFF, 1, 2]).unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            Outcome::decode(&[0x01, 0x7F]).unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            Outcome::decode(&[0x09, 0x00]).unwrap_err(),
            Error::UnsupportedProtocolVersion(0x09)
        );
    }

    #[test]
    fn debug_redacts_payloads() {
        let marker = b"PUBLIC-TEST-MARKER";
        let c = Command {
            kind: CommandKind::SessionEncrypt,
            payload: marker,
        };
        let s = format!("{c:?}");
        assert_eq!(
            s,
            "Command { kind: SessionEncrypt, payload: [REDACTED; 18 bytes] }"
        );
        let o = Outcome::Ok(marker.to_vec());
        let s = format!("{o:?}");
        assert_eq!(s, "Outcome::Ok([REDACTED; 18 bytes])");
        assert_eq!(format!("{:?}", Outcome::Err(14)), "Outcome::Err(14)");
    }

    #[test]
    fn media_context_id_encoding() {
        let id = MediaContextId {
            id: 0x0102_0304,
            generation: 0x0506_0708,
        };
        assert_eq!(id.to_bytes(), [1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn capabilities_reports_nothing_implemented_and_fails_closed() {
        let mut c = facade();
        let query = Command {
            kind: CommandKind::Capabilities,
            payload: b"",
        }
        .encode()
        .unwrap();
        let Outcome::Ok(p) = Outcome::decode(&c.execute(&query)).unwrap() else {
            panic!("expected Ok")
        };
        let caps = Capabilities::decode(&p).unwrap();
        assert_eq!(caps.implemented, 0);
        assert_eq!(p.len(), Capabilities::LEN);
        assert_eq!(p[0], ENVELOPE_VERSION);
        assert_eq!(&p[1..4], &[0, 0, 1], "crate version 0.0.1");
        let with_payload = Command {
            kind: CommandKind::Capabilities,
            payload: b"x",
        }
        .encode()
        .unwrap();
        assert_eq!(
            Outcome::decode(&c.execute(&with_payload)).unwrap(),
            Outcome::Err(Error::InvalidInput.code())
        );
        assert_eq!(
            Capabilities::decode(&[0x01; 7]).unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            Capabilities::decode(&[0x02, 0, 0, 1, 0, 0, 0, 0]).unwrap_err(),
            Error::UnsupportedProtocolVersion(2)
        );
        assert_eq!(
            Capabilities::decode(&[0x01, 0, 0, 1, 0, 0, 0, 1]).unwrap_err(),
            Error::Malformed
        );
    }

    #[test]
    fn every_capability_is_refused_honestly() {
        let mut c = facade();
        for k in CommandKind::all()
            .into_iter()
            .filter(|k| *k != CommandKind::Capabilities)
        {
            let out = c.execute(
                &Command {
                    kind: k,
                    payload: b"",
                }
                .encode()
                .unwrap(),
            );
            assert_eq!(
                Outcome::decode(&out).unwrap(),
                Outcome::Err(Error::UnsupportedCapability.code()),
                "{k:?}"
            );
        }
    }

    #[test]
    fn malformed_command_becomes_error_outcome_not_panic() {
        let mut c = facade();
        assert_eq!(
            Outcome::decode(&c.execute(&[])).unwrap(),
            Outcome::Err(Error::Malformed.code())
        );
        assert_eq!(
            Outcome::decode(&c.execute(&[0x01, 0x00])).unwrap(),
            Outcome::Err(Error::InvalidInput.code())
        );
        assert_eq!(
            Outcome::decode(&c.execute(&[0x05, 0x10])).unwrap(),
            Outcome::Err(Error::UnsupportedProtocolVersion(5).code())
        );
    }

    #[test]
    fn core_exposes_platform_services() {
        let c = facade();
        assert!(c
            .store()
            .load(&crate::store::SessionId::new([0; 16]))
            .unwrap()
            .is_none());
        assert_eq!(c.key_wrap().wrap(b"x").unwrap_err(), Error::StorageFailure);
    }
}
