//! SecureCore core: the oQulta MLS profile on OpenMLS.
//!
//! This crate is policy and glue only. Every cryptographic operation is done
//! by OpenMLS (RFC 9420) and its crypto provider; nothing here implements a
//! primitive or a protocol. What lives here:
//!
//! * the profile ([`profile`]): ciphersuite, wire-format policy, padding,
//!   out-of-order bounds, and the rule that external joins are refused;
//! * the group lifecycle over any [`OpenMlsProvider`]: KeyPackage
//!   generation, validation of a peer KeyPackage against the device key the
//!   caller expects, group creation with one peer, Welcome processing,
//!   application-message encryption and fail-closed processing of incoming
//!   messages;
//! * the relay authentication message ([`relay_auth_message`]), which binds
//!   the relay socket identity to the MLS signature key with a domain label;
//! * the `OQA1` attachment file format ([`attachment`]): STREAM over
//!   ChaCha20-Poly1305 from RustCrypto, a fresh random key per file;
//! * the AI gateway authentication message ([`gateway_auth_message`]), the same
//!   idea under a different label and bound to one gateway host.
//!
//! Groups, member removal, post-compromise rotation (`pcs`), safety numbers
//! (`verify`) and at-rest sealing (in `securecore-store`) are implemented; see
//! `docs/security/securecore-mls-profile-0.3.md`. Multi-device is not part of
//! profile 0.3 and is refused rather than half-implemented.

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::{
    BasicCredential, Ciphersuite, CredentialType, CredentialWithKey, GroupId, KeyPackage,
    KeyPackageBundle, KeyPackageIn, MlsGroup, MlsMessageBodyIn, MlsMessageIn, MlsMessageOut,
    ProcessedMessageContent, ProtocolMessage, ProtocolVersion, Sender, StagedWelcome,
};
use openmls::prelude::{OpenMlsCrypto as _, OpenMlsProvider};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::signatures::Signer;
use openmls_traits::storage::StorageProvider as _;

pub mod ai;
pub mod attachment;
pub mod group;
pub mod pcs;
pub mod profile;
pub mod verify;
pub mod verify_guard;

pub use profile::{CIPHERSUITE, PROFILE_VERSION};

/// Largest serialized MLS message SecureCore will hand to OpenMLS.
///
/// The SRLabs assessment of OpenMLS risk-accepted unbounded allocations
/// (finding S0-1), so the size is bounded before
/// any decoding. The relay enforces the same limit on its side.
///
/// 128 KiB since the 50-member cap: right after creation a group's parent nodes
/// have no keys, so a Commit encrypts its path secret to every other member (~1.3 KB each on suite 0x004E).
/// Measured worst cases: a self-update or removal in a fresh 50-member group ~67 KB, one add to a fresh 49-member
/// group ~69 KB, twelve adds to a fresh 38-member group ~85 KB (`examples/group_sparse_sizes.rs`).
pub const MAX_MESSAGE_BYTES: usize = 128 * 1024;

/// Largest serialized Welcome (profile 0.3: 50-member group chats). A Welcome carries the
/// ratchet tree, ~2.7 KB per member on suite 0x004E: measured on a low-end Android phone at 136 KB (add to a full 50-member
/// tree) and 140 KB (creation with 49 KeyPackages), so 192 KiB leaves ~35 % margin. Every other message keeps
/// [`MAX_MESSAGE_BYTES`]. Bounded before any decoding, by the wire-format field.
pub const MAX_WELCOME_BYTES: usize = 192 * 1024;

/// The typed refusal for a peer or group on another SecureCore parameter set (profile parameter-set gating).
pub const DIFFERENT_PROFILE: &str = "peer runs a different SecureCore profile";

/// Largest serialized KeyPackage accepted from a peer (the relay directory's bound).
pub const MAX_KEY_PACKAGE_BYTES: usize = 16 * 1024;

/// Largest application plaintext accepted for encryption.
pub const MAX_PLAINTEXT_BYTES: usize = 16 * 1024;

/// Domain label prefixed to the relay's challenge nonce before it is signed
/// with the device's MLS signature key.
///
/// The label starts with a byte (`'o'`, 0x6f) that, read as an MLS variable
/// length prefix, announces a 12 145-byte label, so a signed relay challenge
/// can never also parse as an MLS `SignContent` (RFC 9420 §5.1.2), whose label
/// is always `"MLS 1.0 " + Label`.
pub const RELAY_AUTH_DOMAIN: &[u8] = b"oqulta-ds-auth-v1\0";

/// Length of the relay's challenge nonce.
pub const RELAY_NONCE_BYTES: usize = 32;

/// Domain label prefixed to an oQulta AI gateway challenge before it is signed
/// with the device's MLS signature key. The signed message is
/// `GATEWAY_AUTH_DOMAIN || len(audience) as u8 || audience || nonce` (see
/// [`gateway_auth_message`]): the audience binds the signature to one gateway host.
///
/// Distinct from [`RELAY_AUTH_DOMAIN`], so a gateway can never pass a relay
/// nonce through and obtain a signature that logs in to the relay (or the
/// reverse). Like the relay label it starts with `'o'` (0x6f): read as the
/// MLS variable-length prefix of a `SignContent` label (RFC 9420 §2.1.2,
/// §5.1.2), `0x6f 0x71` declares a 12 145-byte label, longer than any gateway
/// message (at most 304 bytes), so a signed gateway challenge can never also
/// parse as an MLS `SignContent`.
pub const GATEWAY_AUTH_DOMAIN: &[u8] = b"oqulta-ai-auth-v1\0";

/// Length of an AI gateway challenge nonce.
pub const GATEWAY_NONCE_BYTES: usize = 32;

/// Longest gateway audience (a DNS host name, RFC 1035 §2.3.4).
pub const MAX_GATEWAY_AUDIENCE_BYTES: usize = 253;

/// Errors. Every failure is reported; nothing falls back to plaintext or
/// silently re-keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Input larger than [`MAX_MESSAGE_BYTES`] or [`MAX_PLAINTEXT_BYTES`].
    TooLarge,
    /// The bytes do not decode as the expected MLS structure.
    Malformed,
    /// A KeyPackage failed OpenMLS validation (signature, lifetime, version).
    InvalidKeyPackage,
    /// The KeyPackage's ciphersuite is not the profile ciphersuite.
    WrongCiphersuite,
    /// The credential is not a basic credential whose identity is its own
    /// signature key, or the signature key is not the one the caller expected.
    IdentityMismatch,
    /// The message type or sender is outside the profile (public messages,
    /// external joins and external senders, standalone proposals).
    Refused(&'static str),
    /// No group with this id in local storage.
    UnknownGroup,
    /// A Welcome whose roster is not exactly this device plus one peer the
    /// user has marked as expected (an unsolicited invitation). Carries the
    /// group id and the other members' device keys (all self-bound), so the
    /// app can hold it as a pending invitation. The KeyPackage it used is
    /// kept.
    NotExpected {
        /// The invitation's group id.
        group_id: Vec<u8>,
        /// Device keys of the other members.
        peers: Vec<Vec<u8>>,
        /// Reference of this device's KeyPackage the Welcome used (empty if
        /// unknown), so held invitations can be bounded per KeyPackage.
        key_package_ref: Vec<u8>,
        /// The device that sent the Welcome (its leaf signed the GroupInfo).
        inviter: Vec<u8>,
        /// True for a group-chat Welcome (profile 0.3), false for a 1:1 one.
        group_chat: bool,
    },
    /// A group message for an epoch this device has not reached yet (a Commit
    /// it has not seen is still on its way). Held and retried after the next
    /// merged Commit.
    FutureEpoch {
        /// Its group id.
        group_id: Vec<u8>,
    },
    /// OpenMLS rejected the operation; the string is OpenMLS's error.
    Mls(String),
    /// The storage provider failed.
    Storage(String),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::TooLarge => f.write_str("input too large"),
            Error::Malformed => f.write_str("malformed MLS message"),
            Error::InvalidKeyPackage => f.write_str("invalid key package"),
            Error::WrongCiphersuite => f.write_str("ciphersuite outside the profile"),
            Error::IdentityMismatch => {
                f.write_str("credential does not match the expected device key")
            }
            Error::Refused(why) => write!(f, "refused by profile: {why}"),
            Error::UnknownGroup => f.write_str("unknown group"),
            Error::NotExpected { .. } => f.write_str("welcome from a peer that is not expected"),
            Error::FutureEpoch { .. } => f.write_str("message for a future epoch"),
            Error::Mls(e) => write!(f, "mls: {e}"),
            Error::Storage(e) => write!(f, "storage: {e}"),
        }
    }
}

impl std::error::Error for Error {}

/// Map an OpenMLS error. Every OpenMLS error type that can fail on storage
/// carries a `StorageError(_)` variant (possibly nested); those are reported
/// as [`Error::Storage`] so callers treat them as transient (hold, retry)
/// rather than as a protocol rejection.
pub(crate) fn mls<E: core::fmt::Debug>(e: E) -> Error {
    let detail = format!("{e:?}");
    if detail.contains("StorageError(") {
        Error::Storage(detail)
    } else {
        Error::Mls(detail)
    }
}

pub(crate) fn storage_err<E: core::fmt::Debug>(e: E) -> Error {
    Error::Storage(format!("{e:?}"))
}

/// Group id of a `PrivateMessage` (visible in its header), for holding a
/// message that arrives before its group exists. `None` for anything else.
pub fn message_group_id(bytes: &[u8]) -> Option<Vec<u8>> {
    match decode(bytes).ok()?.extract() {
        MlsMessageBodyIn::PrivateMessage(pm) => {
            Some(ProtocolMessage::from(pm).group_id().as_slice().to_vec())
        }
        _ => None,
    }
}

/// Epoch and content type (`1` application, `2` proposal, `3` commit) of a
/// `PrivateMessage`, read from its clear header (what the relay's epoch gate
/// reads). `None` for anything else.
pub fn message_epoch_and_type(bytes: &[u8]) -> Option<(u64, u8)> {
    match decode(bytes).ok()?.extract() {
        MlsMessageBodyIn::PrivateMessage(pm) => {
            let m = ProtocolMessage::from(pm);
            let content_type = match m.content_type() {
                openmls::prelude::ContentType::Application => 1,
                openmls::prelude::ContentType::Proposal => 2,
                openmls::prelude::ContentType::Commit => 3,
            };
            Some((m.epoch().as_u64(), content_type))
        }
        _ => None,
    }
}

/// A device identity: one Ed25519 signature key pair and the basic credential
/// whose identity is that public key.
///
/// The same public key is the device's relay identity (see
/// [`relay_auth_message`]), which is what lets a peer and the relay bind a
/// KeyPackage to the device that published it.
pub struct DeviceIdentity {
    signer: SignatureKeyPair,
}

impl DeviceIdentity {
    /// Generate a fresh device key pair (OpenMLS basic-credential key
    /// generation, Ed25519 per the profile ciphersuite).
    pub fn generate() -> Result<Self, Error> {
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).map_err(mls)?;
        Ok(Self { signer })
    }

    /// Wrap a key pair loaded from storage.
    pub fn from_key_pair(signer: SignatureKeyPair) -> Result<Self, Error> {
        if signer.signature_scheme() != CIPHERSUITE.signature_algorithm() {
            return Err(Error::WrongCiphersuite);
        }
        Ok(Self { signer })
    }

    /// The key pair, for persisting with the storage provider.
    pub fn key_pair(&self) -> &SignatureKeyPair {
        &self.signer
    }

    /// The raw public signature key (32 bytes for Ed25519).
    pub fn public_key(&self) -> &[u8] {
        self.signer.public()
    }

    pub(crate) fn credential_with_key(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.signer.to_public_vec()).into(),
            signature_key: self.signer.to_public_vec().into(),
        }
    }

    /// Sign the relay's challenge nonce, domain-separated by
    /// [`RELAY_AUTH_DOMAIN`].
    pub fn sign_relay_challenge(&self, nonce: &[u8]) -> Result<Vec<u8>, Error> {
        // The relay's challenge is exactly 32 random bytes; refuse anything
        // else rather than sign attacker-shaped data with the identity key.
        if nonce.len() != RELAY_NONCE_BYTES {
            return Err(Error::Malformed);
        }
        self.signer.sign(&relay_auth_message(nonce)).map_err(mls)
    }

    /// Sign an AI gateway challenge for one gateway host (`audience`), domain-
    /// separated by [`GATEWAY_AUTH_DOMAIN`]. The audience binding means one
    /// gateway (say, acceptance) cannot relay its challenge to another.
    ///
    /// The caller must take `audience` from its OWN configuration (the TLS host
    /// it connected to), never from the gateway's challenge; the gateway must
    /// compare it to its own configured host exactly, with single-use nonces.
    pub fn sign_gateway_challenge(&self, audience: &str, nonce: &[u8]) -> Result<Vec<u8>, Error> {
        self.signer
            .sign(&gateway_auth_message(audience, nonce)?)
            .map_err(mls)
    }
}

/// The exact bytes a device signs to answer an AI gateway challenge:
/// `GATEWAY_AUTH_DOMAIN || u8(len(audience)) || audience || nonce`.
///
/// The audience must be a lower-case DNS host name and the nonce exactly
/// [`GATEWAY_NONCE_BYTES`]; anything else is refused rather than signed, so
/// the identity key never signs attacker-shaped data here.
pub fn gateway_auth_message(audience: &str, nonce: &[u8]) -> Result<Vec<u8>, Error> {
    if nonce.len() != GATEWAY_NONCE_BYTES || !is_gateway_host(audience) {
        return Err(Error::Malformed);
    }
    let a = audience.as_bytes();
    let len = u8::try_from(a.len()).map_err(|_| Error::Malformed)?;
    let mut m = Vec::with_capacity(
        GATEWAY_AUTH_DOMAIN
            .len()
            .saturating_add(1)
            .saturating_add(a.len())
            .saturating_add(nonce.len()),
    );
    m.extend_from_slice(GATEWAY_AUTH_DOMAIN);
    m.push(len);
    m.extend_from_slice(a);
    m.extend_from_slice(nonce);
    Ok(m)
}

/// A lower-case DNS host name: 1–253 bytes, dot-separated labels of 1–63
/// `[a-z0-9-]` that neither start nor end with `-`.
fn is_gateway_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= MAX_GATEWAY_AUDIENCE_BYTES
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// The exact bytes a device signs to answer a relay challenge.
pub fn relay_auth_message(nonce: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(RELAY_AUTH_DOMAIN.len().saturating_add(nonce.len()));
    m.extend_from_slice(RELAY_AUTH_DOMAIN);
    m.extend_from_slice(nonce);
    m
}

/// Create one KeyPackage for this device and return it serialized as an
/// `MLSMessage` (wire format `mls_key_package`), ready to publish.
///
/// The private init and encryption keys are kept by the provider's storage;
/// OpenMLS deletes them when a Welcome consumes the KeyPackage.
pub fn new_key_package<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
) -> Result<Vec<u8>, Error> {
    build_key_package(provider, identity, false)
}

/// Create this device's last-resort KeyPackage (RFC 9420 `last_resort`
/// extension). OpenMLS keeps its private keys after a Welcome uses it, so it
/// stays usable when the one-time KeyPackages are exhausted. Nothing here
/// removes them: retiring an old last-resort KeyPackage is the store's job
/// (`securecore-store`, `Device::new_last_resort_key_package`).
pub fn new_last_resort_key_package<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
) -> Result<Vec<u8>, Error> {
    new_last_resort_key_package_with_ref(provider, identity).map(|k| k.message)
}

/// A KeyPackage this device created: the serialized `MLSMessage` to publish,
/// the `KeyPackageRef` its private keys are stored under, and the end of its
/// lifetime (`not_after`, unix seconds).
pub struct OwnKeyPackage {
    /// `MLSMessage` (wire format `mls_key_package`).
    pub message: Vec<u8>,
    /// RFC 9420 `KeyPackageRef` (the storage key of the private bundle).
    pub key_package_ref: Vec<u8>,
    /// Lifetime end, unix seconds.
    pub not_after: u64,
}

/// [`new_last_resort_key_package`], also returning the storage reference and
/// lifetime end the store needs to retire it later.
pub fn new_last_resort_key_package_with_ref<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
) -> Result<OwnKeyPackage, Error> {
    build_key_package_with_ref(provider, identity, true)
}

/// Delete the private bundle (init and encryption private keys) stored for
/// the KeyPackage `key_package_ref`, through the OpenMLS storage API. Deleting
/// a reference that is not stored is a no-op, so this is idempotent.
pub fn delete_key_package<P: OpenMlsProvider>(
    provider: &P,
    key_package_ref: &[u8],
) -> Result<(), Error> {
    provider
        .storage()
        .delete_key_package(&key_package_ref_from_bytes(key_package_ref)?)
        .map_err(storage_err)
}

/// Rebuild a `KeyPackageRef` from its raw hash bytes (as `as_slice` returns
/// them) through its TLS encoding, a variable-length byte vector.
fn key_package_ref_from_bytes(raw: &[u8]) -> Result<openmls::prelude::KeyPackageRef, Error> {
    let encoded = openmls::prelude::tls_codec::VLBytes::from(raw)
        .tls_serialize_detached()
        .map_err(|_| Error::Malformed)?;
    openmls::prelude::KeyPackageRef::tls_deserialize_exact(encoded).map_err(|_| Error::Malformed)
}

/// Whether the private bundle for `key_package_ref` is still stored.
pub fn has_key_package<P: OpenMlsProvider>(
    provider: &P,
    key_package_ref: &[u8],
) -> Result<bool, Error> {
    let bundle: Option<KeyPackageBundle> = provider
        .storage()
        .key_package(&key_package_ref_from_bytes(key_package_ref)?)
        .map_err(storage_err)?;
    Ok(bundle.is_some())
}

/// The public KeyPackage of the stored bundle `key_package_ref`, as the same
/// `MLSMessage` bytes it was created with, so an app can publish it again
/// after a restart. `None` if no bundle is stored under it.
pub fn stored_key_package_message<P: OpenMlsProvider>(
    provider: &P,
    key_package_ref: &[u8],
) -> Result<Option<Vec<u8>>, Error> {
    let bundle: Option<KeyPackageBundle> = provider
        .storage()
        .key_package(&key_package_ref_from_bytes(key_package_ref)?)
        .map_err(storage_err)?;
    bundle
        .map(|b| {
            let out: MlsMessageOut = b.key_package().clone().into();
            out.tls_serialize_detached().map_err(mls)
        })
        .transpose()
}

/// Facts about a stored private KeyPackage bundle, decoded from the storage
/// provider's own serialization of [`KeyPackageBundle`] (used to find
/// last-resort KeyPackages created before the store tracked them).
pub struct StoredKeyPackage {
    /// RFC 9420 `KeyPackageRef`.
    pub key_package_ref: Vec<u8>,
    /// Carries the `last_resort` extension.
    pub last_resort: bool,
    /// Lifetime start, unix seconds.
    pub not_before: u64,
    /// Lifetime end, unix seconds.
    pub not_after: u64,
}

/// Decode one stored bundle (`serde` form, as written by the storage
/// provider's codec) and compute its reference with the provider's crypto.
pub fn stored_key_package<P: OpenMlsProvider>(
    provider: &P,
    bundle: KeyPackageBundle,
) -> Result<StoredKeyPackage, Error> {
    let kp = bundle.key_package();
    Ok(StoredKeyPackage {
        key_package_ref: kp
            .hash_ref(provider.crypto())
            .map_err(mls)?
            .as_slice()
            .to_vec(),
        last_resort: kp.last_resort(),
        not_before: kp.life_time().not_before(),
        not_after: kp.life_time().not_after(),
    })
}

fn build_key_package<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
    last_resort: bool,
) -> Result<Vec<u8>, Error> {
    build_key_package_with_ref(provider, identity, last_resort).map(|k| k.message)
}

fn build_key_package_with_ref<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
    last_resort: bool,
) -> Result<OwnKeyPackage, Error> {
    let mut builder = KeyPackage::builder()
        .leaf_node_capabilities(profile::capabilities())
        .key_package_lifetime(profile::key_package_lifetime());
    if last_resort {
        builder = builder.mark_as_last_resort();
    }
    let bundle = builder
        .build(
            CIPHERSUITE,
            provider,
            &identity.signer,
            identity.credential_with_key(),
        )
        .map_err(mls)?;
    let key_package_ref = bundle
        .key_package()
        .hash_ref(provider.crypto())
        .map_err(mls)?
        .as_slice()
        .to_vec();
    let not_after = bundle.key_package().life_time().not_after();
    let out: MlsMessageOut = bundle.key_package().clone().into();
    Ok(OwnKeyPackage {
        message: out.tls_serialize_detached().map_err(mls)?,
        key_package_ref,
        not_after,
    })
}

fn decode(bytes: &[u8]) -> Result<MlsMessageIn, Error> {
    // RFC 9420 §6: MLSMessage = ProtocolVersion version (u16) || WireFormat wire_format (u16) || ...; Welcome = 3.
    let welcome = matches!(bytes.get(2..4), Some([0, 3]));
    let limit = if welcome {
        MAX_WELCOME_BYTES
    } else {
        MAX_MESSAGE_BYTES
    };
    if bytes.len() > limit {
        return Err(Error::TooLarge);
    }
    let mut cursor = bytes;
    let msg = MlsMessageIn::tls_deserialize(&mut cursor).map_err(|_| Error::Malformed)?;
    // Trailing bytes after a complete message are refused.
    if !cursor.is_empty() {
        return Err(Error::Malformed);
    }
    Ok(msg)
}

/// The identity rule of the profile: a basic credential whose identity bytes
/// are exactly the leaf's signature key.
pub(crate) fn credential_is_self_bound(
    credential: &openmls::prelude::Credential,
    signature_key: &[u8],
) -> bool {
    credential.credential_type() == CredentialType::Basic
        && BasicCredential::try_from(credential.clone())
            .map(|c| c.identity() == signature_key)
            .unwrap_or(false)
}

/// Decode and validate a peer's KeyPackage.
///
/// Checks, in this order (keep it):
/// 1. size bound ([`MAX_KEY_PACKAGE_BYTES`]);
/// 2. decode: an `MLSMessage` carrying a KeyPackage with nothing after it (TLS parsing only, no verification);
/// 3. the profile ciphersuite read from the wire, before any signature is verified;
/// 4. OpenMLS validation (leaf and KeyPackage signatures, "valid now", protocol version, init key differs from
///    encryption key);
/// 5. identity: the credential is self-bound and its signature key equals `expected_device_key`, the relay
///    identity the caller asked the directory for. It comes right after verification so a substituted KeyPackage
///    reports `IdentityMismatch` and no later refusal can mask it;
/// 6. the parsed ciphersuite again;
/// 7. total lifetime range (RFC 9420 §10);
/// 8. the parameter-set gate: the leaf must advertise the current [`group::PARAMS_CAPABILITY`], else
///    `Refused(DIFFERENT_PROFILE)`.
pub fn validate_peer_key_package<P: OpenMlsProvider>(
    provider: &P,
    bytes: &[u8],
    expected_device_key: &[u8],
) -> Result<KeyPackage, Error> {
    // A KeyPackage is ~2.7 KB on 0x004E; the relay stores at most 16 KiB.
    if bytes.len() > MAX_KEY_PACKAGE_BYTES {
        return Err(Error::TooLarge);
    }
    let kp_in: KeyPackageIn = match decode(bytes)?.extract() {
        MlsMessageBodyIn::KeyPackage(kp) => kp,
        _ => return Err(Error::Malformed),
    };
    // Signature-suite hardening: refuse any suite but the profile's BEFORE OpenMLS verifies a signature, so a hostile
    // KeyPackage on another suite never reaches its signature code (e.g. ECDSA P-256/P-384, whose crypto-bigint 0.5
    // has RUSTSEC-2026-0387). OpenMLS 0.9 exposes no suite on an unverified KeyPackageIn, so it is read from the
    // wire: MLSMessage { version u16, wire_format u16, KeyPackage { version u16, cipher_suite u16, … } } — offset 6,
    // already proven to be a KeyPackage by the decode above.
    // Paths this pre-check cannot see (an Add proposal inside a group's PrivateMessage, which OpenMLS verifies under
    // that KeyPackage's own suite before any profile check) are closed one level down: the store's
    // provider wraps RustCrypto in `verify_guard::ProfileCrypto`, which refuses every signature scheme but Ed25519
    // before the inner provider runs. This early check keeps the typed `WrongCiphersuite` error for the common path.
    if bytes.get(6..8) != Some(&u16::from(CIPHERSUITE).to_be_bytes()[..]) {
        return Err(Error::WrongCiphersuite);
    }
    let kp = kp_in
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .map_err(|_| Error::InvalidKeyPackage)?;
    // Identity first after verification: a substituted KeyPackage must report
    // IdentityMismatch, the substitution signal, before the lifetime or profile refusals could mask it. Only the
    // The suite pre-check above comes earlier, by design (no foreign signature code may run).
    {
        let leaf = kp.leaf_node();
        let sig_key = leaf.signature_key().as_slice();
        if !credential_is_self_bound(leaf.credential(), sig_key) || sig_key != expected_device_key {
            return Err(Error::IdentityMismatch);
        }
    }
    if kp.ciphersuite() != CIPHERSUITE {
        return Err(Error::WrongCiphersuite);
    }
    // RFC 9420 §10: bound the total lifetime (OpenMLS checks only "valid now").
    let life = kp.life_time();
    if life.not_after() < life.not_before()
        || life.not_after().saturating_sub(life.not_before())
            > profile::MAX_KEY_PACKAGE_LIFETIME_RANGE_SECONDS
    {
        return Err(Error::InvalidKeyPackage);
    }
    let leaf = kp.leaf_node();
    // Parameter-set gating: a peer on another parameter set (no current `PARAMS_CAPABILITY`, e.g. core rc4/rc5) is refused before any
    // group is formed with it — 1:1 or group chat.
    if !leaf
        .capabilities()
        .extensions()
        .contains(&openmls::prelude::ExtensionType::Unknown(
            group::PARAMS_CAPABILITY,
        ))
    {
        return Err(Error::Refused(DIFFERENT_PROFILE));
    }
    Ok(kp)
}

/// Result of creating a group with one peer.
#[derive(Debug, Clone)]
pub struct CreatedGroup {
    /// The new group's id (random, 32 bytes).
    pub group_id: Vec<u8>,
    /// The serialized `MLSMessage` Welcome for the peer.
    pub welcome: Vec<u8>,
    /// Size of the add Commit (a `PrivateMessage`). It is merged locally and
    /// has no recipient in a two-member group; the size is reported for the
    /// post-quantum overhead measurements.
    pub commit_len: u64,
}

/// Create a two-member group: this device plus the device that published
/// `peer_key_package` (validated against `peer_device_key` first).
///
/// The add Commit is merged locally. It has no other recipient (the group had
/// only its creator), so only the Welcome is returned for delivery.
pub fn create_group_with_peer<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
    peer_key_package: &[u8],
    peer_device_key: &[u8],
) -> Result<CreatedGroup, Error> {
    let kp = validate_peer_key_package(provider, peer_key_package, peer_device_key)?;
    if peer_device_key == identity.public_key() {
        return Err(Error::Refused("a group with oneself"));
    }
    let group_id = GroupId::from_slice(&provider.rand_bytes::<32>()?);
    let mut group = MlsGroup::new_with_group_id(
        provider,
        &identity.signer,
        &profile::create_config()?,
        group_id,
        identity.credential_with_key(),
    )
    .map_err(mls)?;
    let (commit, welcome, _group_info) = group
        .add_members(provider, &identity.signer, core::slice::from_ref(&kp))
        .map_err(mls)?;
    group.merge_pending_commit(provider).map_err(mls)?;
    Ok(CreatedGroup {
        group_id: group.group_id().as_slice().to_vec(),
        welcome: welcome.tls_serialize_detached().map_err(mls)?,
        commit_len: u64::try_from(commit.tls_serialize_detached().map_err(mls)?.len())
            .unwrap_or(u64::MAX),
    })
}

/// Random bytes from the provider's RNG.
trait RandBytes {
    fn rand_bytes<const N: usize>(&self) -> Result<[u8; N], Error>;
}

impl<P: OpenMlsProvider> RandBytes for P {
    fn rand_bytes<const N: usize>(&self) -> Result<[u8; N], Error> {
        use openmls_traits::random::OpenMlsRand as _;
        self.rand()
            .random_array::<N>()
            .map_err(|e| Error::Mls(format!("rng: {e:?}")))
    }
}

/// What processing an incoming message produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incoming {
    /// A Welcome was accepted; this device is now a member of `group_id`.
    Joined {
        /// The joined group.
        group_id: Vec<u8>,
        /// Signature keys of every member, own key included.
        members: Vec<Vec<u8>>,
        /// The member that sent the Welcome (for a 1:1 conversation, the peer).
        inviter: Vec<u8>,
        /// True for a group chat (profile 0.3), false for a 1:1 conversation.
        group_chat: bool,
        /// The group's AI-member state at the join (`None` = off; always `None` for a 1:1 conversation).
        ai: Option<ai::AiMemberState>,
        /// Silent listening is in force at the join (the app shows the listening notice before anything else).
        ai_listening: bool,
    },
    /// A Commit from another member of a group chat passed the policy and was
    /// merged (also when it removed this device: then `removed` holds the own
    /// key and the group is no longer active).
    GroupChanged(group::GroupChange),
    /// A member asked to leave a group chat (its Remove proposal for its own
    /// leaf is stored; the next Commit covers it).
    LeaveRequested {
        /// The group.
        group_id: Vec<u8>,
        /// The leaving member's device key.
        member: Vec<u8>,
    },
    /// A member proposed an Update of its own leaf; it is stored as pending. An effective admin
    /// commits it (`group_commit_pending`); everyone discards it after the expiry bound if no Commit came.
    UpdateRequested {
        /// The group.
        group_id: Vec<u8>,
        /// The member's device key.
        member: Vec<u8>,
        /// Its proposal reference.
        proposal_ref: Vec<u8>,
    },
    /// An application message decrypted and authenticated.
    Application {
        /// The group it belongs to.
        group_id: Vec<u8>,
        /// The sender's signature key (its device key).
        sender: Vec<u8>,
        /// The plaintext.
        plaintext: Vec<u8>,
    },
}

/// Process one message received from the delivery service.
///
/// Accepted:
/// * a Welcome, only if its roster is exactly this device plus one peer in
///   `expected_peers` (devices the user chose to talk to, e.g. after
///   comparing fingerprints), every credential self-bound. Anything else is
///   [`Error::NotExpected`] and no group is stored;
/// * `PrivateMessage`s from current members carrying application data.
///
/// Refused: Commits from peers (profile 0.1 allows no membership or key
/// change after creation; refused before anything is merged),
/// `PublicMessage` (pure-ciphertext policy, which also excludes external
/// commits), GroupInfo, KeyPackages, standalone proposals, non-member senders.
pub fn process_incoming<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
    bytes: &[u8],
    expected_peers: &[Vec<u8>],
) -> Result<Incoming, Error> {
    process_incoming_replacing(provider, identity, bytes, expected_peers, &[])
}

/// [`process_incoming`], where a Welcome may also replace a still-active local group chat listed in
/// `replaceable` (design §3.11,: a device that cannot follow its group — wedged — is re-added by an
/// admin's remove + add). The DELTA-1 rule still applies: only a Welcome to a LATER epoch than the local group's.
pub fn process_incoming_replacing<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
    bytes: &[u8],
    expected_peers: &[Vec<u8>],
    replaceable: &[Vec<u8>],
) -> Result<Incoming, Error> {
    match decode(bytes)?.extract() {
        MlsMessageBodyIn::Welcome(welcome) => {
            join_from_welcome(provider, identity, welcome, expected_peers, replaceable)
        }
        MlsMessageBodyIn::PrivateMessage(pm) => {
            process_private(provider, ProtocolMessage::from(pm))
        }
        MlsMessageBodyIn::PublicMessage(_) => Err(Error::Refused("public message")),
        MlsMessageBodyIn::GroupInfo(_) => Err(Error::Refused("group info")),
        MlsMessageBodyIn::KeyPackage(_) => Err(Error::Refused("key package")),
    }
}

fn members_of(group: &MlsGroup) -> Result<Vec<Vec<u8>>, Error> {
    group
        .members()
        .map(|m| {
            if credential_is_self_bound(&m.credential, &m.signature_key) {
                Ok(m.signature_key)
            } else {
                Err(Error::IdentityMismatch)
            }
        })
        .collect()
}

fn join_from_welcome<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
    welcome: openmls::prelude::Welcome,
    expected_peers: &[Vec<u8>],
    replaceable: &[Vec<u8>],
) -> Result<Incoming, Error> {
    if welcome.ciphersuite() != CIPHERSUITE {
        return Err(Error::WrongCiphersuite);
    }
    // OpenMLS deletes the matched one-time KeyPackage bundle as the
    // first step of processing a Welcome, before the roster can be inspected.
    // Save it, and put it back if anything below refuses or fails, so a
    // refused, garbage or forged Welcome cannot burn this device's
    // KeyPackages (only the OpenMLS storage API is used).
    let saved = saved_key_package(provider, &welcome)?;
    let result = match join_checked(provider, identity, welcome, expected_peers, replaceable) {
        Err(Error::NotExpected {
            group_id,
            peers,
            inviter,
            group_chat,
            ..
        }) => Err(Error::NotExpected {
            group_id,
            peers,
            inviter,
            group_chat,
            key_package_ref: saved
                .as_ref()
                .map(|(r, _)| r.as_slice().to_vec())
                .unwrap_or_default(),
        }),
        other => other,
    };
    if result.is_err() {
        if let Some((hash_ref, bundle)) = &saved {
            provider
                .storage()
                .write_key_package(hash_ref, bundle)
                .map_err(storage_err)?;
        }
    }
    result
}

fn saved_key_package<P: OpenMlsProvider>(
    provider: &P,
    welcome: &openmls::prelude::Welcome,
) -> Result<Option<(openmls::prelude::KeyPackageRef, KeyPackageBundle)>, Error> {
    for egs in welcome.secrets() {
        let hash_ref = egs.new_member();
        let bundle: Option<KeyPackageBundle> = provider
            .storage()
            .key_package(&hash_ref)
            .map_err(storage_err)?;
        if let Some(bundle) = bundle {
            return Ok(Some((hash_ref, bundle)));
        }
    }
    Ok(None)
}

fn join_checked<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
    welcome: openmls::prelude::Welcome,
    expected_peers: &[Vec<u8>],
    replaceable: &[Vec<u8>],
) -> Result<Incoming, Error> {
    let builder = StagedWelcome::build_from_welcome(provider, &profile::join_config(), welcome)
        .map_err(mls)?;
    // GRP-R-5: a device that was removed (or left) keeps the inactive group; being added again replaces it.
    // An ACTIVE group with this id is a replayed or duplicate Welcome and stays refused (GroupAlreadyExists).
    let old = MlsGroup::load(
        provider.storage(),
        builder
            .processed_welcome()
            .unverified_group_info()
            .group_id(),
    )
    .map_err(storage_err)?;
    // A wedged group chat the store lists as replaceable is treated like an inactive one.
    let old = old.filter(|g| {
        !g.is_active()
            || (replaceable
                .iter()
                .any(|r| r.as_slice() == g.group_id().as_slice())
                && group::is_group_chat(g).unwrap_or(false))
    });
    let old_inactive_epoch = old.as_ref().map(|g| g.epoch().as_u64());
    // Who may replace the local group, read from LOCAL state before anything is replaced. A Welcome
    // carries its own GroupContext, so without this any contact could build a fork with the same group id, make
    // itself admin, pick a later epoch and take the group over (a relay can make any group "wedged" with one
    // junk item). For a group chat: an effective admin of the local group; for a 1:1 conversation: its peer.
    let old_kind_and_inviters = match old.as_ref() {
        None => None,
        Some(g) => {
            let members = group::roster(g)?;
            let chat = group::is_group_chat(g)?;
            let allowed = if chat {
                group::effective_admins(
                    &group::admins_in(g.extensions())?.unwrap_or_default(),
                    &members,
                )
            } else {
                members.into_iter().map(|(_, k)| k).collect()
            };
            Some((chat, allowed))
        }
    };
    let builder = if old_inactive_epoch.is_some() {
        builder.replace_old_group()
    } else {
        builder
    };
    let staged = builder.build().map_err(mls)?;
    // Profile 0.3.1 : a group (1:1 or group chat) formed on another parameter set — its
    // context does not require the current `PARAMS_CAPABILITY`, e.g. made by core rc4/rc5 — is refused before anything is stored or held.
    if !group::requires_params_capability(staged.group_context().extensions()) {
        return Err(Error::Refused(DIFFERENT_PROFILE));
    }
    // Only a Welcome to a LATER epoch than the one this device was removed in may replace the
    // inactive group; a replayed older Welcome (e.g. on a last-resort KeyPackage, not consumed by use) would roll the
    // device back into an epoch the removed members still hold. Nothing is stored on refusal.
    if let Some(old_epoch) = old_inactive_epoch {
        if staged.group_context().epoch().as_u64() <= old_epoch {
            return Err(Error::Refused(
                "welcome to an epoch this device has already left",
            ));
        }
    }
    let inviter = staged
        .welcome_sender()
        .map_err(mls)?
        .signature_key()
        .as_slice()
        .to_vec();
    let new_admins = group::admins_in(staged.group_context().extensions())?;
    if let Some((old_chat, allowed)) = &old_kind_and_inviters {
        if *old_chat != new_admins.is_some()
            || inviter == identity.public_key()
            || !allowed.contains(&inviter)
        {
            return Err(Error::Refused(
                "welcome replacing a local group from someone who is not its admin",
            ));
        }
    }
    if let Some(admins) = new_admins {
        return join_group_chat(provider, identity, staged, expected_peers, inviter, &admins);
    }
    // Check the roster before the group is created in storage: every member
    // must carry a self-bound basic credential, and the roster must be this
    // device plus exactly one expected peer (no unsolicited invitations).
    let (mut own, mut expected, mut total) = (0usize, 0usize, 0usize);
    let mut peers = Vec::new();
    for m in staged.members() {
        if !credential_is_self_bound(&m.credential, &m.signature_key) {
            return Err(Error::IdentityMismatch);
        }
        total = total.saturating_add(1);
        if m.signature_key == identity.public_key() {
            own = own.saturating_add(1);
        } else {
            if expected_peers.contains(&m.signature_key) {
                expected = expected.saturating_add(1);
            }
            peers.push(m.signature_key);
        }
    }
    if total != 2 || own != 1 || expected != 1 {
        return Err(Error::NotExpected {
            group_id: staged.group_context().group_id().as_slice().to_vec(),
            peers,
            key_package_ref: Vec::new(),
            inviter,
            group_chat: false,
        });
    }
    let group = staged.into_group(provider).map_err(mls)?;
    Ok(Incoming::Joined {
        group_id: group.group_id().as_slice().to_vec(),
        members: members_of(&group)?,
        inviter,
        group_chat: false,
        ai: None,
        ai_listening: false,
    })
}

/// Design §3.6: a group-chat Welcome is accepted when every member is
/// self-bound, the size is within the cap, this device appears once, and the
/// inviter is both an expected peer (a contact) and an effective admin of the
/// group it invites to. A Welcome from a device that is not expected is
/// [`Error::NotExpected`] (held as an invitation by the store).
fn join_group_chat<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
    staged: StagedWelcome,
    expected_peers: &[Vec<u8>],
    inviter: Vec<u8>,
    admins: &[Vec<u8>],
) -> Result<Incoming, Error> {
    let mut members = Vec::new();
    let mut own = 0usize;
    let mut peers = Vec::new();
    for m in staged.members() {
        if !credential_is_self_bound(&m.credential, &m.signature_key) {
            return Err(Error::IdentityMismatch);
        }
        if m.signature_key == identity.public_key() {
            own = own.saturating_add(1);
        } else {
            peers.push(m.signature_key.clone());
        }
        members.push((m.index, m.signature_key));
    }
    if own != 1 || members.len() > group::MAX_GROUP_MEMBERS || inviter == identity.public_key() {
        return Err(Error::Refused("group chat welcome roster"));
    }
    if !group::effective_admins(admins, &members).contains(&inviter) {
        return Err(Error::Refused("welcome from a member who is not an admin"));
    }
    let requires_admins = group::requires_group_capabilities(staged.group_context().extensions());
    if !requires_admins || members.len() < 2 {
        return Err(Error::Refused(
            "group chat welcome without the profile's requirements",
        ));
    }
    // The AI state must be well formed before the group is stored (a malformed one
    // would refuse every later Commit, including the admin's repair).
    let ai_state = ai::check_welcome_state(
        staged.group_context().extensions(),
        staged.group_context().epoch().as_u64(),
    )?;
    if !expected_peers.contains(&inviter) {
        return Err(Error::NotExpected {
            group_id: staged.group_context().group_id().as_slice().to_vec(),
            peers,
            key_package_ref: Vec::new(),
            inviter,
            group_chat: true,
        });
    }
    let group = staged.into_group(provider).map_err(mls)?;
    let members = members_of(&group)?;
    let ai_listening = ai::listening_active(ai_state.as_ref(), &members);
    Ok(Incoming::Joined {
        group_id: group.group_id().as_slice().to_vec(),
        members,
        inviter,
        group_chat: true,
        ai: ai_state,
        ai_listening,
    })
}

/// Load a stored group for use. A group on any suite other than the profile's
/// is refused: the provider supports other suites, and a store created by an
/// earlier build (e.g. the v0.2 WIP builds on 0x004F) may still hold one.
/// Refusing consumes
/// nothing.
pub(crate) fn load_profile_group<P: OpenMlsProvider>(
    provider: &P,
    group_id: &GroupId,
) -> Result<MlsGroup, Error> {
    let group = MlsGroup::load(provider.storage(), group_id)
        .map_err(|e| Error::Storage(format!("{e:?}")))?
        .ok_or(Error::UnknownGroup)?;
    if group.ciphersuite() != CIPHERSUITE {
        return Err(Error::WrongCiphersuite);
    }
    Ok(group)
}

fn process_private<P: OpenMlsProvider>(
    provider: &P,
    msg: ProtocolMessage,
) -> Result<Incoming, Error> {
    let group_id = msg.group_id().clone();
    let mut group = load_profile_group(provider, &group_id)?;
    let group_chat = group::is_group_chat(&group)?;
    let current = group.epoch().as_u64();
    let msg_epoch = msg.epoch().as_u64();
    if group_chat
        && msg_epoch > current
        && msg_epoch <= current.saturating_add(group::FUTURE_EPOCH_WINDOW)
    {
        // Ahead of Commits this device has not processed yet (design §3.7). The relay delivers per-recipient
        // FIFO; a Commit left on the relay after a transient failure can open a gap of a few epochs, so a small
        // window is held (the future-epoch bounds limit the rest).
        return Err(Error::FutureEpoch {
            group_id: group_id.as_slice().to_vec(),
        });
    }
    if group_chat && msg_epoch > current {
        return Err(Error::Refused(
            "message too far ahead of this device's epoch",
        ));
    }
    if group_chat
        && msg_epoch < current
        && msg.content_type() != openmls::prelude::ContentType::Application
    {
        return Err(Error::Refused("handshake for a past epoch"));
    }
    let processed = group.process_message(provider, msg).map_err(mls)?;
    let Sender::Member(leaf) = *processed.sender() else {
        return Err(Error::Refused("non-member sender"));
    };
    let sender_credential = processed.credential().clone();
    match processed.into_content() {
        ProcessedMessageContent::ApplicationMessage(app) => {
            // A past-epoch message is attributed with that epoch's tree; the
            // key of its sender must still be a member now (design R-P1), so
            // a removed member cannot inject into a retained past epoch.
            let sender_key = if msg_epoch < current {
                past_epoch_sender(&group, &sender_credential)?
            } else {
                signature_key_of(&group, leaf)?
            };
            Ok(Incoming::Application {
                group_id: group_id.as_slice().to_vec(),
                sender: sender_key,
                plaintext: app.into_bytes(),
            })
        }
        ProcessedMessageContent::StagedCommitMessage(staged) if group_chat => {
            let committer = signature_key_of(&group, leaf)?;
            let checked = group::check_commit(&group, &staged, leaf)?;
            group.merge_staged_commit(provider, *staged).map_err(mls)?;
            Ok(Incoming::GroupChanged(group::GroupChange {
                group_id: group_id.as_slice().to_vec(),
                epoch: group.epoch().as_u64(),
                committer,
                added: checked.added,
                removed: checked.removed,
                members_after: checked.members_after,
                admins_after: checked.admins_after,
                rotated: checked.rotated,
                ai: checked.ai,
                ai_changed: checked.ai_changed,
                ai_listening: checked.ai_listening,
            }))
        }
        ProcessedMessageContent::StagedCommitMessage(staged) => {
            // 1:1 conversations, profile 0.3: the peer's path-only
            // self-update, and nothing else (no adds, removes or other
            // proposals). Anything else is refused before any merge, so the
            // stored group is unchanged.
            let committer = signature_key_of(&group, leaf)?;
            let checked = group::check_direct_commit(&group, &staged, leaf)?;
            group.merge_staged_commit(provider, *staged).map_err(mls)?;
            Ok(Incoming::GroupChanged(group::GroupChange {
                group_id: group_id.as_slice().to_vec(),
                epoch: group.epoch().as_u64(),
                committer,
                added: checked.added,
                removed: checked.removed,
                members_after: checked.members_after,
                admins_after: checked.admins_after,
                rotated: checked.rotated,
                ai: checked.ai,
                ai_changed: checked.ai_changed,
                ai_listening: checked.ai_listening,
            }))
        }
        ProcessedMessageContent::ProposalMessage(queued) if group_chat => {
            let kind = group::check_standalone_proposal(&group, &queued)?;
            group
                .store_pending_proposal(provider.storage(), *queued)
                .map_err(mls)?;
            Ok(match kind {
                group::StandaloneProposal::Leave(member) => Incoming::LeaveRequested {
                    group_id: group_id.as_slice().to_vec(),
                    member,
                },
                group::StandaloneProposal::Update(member, proposal_ref) => {
                    Incoming::UpdateRequested {
                        group_id: group_id.as_slice().to_vec(),
                        member,
                        proposal_ref,
                    }
                }
            })
        }
        ProcessedMessageContent::ProposalMessage(_)
        | ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
            Err(Error::Refused("standalone proposal"))
        }
        ProcessedMessageContent::OwnPendingCommit | ProcessedMessageContent::OwnPrivateMessage => {
            Err(Error::Refused("own message echoed"))
        }
    }
}

/// Design §3.10: for a group-chat Commit this device refused, the committer whose MLS signature
/// verified, if the refusal came from this profile's Commit policy (the Commit decrypted, its signature verified and
/// it staged, so the sender is authenticated). `None` when OpenMLS itself refused it (bad framing, sender data,
/// signature or UpdatePath): then only the relay's word names the sender. MUTATES the provider like a normal
/// process (secret-tree state); the caller runs it inside a savepoint it rolls back.
pub fn refused_commit_authenticated_sender<P: OpenMlsProvider>(
    provider: &P,
    bytes: &[u8],
) -> Option<Vec<u8>> {
    let MlsMessageBodyIn::PrivateMessage(pm) = decode(bytes).ok()?.extract() else {
        return None;
    };
    let msg = ProtocolMessage::from(pm);
    let mut group = load_profile_group(provider, &msg.group_id().clone()).ok()?;
    if !group::is_group_chat(&group).ok()? || msg.epoch() != group.epoch() {
        return None;
    }
    let processed = group.process_message(provider, msg).ok()?;
    let Sender::Member(leaf) = *processed.sender() else {
        return None;
    };
    let committer = signature_key_of(&group, leaf).ok()?;
    match processed.into_content() {
        ProcessedMessageContent::StagedCommitMessage(staged) => {
            group::check_commit(&group, &staged, leaf)
                .is_err()
                .then_some(committer)
        }
        _ => None,
    }
}

/// The sender of a past-epoch application message: its basic-credential
/// identity (self-bound when that epoch was accepted) must be the key of a
/// member of the group NOW (design R-P1).
fn past_epoch_sender(
    group: &MlsGroup,
    credential: &openmls::prelude::Credential,
) -> Result<Vec<u8>, Error> {
    let identity = BasicCredential::try_from(credential.clone())
        .map_err(|_| Error::IdentityMismatch)?
        .identity()
        .to_vec();
    if members_of(group)?.contains(&identity) {
        Ok(identity)
    } else {
        Err(Error::Refused(
            "past-epoch message from a member no longer in the group",
        ))
    }
}

/// The sender's signature key, after checking its credential is self-bound.
fn signature_key_of(
    group: &MlsGroup,
    leaf: openmls::prelude::LeafNodeIndex,
) -> Result<Vec<u8>, Error> {
    let m = group
        .members()
        .find(|m| m.index == leaf)
        .ok_or(Error::Refused("unknown sender leaf"))?;
    if !credential_is_self_bound(&m.credential, &m.signature_key) {
        return Err(Error::IdentityMismatch);
    }
    Ok(m.signature_key)
}

/// Encrypt one application message for `group_id` and return the serialized
/// `MLSMessage` (a `PrivateMessage`).
pub fn encrypt<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
    group_id: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    if plaintext.len() > MAX_PLAINTEXT_BYTES {
        return Err(Error::TooLarge);
    }
    let mut group = load_profile_group(provider, &GroupId::from_slice(group_id))?;
    // GRP-R-7: OpenMLS would still encrypt at the old epoch while an own Commit is pending, where a member
    // that Commit removes can read it. Nothing is sent until the relay has answered.
    if group.pending_commit().is_some() {
        return Err(Error::Refused(
            "a membership change is waiting for the relay",
        ));
    }
    // GRP-R-4: a stored leave request blocks sending in OpenMLS until a Commit covers it.
    if group.pending_proposals().next().is_some() {
        return Err(Error::Refused(
            "a member's leave is waiting to be committed",
        ));
    }
    let out = group
        .create_message(provider, &identity.signer, plaintext)
        .map_err(mls)?;
    out.tls_serialize_detached().map_err(mls)
}

/// Signature keys of the members of a stored group.
pub fn group_members<P: OpenMlsProvider>(
    provider: &P,
    group_id: &[u8],
) -> Result<Vec<Vec<u8>>, Error> {
    let group = load_profile_group(provider, &GroupId::from_slice(group_id))?;
    members_of(&group)
}

/// The current epoch of a stored group.
pub fn group_epoch<P: OpenMlsProvider>(provider: &P, group_id: &[u8]) -> Result<u64, Error> {
    let group = load_profile_group(provider, &GroupId::from_slice(group_id))?;
    Ok(group.epoch().as_u64())
}

/// The ciphersuite of a stored group (always [`CIPHERSUITE`] for groups this
/// crate created or joined).
pub fn group_ciphersuite<P: OpenMlsProvider>(
    provider: &P,
    group_id: &[u8],
) -> Result<Ciphersuite, Error> {
    let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(group_id))
        .map_err(|e| Error::Storage(format!("{e:?}")))?
        .ok_or(Error::UnknownGroup)?;
    Ok(group.ciphersuite())
}

/// Check that the provider's crypto backend supports the profile
/// ciphersuite. Called once at start-up so a build without the
/// post-quantum feature fails loudly instead of negotiating anything else.
pub fn check_provider<P: OpenMlsProvider>(provider: &P) -> Result<(), Error> {
    provider
        .crypto()
        .supports(CIPHERSUITE)
        .map_err(|_| Error::WrongCiphersuite)
}

/// The RFC 9420 §8.7 epoch authenticator of a stored group's current epoch.
///
/// Two members that display the same value share the same group state:
/// same membership (and so the same peer credentials), same epoch, same keys.
/// It is designed for out-of-band comparison and reveals no other secret.
pub fn group_epoch_authenticator<P: OpenMlsProvider>(
    provider: &P,
    group_id: &[u8],
) -> Result<Vec<u8>, Error> {
    let group = load_profile_group(provider, &GroupId::from_slice(group_id))?;
    Ok(group.epoch_authenticator().as_slice().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    #[allow(dead_code)]
    enum FakeOpenMlsError {
        StorageError(String),
        Other,
    }

    #[test]
    fn storage_failures_inside_openmls_errors_are_classified_as_storage() {
        assert!(matches!(
            mls(FakeOpenMlsError::StorageError("disk full".into())),
            Error::Storage(_)
        ));
        assert!(matches!(mls(FakeOpenMlsError::Other), Error::Mls(_)));
        // Nested, as OpenMLS wraps them (e.g. MergeCommitError inside
        // MergePendingCommitError).
        assert!(matches!(
            mls(Some(FakeOpenMlsError::StorageError("io".into()))),
            Error::Storage(_)
        ));
    }
}
