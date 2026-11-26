//! SecureCore FFI: the UniFFI surface used by the Android (Kotlin) and
//! iOS (Swift) bindings.
//!
//! The surface passes opaque byte strings (MLS messages, group ids, public
//! keys) and one object handle. No long-term private key ever crosses it.
//! The one secret that does is a per-attachment file key (see the
//! attachments block at the end): it is message content, generated fresh per
//! file, and travels only inside the MLS message that carries the descriptor.
//! UniFFI catches Rust panics at the boundary and reports them to the caller
//! as an internal error; a poisoned lock is reported as
//! [`SecureCoreError::Internal`]. Nothing is retried or downgraded.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use securecore_core::Error as CoreError;
use securecore_store::{Delivery, Device, Pending};

uniffi::setup_scaffolding!();

/// Errors reported to the app. Every one is final for the operation; the app
/// shows the failure, it never falls back to plaintext.
#[derive(Debug, uniffi::Error)]
pub enum SecureCoreError {
    /// Input over the size bound.
    TooLarge,
    /// Bytes do not decode as the expected MLS structure.
    Malformed,
    /// KeyPackage failed validation.
    InvalidKeyPackage,
    /// Ciphersuite outside the profile.
    WrongCiphersuite,
    /// Credential not bound to the expected device key.
    IdentityMismatch,
    /// Refused by the profile.
    Refused {
        /// Why.
        reason: String,
    },
    /// No such group stored on this device.
    UnknownGroup,
    /// Unsolicited Welcome: not this device plus one expected peer.
    NotExpected,
    /// OpenMLS rejected the operation.
    Mls {
        /// OpenMLS's error.
        detail: String,
    },
    /// Storage failure.
    Storage {
        /// Detail.
        detail: String,
    },
    /// Internal failure (poisoned lock).
    Internal {
        /// Detail.
        detail: String,
    },
}

impl std::fmt::Display for SecureCoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for SecureCoreError {}

impl SecureCoreError {
    /// Short stable name of the error kind (for logs and UI).
    pub fn kind(&self) -> &'static str {
        match self {
            Self::TooLarge => "TooLarge",
            Self::Malformed => "Malformed",
            Self::InvalidKeyPackage => "InvalidKeyPackage",
            Self::WrongCiphersuite => "WrongCiphersuite",
            Self::IdentityMismatch => "IdentityMismatch",
            Self::Refused { .. } => "Refused",
            Self::UnknownGroup => "UnknownGroup",
            Self::NotExpected => "NotExpected",
            Self::Mls { .. } => "Mls",
            Self::Storage { .. } => "Storage",
            Self::Internal { .. } => "Internal",
        }
    }
}

impl From<CoreError> for SecureCoreError {
    fn from(e: CoreError) -> Self {
        match e {
            CoreError::TooLarge => Self::TooLarge,
            CoreError::Malformed => Self::Malformed,
            CoreError::InvalidKeyPackage => Self::InvalidKeyPackage,
            CoreError::WrongCiphersuite => Self::WrongCiphersuite,
            CoreError::IdentityMismatch => Self::IdentityMismatch,
            CoreError::Refused(r) => Self::Refused {
                reason: r.to_string(),
            },
            CoreError::UnknownGroup => Self::UnknownGroup,
            CoreError::NotExpected { .. } => Self::NotExpected,
            // Never returned by the store (it holds such messages), mapped for
            // completeness without changing the frozen error enum.
            CoreError::FutureEpoch { .. } => Self::Refused {
                reason: "message for a future epoch".into(),
            },
            CoreError::Mls(detail) => Self::Mls { detail },
            CoreError::Storage(detail) => Self::Storage { detail },
        }
    }
}

/// A group chat's AI-member state.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct AiMember {
    /// The AI member is on.
    pub enabled: bool,
    /// Increases with every change.
    pub version: u32,
    /// Disclosure version members must have seen.
    pub disclosure_version: u32,
    /// 32 bytes, set anew on every off→on and unchanged otherwise: the first four bytes MUST be the big-endian
    /// `version` of the change that turns the AI on, the other 28 random. Any other value is refused.
    pub ai_ref: Vec<u8>,
    /// The AI gateway's Ed25519 reply-signing public key the group trusts (32 bytes; required while on).
    pub gateway_key: Vec<u8>,
    /// Silent listening is on.
    pub listen: bool,
    /// Increases on every listening off→on.
    pub listen_version: u32,
    /// The device (identity key) that sends listening batches.
    pub listen_sender: Option<Vec<u8>>,
}

impl From<securecore_core::ai::AiMemberState> for AiMember {
    fn from(s: securecore_core::ai::AiMemberState) -> Self {
        AiMember {
            enabled: s.enabled,
            version: s.version,
            disclosure_version: s.disclosure_version,
            ai_ref: s.ai_ref.to_vec(),
            gateway_key: s.gateway_key.to_vec(),
            listen: s.listen,
            listen_version: s.listen_version,
            listen_sender: s.listen_sender,
        }
    }
}

impl TryFrom<AiMember> for securecore_core::ai::AiMemberState {
    type Error = SecureCoreError;
    fn try_from(a: AiMember) -> Result<Self, SecureCoreError> {
        Ok(securecore_core::ai::AiMemberState {
            enabled: a.enabled,
            version: a.version,
            disclosure_version: a.disclosure_version,
            ai_ref: a
                .ai_ref
                .try_into()
                .map_err(|_| SecureCoreError::from(securecore_core::Error::Malformed))?,
            gateway_key: a
                .gateway_key
                .try_into()
                .map_err(|_| SecureCoreError::from(securecore_core::Error::Malformed))?,
            listen: a.listen,
            listen_version: a.listen_version,
            listen_sender: a.listen_sender,
        })
    }
}

/// A group created with one peer.
#[derive(uniffi::Record)]
pub struct CreatedGroup {
    /// Group id.
    pub group_id: Vec<u8>,
    /// Serialized Welcome for the peer.
    pub welcome: Vec<u8>,
    /// Size of the (locally merged) add Commit, for measurements.
    pub commit_len: u64,
}

/// A new last-resort KeyPackage and its reference.
#[derive(uniffi::Record)]
pub struct LastResortKeyPackage {
    /// Serialized KeyPackage to publish.
    pub key_package: Vec<u8>,
    /// Pass to `mark_last_resort_published` once the relay confirmed the publish.
    pub key_package_ref: Vec<u8>,
}

/// Result of processing one incoming message.
#[derive(uniffi::Enum)]
pub enum IncomingMessage {
    /// Joined a group from a Welcome.
    Joined {
        /// Group id.
        group_id: Vec<u8>,
        /// Member device keys.
        members: Vec<Vec<u8>>,
        /// The member that sent the Welcome.
        inviter: Vec<u8>,
        /// True for a group chat (profile 0.3), false for a 1:1 conversation.
        group_chat: bool,
        /// The group's AI-member state at the join (`None` = off).
        ai: Option<AiMember>,
        /// Silent listening is in force at the join.
        ai_listening: bool,
    },
    /// Another member's Commit to a group chat was merged.
    GroupChanged {
        /// What changed.
        change: GroupChangeRecord,
    },
    /// A member asked to leave a group chat.
    LeaveRequested {
        /// Group id.
        group_id: Vec<u8>,
        /// Leaving member's device key.
        member: Vec<u8>,
    },
    /// A member proposed an Update of its own leaf: an effective admin calls `group_commit_pending`.
    UpdateRequested {
        /// Group id.
        group_id: Vec<u8>,
        /// The member's device key.
        member: Vec<u8>,
    },
    /// Decrypted application message.
    Application {
        /// Group id.
        group_id: Vec<u8>,
        /// Sender device key.
        sender: Vec<u8>,
        /// Plaintext.
        plaintext: Vec<u8>,
    },
}

impl From<securecore_core::Incoming> for IncomingMessage {
    fn from(i: securecore_core::Incoming) -> Self {
        match i {
            securecore_core::Incoming::Joined {
                group_id,
                members,
                inviter,
                group_chat,
                ai,
                ai_listening,
            } => Self::Joined {
                group_id,
                members,
                inviter,
                group_chat,
                ai: ai.map(AiMember::from),
                ai_listening,
            },
            securecore_core::Incoming::GroupChanged(c) => Self::GroupChanged { change: c.into() },
            securecore_core::Incoming::LeaveRequested { group_id, member } => {
                Self::LeaveRequested { group_id, member }
            }
            securecore_core::Incoming::UpdateRequested {
                group_id, member, ..
            } => Self::UpdateRequested { group_id, member },
            securecore_core::Incoming::Application {
                group_id,
                sender,
                plaintext,
            } => Self::Application {
                group_id,
                sender,
                plaintext,
            },
        }
    }
}

/// The outcome of one relay delivery: the shared ack policy. The app acks the
/// envelope for every variant except `Held`.
// A UniFFI record crossing the FFI once per delivery; boxing a variant is not expressible in the generated bindings
// (the AI-member fields, carried by its `IncomingMessage` payload, pushed it past the lint's threshold).
#[allow(clippy::large_enum_variant)]
#[derive(uniffi::Enum)]
pub enum DeliveryOutcome {
    /// Processed. Ack. If it was a join, `released` carries the messages
    /// that had been held for that group, in order.
    Processed {
        /// What it was.
        message: IncomingMessage,
        /// Held messages released by this join (empty otherwise).
        released: AcceptedMessages,
    },
    /// A Welcome from a device the user has not added; kept locally until
    /// `expect_peer(inviter)`. Ack.
    PendingInvitation {
        /// Group it invites to.
        group_id: Vec<u8>,
        /// Inviting device key.
        inviter: Vec<u8>,
    },
    /// A message for a group not joined yet; kept locally (bounded) and
    /// delivered after the join. Ack.
    PendingMessage {
        /// Its group id.
        group_id: Vec<u8>,
    },
    /// Permanently refused; show it. Ack.
    Rejected {
        /// Why (the error's description).
        reason: String,
    },
    /// Transient failure; do NOT ack (the relay redelivers it).
    Held {
        /// Why.
        reason: String,
    },
}

fn outcome(d: Delivery) -> DeliveryOutcome {
    match d {
        Delivery::Processed(i, released) => DeliveryOutcome::Processed {
            message: i.into(),
            released: released.into(),
        },
        Delivery::Pending(Pending::Invitation { group_id, inviter }) => {
            DeliveryOutcome::PendingInvitation { group_id, inviter }
        }
        Delivery::Pending(Pending::EarlyMessage { group_id }) => {
            DeliveryOutcome::PendingMessage { group_id }
        }
        Delivery::Rejected(e) => DeliveryOutcome::Rejected {
            reason: format!("{}: {e}", SecureCoreError::from(e.clone()).kind()),
        },
        Delivery::Held(e) => DeliveryOutcome::Held {
            reason: format!("{}: {e}", SecureCoreError::from(e.clone()).kind()),
        },
    }
}

/// A conversation started with `start_conversation`.
#[derive(uniffi::Record)]
pub struct StartedConversation {
    /// Group id.
    pub group_id: Vec<u8>,
    /// Welcome for the peer.
    pub welcome: Vec<u8>,
    /// First application message.
    pub first_message: Vec<u8>,
    /// Size of the locally merged add Commit.
    pub commit_len: u64,
}

/// Result of accepting a peer: what held state it unlocked.
#[derive(uniffi::Record)]
pub struct AcceptedMessages {
    /// Joins from held invitations, then held messages for those groups.
    pub delivered: Vec<IncomingMessage>,
    /// Held items that turned out to be invalid (show, then they are gone).
    pub rejected: Vec<String>,
    /// Set if a storage error stopped the release part-way; the rest stays
    /// held and is released later.
    pub interrupted: Option<String>,
}

impl From<securecore_store::Accepted> for AcceptedMessages {
    fn from(a: securecore_store::Accepted) -> Self {
        Self {
            delivered: a.delivered.into_iter().map(Into::into).collect(),
            rejected: a.rejected.into_iter().map(|e| e.to_string()).collect(),
            interrupted: a.interrupted.map(|e| e.to_string()),
        }
    }
}

/// A decrypted application message the app has not yet confirmed as
/// persisted (see `SecureCoreDevice::inbox`).
#[derive(uniffi::Record)]
pub struct InboxMessage {
    /// Pass to `inbox_done` once persisted.
    pub seq: i64,
    /// The relay envelope id it arrived in (the sender's message id).
    pub envelope_id: String,
    /// Group id.
    pub group_id: Vec<u8>,
    /// MLS-authenticated sender device key.
    pub sender: Vec<u8>,
    /// Plaintext.
    pub plaintext: Vec<u8>,
    /// When it arrived (unix seconds).
    pub received_at: i64,
    /// `"app"` (application message) or `"group"` (a group-chat event the
    /// core recorded itself: JSON `{"t":"joined"|"changed"|"leave",...}`,
    /// keys as lowercase hex).
    pub kind: String,
}

/// A merged group-chat Commit.
#[derive(uniffi::Record)]
pub struct GroupChangeRecord {
    /// Group id.
    pub group_id: Vec<u8>,
    /// Epoch after the Commit.
    pub epoch: u64,
    /// Committer's device key.
    pub committer: Vec<u8>,
    /// Added device keys.
    pub added: Vec<Vec<u8>>,
    /// Removed device keys.
    pub removed: Vec<Vec<u8>>,
    /// Members after the Commit.
    pub members: Vec<Vec<u8>>,
    /// Admin set after the Commit.
    pub admins: Vec<Vec<u8>>,
    /// Device keys whose leaf the Commit replaced.
    pub rotated: Vec<Vec<u8>>,
    /// The AI-member state after the Commit (`None` = off).
    pub ai: Option<AiMember>,
    /// The Commit changed the AI-member state (show the notice to every member).
    pub ai_changed: bool,
    /// Silent listening is in force after the Commit.
    pub ai_listening: bool,
}

impl From<securecore_core::group::GroupChange> for GroupChangeRecord {
    fn from(c: securecore_core::group::GroupChange) -> Self {
        Self {
            group_id: c.group_id,
            epoch: c.epoch,
            committer: c.committer,
            added: c.added,
            removed: c.removed,
            members: c.members_after,
            admins: c.admins_after,
            rotated: c.rotated,
            ai: c.ai.map(AiMember::from),
            ai_changed: c.ai_changed,
            ai_listening: c.ai_listening,
        }
    }
}

/// A member to invite: its KeyPackage (fetched from the relay) and the device
/// key the user chose (the KeyPackage is validated against it).
#[derive(uniffi::Record)]
pub struct GroupMemberInvite {
    /// Serialized KeyPackage `MLSMessage`.
    pub key_package: Vec<u8>,
    /// The device key it must belong to.
    pub device_key: Vec<u8>,
}

/// An own group operation to send to the relay (and re-send after a crash).
#[derive(uniffi::Record)]
pub struct GroupOperation {
    /// Group id.
    pub group_id: Vec<u8>,
    /// Relay envelope id (stable across re-sends).
    pub envelope_id: String,
    /// `"create"` → relay `gcreate` (message = Welcome); `"commit"` → `gcommit`
    /// (message = Commit, welcome for added members); `"leave"` → `gsend`
    /// with `k:"gp"` (message = the leave proposal).
    pub op: String,
    /// Epoch it is for.
    pub epoch: u64,
    /// The MLS message.
    pub message: Vec<u8>,
    /// Welcome for added members, if any.
    pub welcome: Option<Vec<u8>>,
    /// Members after the operation (the relay roster).
    pub members: Vec<Vec<u8>>,
    /// Added members (they get the Welcome).
    pub added: Vec<Vec<u8>>,
}

impl From<securecore_store::GroupOp> for GroupOperation {
    fn from(o: securecore_store::GroupOp) -> Self {
        Self {
            group_id: o.group_id,
            envelope_id: o.envelope_id,
            op: o.op,
            epoch: o.epoch,
            message: o.message,
            welcome: o.welcome,
            members: o.members,
            added: o.added,
        }
    }
}

/// A stored group, as the app shows it.
#[derive(uniffi::Record)]
pub struct GroupDetails {
    /// True for a group chat, false for a 1:1 conversation.
    pub group_chat: bool,
    /// Current epoch.
    pub epoch: u64,
    /// Member device keys (leaf order).
    pub members: Vec<Vec<u8>>,
    /// Stored admin set.
    pub admins: Vec<Vec<u8>>,
    /// Effective admins (who may add/remove now).
    pub effective_admins: Vec<Vec<u8>>,
    /// Whether this device is still an active member.
    pub active: bool,
    /// Whether an own Commit waits for the relay.
    pub commit_pending: bool,
    /// Set when the group is wedged (an accepted Commit for the current epoch was refused, design §3.10): the
    /// device key the relay reported for it (the suspected offender). Cleared by the next merged Commit.
    pub wedged_by: Option<Vec<u8>>,
    /// True when the wedging Commit's MLS signature verified and it broke this profile's policy; false when only
    /// the relay named its sender.
    pub wedged_authenticated: bool,
    /// Members whose leave request is stored and not yet committed.
    pub leaving: Vec<Vec<u8>>,
}

fn invites(members: Vec<GroupMemberInvite>) -> Vec<(Vec<u8>, Vec<u8>)> {
    members
        .into_iter()
        .map(|m| (m.key_package, m.device_key))
        .collect()
}

/// An invitation held for the user's decision.
#[derive(uniffi::Record)]
pub struct PendingInvitation {
    /// Group id.
    pub group_id: Vec<u8>,
    /// Inviting device key.
    pub inviter: Vec<u8>,
    /// When it arrived (unix seconds).
    pub received_at: i64,
}

/// What `discard_held_invitation` deleted.
#[derive(uniffi::Record)]
pub struct DiscardedInvitation {
    /// Held invitations (Welcomes) deleted.
    pub invitations: u32,
    /// Held messages deleted.
    pub messages: u32,
}

/// The SecureCore core version (crate version; release tag
/// `securecore-core-v<version>`), so an app can check at runtime which
/// frozen core it runs.
#[uniffi::export]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// The profile ciphersuite code point (0x004E).
#[uniffi::export]
pub fn ciphersuite_id() -> u16 {
    u16::from(securecore_core::CIPHERSUITE)
}

/// The protocol profile version (`oqulta-mls-profile/0.3`). Android and iOS
/// report it from the same Rust core; peers interoperate only on equal values.
#[uniffi::export]
pub fn profile_version() -> String {
    securecore_core::PROFILE_VERSION.to_string()
}

/// The profile parameters as one stable line.
#[uniffi::export]
pub fn profile_descriptor() -> String {
    securecore_core::profile::descriptor()
}

/// Display fingerprint of a device key (SHA-256, 8 groups of 4 hex digits).
#[uniffi::export]
pub fn fingerprint(device_key: Vec<u8>) -> String {
    securecore_core::verify::fingerprint(&device_key)
}

/// Safety number of a pair of device keys (identical on both devices).
#[uniffi::export]
pub fn safety_number(key_a: Vec<u8>, key_b: Vec<u8>) -> String {
    securecore_core::verify::safety_number(&key_a, &key_b)
}

/// The domain label a relay must prepend to its nonce when verifying a
/// device's challenge signature.
#[uniffi::export]
pub fn relay_auth_domain() -> Vec<u8> {
    securecore_core::RELAY_AUTH_DOMAIN.to_vec()
}

/// The domain label an AI gateway prepends (before the audience length, the
/// audience and the nonce) when verifying a device's challenge signature.
#[uniffi::export]
pub fn gateway_auth_domain() -> Vec<u8> {
    securecore_core::GATEWAY_AUTH_DOMAIN.to_vec()
}

/// The exact bytes a device signs for an AI gateway challenge (no key needed),
/// so a verifier can be tested against the same encoding. Errors on a nonce
/// that is not 32 bytes or an audience that is not a lower-case DNS host.
#[uniffi::export]
pub fn gateway_auth_message(audience: String, nonce: Vec<u8>) -> Result<Vec<u8>, SecureCoreError> {
    Ok(securecore_core::gateway_auth_message(&audience, &nonce)?)
}

/// One device's SecureCore state.
#[derive(uniffi::Object)]
pub struct SecureCoreDevice {
    inner: Mutex<Device>,
}

impl SecureCoreDevice {
    fn lock(&self) -> Result<MutexGuard<'_, Device>, SecureCoreError> {
        self.inner.lock().map_err(|_| SecureCoreError::Internal {
            detail: "device lock poisoned".into(),
        })
    }
}

#[uniffi::export]
impl SecureCoreDevice {
    /// Open (or create) the device state sealed at rest with SQLCipher under
    /// `key` (32 random bytes the platform keeps wrapped by its keystore). The
    /// key buffer is zeroized before returning.
    #[uniffi::constructor]
    pub fn open_sealed(path: String, key: Vec<u8>) -> Result<Arc<Self>, SecureCoreError> {
        let key = zeroize::Zeroizing::new(key);
        let device = Device::open_sealed(&PathBuf::from(path), &key)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(device),
        }))
    }

    /// This device's public signature key (its relay identity).
    pub fn public_key(&self) -> Result<Vec<u8>, SecureCoreError> {
        Ok(self.lock()?.public_key())
    }

    /// Whether state is sealed at rest.
    pub fn at_rest_sealed(&self) -> Result<bool, SecureCoreError> {
        Ok(self.lock()?.at_rest_sealed())
    }

    /// Sign a relay challenge nonce (domain-separated).
    pub fn sign_relay_challenge(&self, nonce: Vec<u8>) -> Result<Vec<u8>, SecureCoreError> {
        Ok(self.lock()?.sign_relay_challenge(&nonce)?)
    }

    /// Sign an AI gateway challenge for one gateway host (domain-separated).
    pub fn sign_gateway_challenge(
        &self,
        audience: String,
        nonce: Vec<u8>,
    ) -> Result<Vec<u8>, SecureCoreError> {
        Ok(self.lock()?.sign_gateway_challenge(&audience, &nonce)?)
    }

    /// Mark a peer device key as expected (a contact the user chose, after
    /// comparing its fingerprint out of band). Welcomes are accepted only from
    /// a group of this device plus one expected peer. Invitations held from
    /// this peer are joined now, and messages held for them delivered.
    pub fn expect_peer(&self, device_key: Vec<u8>) -> Result<AcceptedMessages, SecureCoreError> {
        Ok(self.lock()?.expect_peer(&device_key)?.into())
    }

    /// Invitations held for the user's decision.
    pub fn pending_invitations(&self) -> Result<Vec<PendingInvitation>, SecureCoreError> {
        Ok(self
            .lock()?
            .pending_invitations()?
            .into_iter()
            .map(|h| PendingInvitation {
                group_id: h.group_id,
                inviter: h.inviter,
                received_at: h.received_at,
            })
            .collect())
    }

    /// The user dismissed the invitation from `inviter`: delete the invitations
    /// held from that device and the messages held for the groups they name
    /// (or that it sent to a group not joined), in one transaction. Joined
    /// groups, other inviters' held items, MLS and KeyPackage state are
    /// untouched; a later invitation from the same device is held anew.
    /// Idempotent.
    pub fn discard_held_invitation(
        &self,
        inviter: Vec<u8>,
    ) -> Result<DiscardedInvitation, SecureCoreError> {
        let d = self.lock()?.discard_held_invitation(&inviter)?;
        Ok(DiscardedInvitation {
            invitations: d.invitations,
            messages: d.messages,
        })
    }

    /// Process all MLS messages of one relay envelope in one transaction (the
    /// shared ack policy): ack the envelope unless any outcome is `Held`.
    ///
    /// `relay_sender`: the sender key the relay authenticated for the envelope
    /// (required). An item whose MLS-authenticated sender
    /// (or Welcome inviter) differs is Rejected (M2).
    pub fn process_envelope(
        &self,
        envelope_id: String,
        items: Vec<Vec<u8>>,
        relay_sender: Vec<u8>,
    ) -> Vec<DeliveryOutcome> {
        let device = match self.lock() {
            Ok(d) => d,
            Err(e) => {
                return items
                    .iter()
                    .map(|_| DeliveryOutcome::Held {
                        reason: e.to_string(),
                    })
                    .collect()
            }
        };
        let refs: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
        device
            .process_envelope(&envelope_id, &refs, Some(&relay_sender))
            .into_iter()
            .map(outcome)
            .collect()
    }

    /// Start a conversation: validate the peer's KeyPackage against the key
    /// the user chose, create the group, encrypt the first message.
    pub fn start_conversation(
        &self,
        peer_key_package: Vec<u8>,
        peer_device_key: Vec<u8>,
        first_plaintext: Vec<u8>,
    ) -> Result<StartedConversation, SecureCoreError> {
        let s = self.lock()?.start_conversation(
            &peer_key_package,
            &peer_device_key,
            &first_plaintext,
        )?;
        Ok(StartedConversation {
            group_id: s.group_id,
            welcome: s.welcome,
            first_message: s.first_message,
            commit_len: s.commit_len,
        })
    }

    /// Create a group chat (3–50 members) with this device as its admin.
    /// Send the returned operation with the relay's `gcreate`.
    pub fn create_group_chat(
        &self,
        members: Vec<GroupMemberInvite>,
    ) -> Result<GroupOperation, SecureCoreError> {
        Ok(self.lock()?.create_group_chat(&invites(members))?.into())
    }

    /// Add members to a group chat (admin only). Send with `gcommit`, then
    /// call `group_op_done`.
    pub fn group_add(
        &self,
        group_id: Vec<u8>,
        members: Vec<GroupMemberInvite>,
    ) -> Result<GroupOperation, SecureCoreError> {
        Ok(self.lock()?.group_add(&group_id, &invites(members))?.into())
    }

    /// Remove members from a group chat (admin only).
    pub fn group_remove(
        &self,
        group_id: Vec<u8>,
        device_keys: Vec<Vec<u8>>,
    ) -> Result<GroupOperation, SecureCoreError> {
        Ok(self.lock()?.group_remove(&group_id, &device_keys)?.into())
    }

    /// Change a group chat's AI-member state (admin only). Every member applies the same transition rules.
    pub fn group_set_ai_member(
        &self,
        group_id: Vec<u8>,
        state: AiMember,
    ) -> Result<GroupOperation, SecureCoreError> {
        let state = securecore_core::ai::AiMemberState::try_from(state)?;
        Ok(self.lock()?.group_set_ai_member(&group_id, &state)?.into())
    }

    /// A group chat's AI-member state (`None` = never configured: off).
    pub fn group_ai_member(&self, group_id: Vec<u8>) -> Result<Option<AiMember>, SecureCoreError> {
        Ok(self.lock()?.group_ai_member(&group_id)?.map(AiMember::from))
    }

    /// Whether silent listening is in force in a group chat (on, and its sender is a member).
    pub fn group_ai_listening(&self, group_id: Vec<u8>) -> Result<bool, SecureCoreError> {
        Ok(self.lock()?.group_ai_listening(&group_id)?)
    }

    /// Commit the pending leave requests of a group chat (any member).
    pub fn group_commit_leaves(
        &self,
        group_id: Vec<u8>,
    ) -> Result<GroupOperation, SecureCoreError> {
        Ok(self.lock()?.group_commit_leaves(&group_id)?.into())
    }

    /// Rotate this device's keys now with a path-only self-update (group chat or 1:1).
    pub fn group_self_update(&self, group_id: Vec<u8>) -> Result<GroupOperation, SecureCoreError> {
        Ok(self.lock()?.group_self_update(&group_id)?.into())
    }

    /// Post-compromise security: if this device's own leaf in the conversation (group chat or 1:1) is due
    /// for rotation — 7 days or 1,000 own messages since the last one — make the path-only self-update Commit and
    /// return it, to send like any own group operation (`gcommit`; merged on accept, re-sent after a crash).
    /// `None` when not due or when an own Commit is already waiting. Call it after start-up/connect and after a
    /// send, never before one (sending waits while an own Commit is pending).
    pub fn self_update_if_due(
        &self,
        group_id: Vec<u8>,
    ) -> Result<Option<GroupOperation>, SecureCoreError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        Ok(self
            .lock()?
            .self_update_if_due(&group_id, now)?
            .map(Into::into))
    }

    /// Commit the pending proposals: leave requests (any member) and members' Update proposals (effective admins
    /// only). An admin's app calls it when an `update` group event arrives. Send it with `gcommit`.
    pub fn group_commit_pending(
        &self,
        group_id: Vec<u8>,
    ) -> Result<GroupOperation, SecureCoreError> {
        Ok(self.lock()?.group_commit_pending(&group_id)?.into())
    }

    /// Discard Update proposals that no Commit covered within 2 minutes (they block sending). `encrypt` does
    /// this itself; call it on a timer too.
    pub fn expire_stale_updates(&self) -> Result<(), SecureCoreError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        Ok(self.lock()?.expire_stale_updates(now)?)
    }

    /// Allow 1:1 conversations to rotate their leaf (off by default). Turn it on only once the relay
    /// epoch-gates 1:1 Commits; otherwise two peers rotating at once would split a conversation.
    pub fn set_direct_rotation(&self, enabled: bool) -> Result<(), SecureCoreError> {
        Ok(self.lock()?.set_direct_rotation(enabled)?)
    }

    /// Leave a group chat; send the returned proposal with `gsend` (`k:"gp"`).
    pub fn group_leave(&self, group_id: Vec<u8>) -> Result<GroupOperation, SecureCoreError> {
        Ok(self.lock()?.group_leave(&group_id)?.into())
    }

    /// Own group operations still waiting for the relay (re-send them).
    pub fn pending_group_ops(&self) -> Result<Vec<GroupOperation>, SecureCoreError> {
        Ok(self
            .lock()?
            .pending_group_ops()?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// The relay accepted (`accepted = true`) or refused (epoch conflict) an
    /// own group operation. Returns the merged change for an accepted Commit.
    pub fn group_op_done(
        &self,
        group_id: Vec<u8>,
        envelope_id: String,
        accepted: bool,
    ) -> Result<Option<GroupChangeRecord>, SecureCoreError> {
        Ok(self
            .lock()?
            .group_op_done(&group_id, &envelope_id, accepted)?
            .map(Into::into))
    }

    /// Kind, epoch, members and admins of a stored group.
    pub fn group_info(&self, group_id: Vec<u8>) -> Result<GroupDetails, SecureCoreError> {
        let device = self.lock()?;
        let i = device.group_info(&group_id)?;
        let wedge = device.group_wedge(&group_id)?;
        Ok(GroupDetails {
            group_chat: i.group_chat,
            epoch: i.epoch,
            members: i.members,
            admins: i.admins,
            effective_admins: i.effective_admins,
            active: i.active,
            commit_pending: i.commit_pending,
            wedged_authenticated: wedge.as_ref().is_some_and(|w| w.1),
            wedged_by: wedge.map(|w| w.0),
            leaving: i.leaving,
        })
    }

    /// The active conversation group with a peer (deterministic tie-break when
    /// both sides started one), if any.
    pub fn conversation_for(
        &self,
        peer_device_key: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, SecureCoreError> {
        Ok(self.lock()?.conversation_for(&peer_device_key)?)
    }

    /// Decrypted application messages not yet confirmed as persisted by the
    /// app, oldest first. Every processed message lands here in the same
    /// transaction that consumed its MLS secret: the app
    /// persists each (idempotently, by `envelope_id`) and then calls
    /// `inbox_done`. Read it again after a restart.
    pub fn inbox(&self) -> Result<Vec<InboxMessage>, SecureCoreError> {
        Ok(self
            .lock()?
            .inbox()?
            .into_iter()
            .map(|i| InboxMessage {
                seq: i.seq,
                envelope_id: i.envelope_id,
                group_id: i.group_id,
                sender: i.sender,
                plaintext: i.plaintext,
                received_at: i.received_at,
                kind: i.kind,
            })
            .collect())
    }

    /// Record a failed attempt to apply an inbox item; returns the count.
    pub fn inbox_attempt(&self, seq: i64) -> Result<i64, SecureCoreError> {
        Ok(self.lock()?.inbox_attempt(seq)?)
    }

    /// The app has durably persisted these inbox items.
    pub fn inbox_done(&self, seqs: Vec<i64>) -> Result<(), SecureCoreError> {
        Ok(self.lock()?.inbox_done(&seqs)?)
    }

    /// Expected peer device keys.
    pub fn expected_peers(&self) -> Result<Vec<Vec<u8>>, SecureCoreError> {
        Ok(self.lock()?.expected_peers()?)
    }

    /// Generate this device's next last-resort KeyPackage. Creating it
    /// replaces nothing; see `new_last_resort_key_package_with_ref`, which
    /// also returns the reference `mark_last_resort_published` needs.
    pub fn new_last_resort_key_package(&self) -> Result<Vec<u8>, SecureCoreError> {
        Ok(self.lock()?.new_last_resort_key_package()?)
    }

    /// Generate this device's next last-resort KeyPackage, with its reference.
    /// Publish it; once the relay confirmed the publish, call
    /// `mark_last_resort_published` with the reference. If publishing fails,
    /// retry with the same bytes (`last_resort_key_package` returns them, also
    /// after a restart) instead of creating another one. At most 3 are kept
    /// unconfirmed: one more retires the oldest unconfirmed one at once.
    pub fn new_last_resort_key_package_with_ref(
        &self,
    ) -> Result<LastResortKeyPackage, SecureCoreError> {
        let kp = self.lock()?.new_last_resort_key_package_with_ref()?;
        Ok(LastResortKeyPackage {
            key_package: kp.key_package,
            key_package_ref: kp.key_package_ref,
        })
    }

    /// The relay confirmed the publish of this last-resort KeyPackage (call it
    /// in the order the relay confirmed them). It becomes the current one;
    /// every other confirmed one counts as replaced from now and its private
    /// keys are deleted after the grace period (7 days), so a Welcome built
    /// from it meanwhile still joins. Unconfirmed ones are never replaced by
    /// it. Repeating it is harmless; an unknown or already replaced reference
    /// is refused. Returns how many were retired.
    pub fn mark_last_resort_published(
        &self,
        key_package_ref: Vec<u8>,
    ) -> Result<u32, SecureCoreError> {
        Ok(self.lock()?.mark_last_resort_published(&key_package_ref)?)
    }

    /// Delete now the private keys of every replaced last-resort KeyPackage,
    /// without waiting for the grace period. The current one (the newest
    /// confirmed published) and newer unconfirmed ones are kept, even when
    /// expired. Returns how many were retired.
    pub fn retire_superseded_last_resort_key_packages(&self) -> Result<u32, SecureCoreError> {
        Ok(self.lock()?.retire_superseded_last_resort_key_packages()?)
    }

    /// Retire the replaced last-resort KeyPackages whose grace period is
    /// over (also done on open). Returns how many were retired.
    pub fn sweep_last_resort_key_packages(&self) -> Result<u32, SecureCoreError> {
        Ok(self.lock()?.sweep_last_resort_key_packages()?)
    }

    /// The bytes of a tracked last-resort KeyPackage, exactly as created (to
    /// publish the same one again). `None` once retired or if unknown.
    pub fn last_resort_key_package(
        &self,
        key_package_ref: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, SecureCoreError> {
        Ok(self.lock()?.last_resort_key_package(&key_package_ref)?)
    }

    /// The last-resort KeyPackages created but not yet confirmed published,
    /// oldest first.
    pub fn pending_last_resort_key_packages(
        &self,
    ) -> Result<Vec<LastResortKeyPackage>, SecureCoreError> {
        Ok(self
            .lock()?
            .pending_last_resort_key_packages()?
            .into_iter()
            .map(|kp| LastResortKeyPackage {
                key_package: kp.key_package,
                key_package_ref: kp.key_package_ref,
            })
            .collect())
    }

    /// The error of the last retirement that ran by itself (on open or with
    /// another call) and failed, until one succeeds. Such a failure keeps the
    /// keys and never fails the call; it is retried later. `None` if none.
    pub fn last_resort_retirement_error(&self) -> Result<Option<String>, SecureCoreError> {
        Ok(self
            .lock()?
            .last_resort_retirement_error()
            .map(|e| e.to_string()))
    }

    /// Generate `count` KeyPackages to publish.
    pub fn new_key_packages(&self, count: u32) -> Result<Vec<Vec<u8>>, SecureCoreError> {
        Ok(self.lock()?.new_key_packages(count)?)
    }

    /// Encrypt an application message.
    pub fn encrypt(
        &self,
        group_id: Vec<u8>,
        plaintext: Vec<u8>,
    ) -> Result<Vec<u8>, SecureCoreError> {
        Ok(self.lock()?.encrypt(&group_id, &plaintext)?)
    }

    /// Groups on this device.
    pub fn groups(&self) -> Result<Vec<Vec<u8>>, SecureCoreError> {
        Ok(self.lock()?.groups()?)
    }

    /// Member device keys of a group.
    pub fn group_members(&self, group_id: Vec<u8>) -> Result<Vec<Vec<u8>>, SecureCoreError> {
        Ok(self.lock()?.group_members(&group_id)?)
    }

    /// Epoch of a group.
    pub fn group_epoch(&self, group_id: Vec<u8>) -> Result<u64, SecureCoreError> {
        Ok(self.lock()?.group_epoch(&group_id)?)
    }

    /// RFC 9420 epoch authenticator of a group's current epoch.
    pub fn group_epoch_authenticator(&self, group_id: Vec<u8>) -> Result<Vec<u8>, SecureCoreError> {
        Ok(self.lock()?.group_epoch_authenticator(&group_id)?)
    }

    /// Ciphersuite code point of a group.
    pub fn group_ciphersuite(&self, group_id: Vec<u8>) -> Result<u16, SecureCoreError> {
        Ok(self.lock()?.group_ciphersuite(&group_id)?)
    }
}

/// Lab and test entry points (feature `lab-api`, off in app builds). They bypass parts of the delivery policy the apps must go
/// through: `open` is unsealed at rest, `process_delivery` / `process_incoming`
/// skip the relay-sender binding (M2) and, for `process_incoming`, the
/// durable inbox; `create_group_with_peer` sends no first message. Apps use
/// `open_sealed`, `process_envelope` and `start_conversation`.
#[cfg(feature = "lab-api")]
#[uniffi::export]
impl SecureCoreDevice {
    /// Open or create device state in the SQLite file at `path`.
    #[uniffi::constructor]
    pub fn open(path: String) -> Result<Arc<Self>, SecureCoreError> {
        let device = Device::open(&PathBuf::from(path))?;
        Ok(Arc::new(Self {
            inner: Mutex::new(device),
        }))
    }

    /// Process one relay delivery and decide whether to ack it (the shared
    /// ack policy; see [`DeliveryOutcome`]). `envelope_id` is the relay's id.
    pub fn process_delivery(&self, envelope_id: String, bytes: Vec<u8>) -> DeliveryOutcome {
        let device = match self.lock() {
            Ok(d) => d,
            Err(e) => {
                return DeliveryOutcome::Held {
                    reason: e.to_string(),
                }
            }
        };
        outcome(device.process_delivery(&envelope_id, &bytes))
    }

    /// Process one message from the delivery service.
    pub fn process_incoming(&self, bytes: Vec<u8>) -> Result<IncomingMessage, SecureCoreError> {
        Ok(self.lock()?.process_incoming(&bytes)?.into())
    }

    /// Create a group with a peer from its fetched KeyPackage.
    pub fn create_group_with_peer(
        &self,
        peer_key_package: Vec<u8>,
        peer_device_key: Vec<u8>,
    ) -> Result<CreatedGroup, SecureCoreError> {
        let c = self
            .lock()?
            .create_group_with_peer(&peer_key_package, &peer_device_key)?;
        Ok(CreatedGroup {
            group_id: c.group_id,
            welcome: c.welcome,
            commit_len: c.commit_len,
        })
    }
}

// ---------------------------------------------------------------------------
// Attachments (OQA1). Design: docs/security/securecore-attachments-design.md.
// File-to-file so attachment bytes never cross the bridge; the native layer
// passes only paths it created inside app-private directories.
// ---------------------------------------------------------------------------

/// Attachment failures. Every one is final for the operation; nothing partial
/// is left at the destination.
#[derive(Debug, uniffi::Error)]
pub enum AttachmentFfiError {
    /// Empty plaintext (refused at send).
    Empty,
    /// Plaintext over the 100 MiB limit.
    TooLarge,
    /// The source changed size while it was being sealed.
    SourceChanged,
    /// Key or hash of the wrong length.
    BadArgument,
    /// Ciphertext length does not match the declared size (includes truncation).
    SizeMismatch,
    /// Not an OQA1 v1 header.
    BadHeader,
    /// A chunk failed authentication.
    AuthFailed,
    /// Padding not all zero.
    BadPadding,
    /// Ciphertext hash does not match the descriptor.
    HashMismatch,
    /// Destination already exists.
    DestinationExists,
    /// Filesystem error.
    Io {
        /// Error kind (no paths).
        detail: String,
    },
}

impl std::fmt::Display for AttachmentFfiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for AttachmentFfiError {}

impl From<securecore_core::attachment::AttachmentError> for AttachmentFfiError {
    fn from(e: securecore_core::attachment::AttachmentError) -> Self {
        use securecore_core::attachment::AttachmentError as E;
        match e {
            E::Empty => Self::Empty,
            E::TooLarge => Self::TooLarge,
            E::SourceChanged => Self::SourceChanged,
            E::BadArgument => Self::BadArgument,
            E::SizeMismatch => Self::SizeMismatch,
            E::BadHeader => Self::BadHeader,
            E::AuthFailed => Self::AuthFailed,
            E::BadPadding => Self::BadPadding,
            E::HashMismatch => Self::HashMismatch,
            E::DestinationExists => Self::DestinationExists,
            E::Io(detail) => Self::Io { detail },
        }
    }
}

/// What the sender needs for the descriptor after sealing.
#[derive(uniffi::Record)]
pub struct SealedAttachment {
    /// Per-file key (32 bytes). Goes only into the MLS message.
    pub file_key: Vec<u8>,
    /// SHA-256 of the ciphertext object (32 bytes).
    pub chash: Vec<u8>,
    /// Plaintext bytes.
    pub plain_size: u64,
    /// Ciphertext bytes (the exact size to reserve at the blob store).
    pub cipher_size: u64,
}

/// Seal the file at `src_path` into a new file at `dst_path` (must not exist)
/// under a fresh random key.
#[uniffi::export]
pub fn attachment_seal_file(
    src_path: String,
    dst_path: String,
) -> Result<SealedAttachment, AttachmentFfiError> {
    let s = securecore_core::attachment::seal_file(
        std::path::Path::new(&src_path),
        std::path::Path::new(&dst_path),
    )?;
    Ok(SealedAttachment {
        file_key: s.file_key.to_vec(),
        chash: s.chash.to_vec(),
        plain_size: s.plain_size,
        cipher_size: s.cipher_size,
    })
}

/// Verify the ciphertext at `src_path` against the descriptor and open it into
/// a new file at `dst_path` (must not exist). The plaintext appears at
/// `dst_path` only after every check passed.
#[uniffi::export]
pub fn attachment_open_file(
    src_path: String,
    dst_path: String,
    file_key: Vec<u8>,
    chash: Vec<u8>,
    plain_size: u64,
) -> Result<(), AttachmentFfiError> {
    let file_key = zeroize::Zeroizing::new(file_key);
    Ok(securecore_core::attachment::open_file(
        std::path::Path::new(&src_path),
        std::path::Path::new(&dst_path),
        &file_key,
        &chash,
        plain_size,
    )?)
}

/// Exact ciphertext size for a plaintext size, or 0 when the size is not
/// allowed (0 bytes or over 100 MiB). Callers must treat 0 as "refuse to
/// send" and never reserve 0 bytes at the blob store.
#[uniffi::export]
pub fn attachment_cipher_size(plain_size: u64) -> u64 {
    securecore_core::attachment::cipher_size(plain_size).unwrap_or(0)
}

/// Remove staging files (`.oqa-staging-*`) left in `dir` by a process that
/// was killed mid-operation; they may hold unverified plaintext. Call at app
/// start, before any transfer uses `dir`. Returns how many were removed.
#[uniffi::export]
pub fn attachment_sweep_staging(dir: String) -> Result<u32, AttachmentFfiError> {
    Ok(securecore_core::attachment::sweep_staging(
        std::path::Path::new(&dir),
    )?)
}
