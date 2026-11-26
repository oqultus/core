//! Group chats (profile 0.3, `docs/security/securecore-groups-design.md`).
//!
//! Policy and glue only. Membership changes are RFC 9420 Add / Remove
//! proposals and Commits made by OpenMLS; what lives here is the application
//! policy RFC 9420 leaves to the application (who may commit what, §3.4 of the
//! design) and the group-size cap. The admin set travels in a private-use
//! GroupContext extension ([`ADMINS_EXTENSION_TYPE`]), so every member reads
//! the same set at every epoch and checks every Commit against it before
//! merging.
//!
//! A *conversation* (1:1, profile 0.2 rules) carries no admin extension; a
//! *group chat* always does. The extension can never be removed, so one kind
//! cannot turn into the other.

use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::{
    Extension, ExtensionType, Extensions, GroupId, KeyPackage, LeafNodeIndex, MlsGroup,
    MlsGroupCreateConfig, OpenMlsProvider, Proposal, ProposalOrRefType, QueuedProposal,
    RequiredCapabilitiesExtension, Sender, StagedCommit, UnknownExtension,
};

use crate::{
    credential_is_self_bound, load_profile_group, mls, profile, validate_peer_key_package,
    DeviceIdentity, Error, RandBytes as _, CIPHERSUITE,
};

// Private-use code points in use (RFC 9420 §17.3). Extension types live at 0xF0A1 and 0xF0B1+, parameter-set
// codes in the 0xF0A2… sequence (one new code per parameter change, never reused); tests use 0xF0B0 and 0xF0C7 as
// deliberately unknown junk types.
//
//   0xF0A1  ADMINS_EXTENSION_TYPE      GroupContext extension: the admin set
//   0xF0A2  PARAMS_0_3_1_CAPABILITY    parameter set 0.3.1 (tagged in rc5; frozen)
//   0xF0A3  PARAMS_0_3_2_CAPABILITY    parameter set 0.3.2 (PCS; frozen: earlier lab builds carry it)
//   0xF0A4  PARAMS_0_3_3_CAPABILITY    parameter set 0.3.3 (0.3.2 + the AI member; frozen from rc6)
//   0xF0B1  AI_MEMBER_EXTENSION_TYPE   GroupContext extension: the AI-member / listening state (crate::ai)
//   0xF0B0, 0xF0C7                     test-only junk

/// GroupContext extension carrying the group's admin device keys (RFC 9420
/// §17.3 private-use range). Not a GREASE value.
pub const ADMINS_EXTENSION_TYPE: u16 = 0xF0A1;

pub use crate::ai::AI_MEMBER_EXTENSION_TYPE;

/// Private-use capability that names the group-chat PARAMETER SET of profile 0.3.1 (50 members, 128 KiB messages,
/// 192 KiB Welcomes, 12 adds per Commit). Never carried as an extension: listed in every leaf's capabilities and in
/// a group chat's `required_capabilities`, so a device on another parameter set (the 16-member/64 KiB rc3/rc4
/// builds) is refused cleanly — its KeyPackage cannot be added, and it cannot join from a Welcome — instead of
/// wedging a group later. A future parameter change gets a new code point.
pub const PARAMS_0_3_1_CAPABILITY: u16 = 0xF0A2;

/// Parameter-set capability of profile 0.3.2 (PCS self-updates, the 1:1 peer-Commit rule and option C' member
/// Update proposals change what a device accepts): devices on 0.3.1 (core rc5, `0xF0A2`) and this set refuse each
/// other cleanly (DIFFERENT_PROFILE) instead of wedging on each other's rotations. Frozen: lab builds from
/// earlier lab builds advertise it, so it is never reused for different rules.
pub const PARAMS_0_3_2_CAPABILITY: u16 = 0xF0A3;

/// Parameter-set capability of profile 0.3.3: 0.3.2 plus the AI-member extension `0xF0B1`, required in group chats
/// and in every leaf. Devices on 0.3.2 and this set refuse each other (DIFFERENT_PROFILE) at KeyPackage and Welcome
/// time. Untagged until the next RC; its hash may be re-pinned until then and is frozen from that tag on.
pub const PARAMS_0_3_3_CAPABILITY: u16 = 0xF0A4;

/// This build's parameter-set capability.
pub const PARAMS_CAPABILITY: u16 = PARAMS_0_3_3_CAPABILITY;

/// A group-chat member's leaf (from a KeyPackage or an UpdatePath) has exactly the profile's shape —
/// the profile capabilities and no leaf extensions — and its KeyPackage no extension but `last_resort`. Otherwise
/// colluding members could park large blobs in the tree, inflate every later Welcome past its bound and stop the
/// group from growing.
///
/// Not exact equality with this build's capabilities, so a later profile that adds a code point does
/// not freeze existing groups (a device keeps its old leaf until it rotates): the profile ciphersuite, basic
/// credentials and versions exactly as this profile offers them, no custom proposal types, the group-chat
/// capabilities present and every advertised extension type a known one, no leaf extensions, and the serialized
/// leaf within [`MAX_LEAF_BYTES`].
fn leaf_has_profile_shape(leaf: &openmls::treesync::LeafNode) -> bool {
    use openmls::prelude::tls_codec::Size as _;
    let ours = profile::capabilities();
    let caps = leaf.capabilities();
    leaf.extensions().iter().next().is_none()
        && caps.versions() == ours.versions()
        && caps.ciphersuites() == ours.ciphersuites()
        && caps.credentials() == ours.credentials()
        && caps.proposals().is_empty()
        && has_group_capabilities(caps.extensions())
        && caps
            .extensions()
            .iter()
            .all(|e| KNOWN_LEAF_EXTENSION_TYPES.contains(e))
        // No duplicates (a leaf padded with repeated known types would still fit the size bound).
        && caps
            .extensions()
            .iter()
            .enumerate()
            .all(|(i, e)| !caps.extensions().iter().take(i).any(|x| x == e))
        && leaf.tls_serialized_len() <= MAX_LEAF_BYTES
}

/// Extension types a group-chat leaf may advertise: the current profile's (each profile names its own parameter-set
/// code here; leaves of earlier profiles only occur in legacy groups, which take no Commit).
const KNOWN_LEAF_EXTENSION_TYPES: &[ExtensionType] = &[
    ExtensionType::LastResort,
    ExtensionType::Unknown(ADMINS_EXTENSION_TYPE),
    ExtensionType::Unknown(PARAMS_CAPABILITY),
    ExtensionType::Unknown(AI_MEMBER_EXTENSION_TYPE),
];

/// The extension types a group-chat leaf may advertise (for the profile descriptor).
pub fn known_leaf_extension_types() -> Vec<u16> {
    KNOWN_LEAF_EXTENSION_TYPES
        .iter()
        .map(|e| u16::from(*e))
        .collect()
}

/// Largest serialized group-chat leaf (1,385 bytes measured on 0x004E: X-Wing encryption key, Ed25519 key,
/// credential, capabilities, lifetime, signature).
pub const MAX_LEAF_BYTES: usize = 2 * 1024;

fn key_package_has_profile_shape(kp: &KeyPackage) -> bool {
    leaf_has_profile_shape(kp.leaf_node())
        && kp
            .extensions()
            .iter()
            .all(|e| e.extension_type() == ExtensionType::LastResort)
}

fn has_group_capabilities(exts: &[ExtensionType]) -> bool {
    exts.contains(&ExtensionType::Unknown(ADMINS_EXTENSION_TYPE))
        && exts.contains(&ExtensionType::Unknown(PARAMS_CAPABILITY))
        && exts.contains(&ExtensionType::Unknown(AI_MEMBER_EXTENSION_TYPE))
}

/// Whether a group context (1:1 or group chat) requires this build's parameter-set capability (`PARAMS_CAPABILITY`).
pub(crate) fn requires_params_capability(
    exts: &Extensions<openmls::prelude::GroupContext>,
) -> bool {
    exts.required_capabilities().is_some_and(|rc| {
        rc.extension_types()
            .contains(&ExtensionType::Unknown(PARAMS_CAPABILITY))
    })
}

/// Whether a group context requires both group-chat capabilities (admins extension + current `PARAMS_CAPABILITY`).
pub(crate) fn requires_group_capabilities(
    exts: &Extensions<openmls::prelude::GroupContext>,
) -> bool {
    exts.required_capabilities()
        .is_some_and(|rc| has_group_capabilities(rc.extension_types()))
}

/// Most members a group chat may have (design §2: 50, with Welcomes up to
/// [`crate::MAX_WELCOME_BYTES`]). Part of the profile: every member enforces it, so it is identical on all devices.
pub const MAX_GROUP_MEMBERS: usize = 50;

/// Most members one Commit may add: each added KeyPackage (~2.7 KB) goes into the Commit, which must stay within
/// [`crate::MAX_MESSAGE_BYTES`] (worst case: twelve adds to a freshly created 38-member group, ~85 KB).
pub const MAX_ADDS_PER_COMMIT: usize = 12;

/// How many epochs ahead of this device a group message may be and still be held for later (design §3.7).
pub const FUTURE_EPOCH_WINDOW: u64 = 4;

/// Fewest members a group chat is created with (the creator plus two). A
/// two-person chat is a conversation.
pub const MIN_GROUP_CHAT_MEMBERS_AT_CREATION: usize = 3;

const KEY_LEN: usize = 32;

/// Encode an admin set: concatenated 32-byte keys, strictly ascending.
pub fn encode_admins(keys: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
    let mut sorted: Vec<&Vec<u8>> = keys.iter().collect();
    sorted.sort();
    sorted.dedup();
    if sorted.is_empty() || sorted.len() > MAX_GROUP_MEMBERS {
        return Err(Error::Refused("admin set size"));
    }
    let mut out = Vec::with_capacity(sorted.len().saturating_mul(KEY_LEN));
    for k in sorted {
        if k.len() != KEY_LEN {
            return Err(Error::Malformed);
        }
        out.extend_from_slice(k);
    }
    Ok(out)
}

/// Decode an admin set, refusing anything that is not the canonical encoding.
pub fn decode_admins(bytes: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let (chunks, rest) = bytes.as_chunks::<KEY_LEN>();
    if !rest.is_empty() || chunks.is_empty() || chunks.len() > MAX_GROUP_MEMBERS {
        return Err(Error::Malformed);
    }
    if chunks
        .iter()
        .zip(chunks.iter().skip(1))
        .any(|(a, b)| a >= b)
    {
        return Err(Error::Malformed);
    }
    Ok(chunks.iter().map(|c| c.to_vec()).collect())
}

/// The admin set of a group context, or `None` for a conversation.
pub(crate) fn admins_in(
    extensions: &Extensions<openmls::prelude::GroupContext>,
) -> Result<Option<Vec<Vec<u8>>>, Error> {
    match extensions.unknown(ADMINS_EXTENSION_TYPE) {
        None => Ok(None),
        Some(UnknownExtension(data)) => decode_admins(data).map(Some),
    }
}

/// Whether a stored group is a group chat (carries the admin extension).
pub(crate) fn is_group_chat(group: &MlsGroup) -> Result<bool, Error> {
    Ok(admins_in(group.extensions())?.is_some())
}

/// `(leaf index, device key)` of every member, credentials checked.
pub(crate) fn roster(group: &MlsGroup) -> Result<Vec<(LeafNodeIndex, Vec<u8>)>, Error> {
    group
        .members()
        .map(|m| {
            if credential_is_self_bound(&m.credential, &m.signature_key) {
                Ok((m.index, m.signature_key))
            } else {
                Err(Error::IdentityMismatch)
            }
        })
        .collect()
}

/// Effective admins: the admin set restricted to current members; if none is
/// left, the member with the lowest leaf index (design §3.3).
pub fn effective_admins(admins: &[Vec<u8>], members: &[(LeafNodeIndex, Vec<u8>)]) -> Vec<Vec<u8>> {
    let present: Vec<Vec<u8>> = members
        .iter()
        .filter(|(_, k)| admins.contains(k))
        .map(|(_, k)| k.clone())
        .collect();
    if !present.is_empty() {
        return present;
    }
    members
        .iter()
        .min_by_key(|(i, _)| i.u32())
        .map(|(_, k)| vec![k.clone()])
        .unwrap_or_default()
}

fn admins_extension(keys: &[Vec<u8>]) -> Result<Extension, Error> {
    Ok(Extension::Unknown(
        ADMINS_EXTENSION_TYPE,
        UnknownExtension(encode_admins(keys)?),
    ))
}

fn group_chat_extensions(
    admins: &[Vec<u8>],
) -> Result<Extensions<openmls::prelude::GroupContext>, Error> {
    Extensions::from_vec(vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[
                ExtensionType::Unknown(ADMINS_EXTENSION_TYPE),
                ExtensionType::Unknown(PARAMS_CAPABILITY),
                // Every member (and everyone added later) can read and enforce the AI-member state, so no member on a
                // build without the AI disclosure can be in a group where the AI can be turned on.
                ExtensionType::Unknown(AI_MEMBER_EXTENSION_TYPE),
            ],
            &[],
            &[],
        )),
        admins_extension(admins)?,
    ])
    .map_err(mls)
}

/// Configuration for group chats this device creates: the profile's create
/// configuration plus the admin extension and the capability requirement.
fn group_chat_config(admins: &[Vec<u8>]) -> Result<MlsGroupCreateConfig, Error> {
    Ok(profile::create_config_builder()
        .with_group_context_extensions(group_chat_extensions(admins)?)
        .build())
}

/// Validate one peer KeyPackage for a group chat: the 0.2 KeyPackage rules
/// plus the admin-extension capability (a 0.2 build cannot join; design §3.1).
fn validate_member_key_package<P: OpenMlsProvider>(
    provider: &P,
    bytes: &[u8],
    device_key: &[u8],
) -> Result<KeyPackage, Error> {
    let kp = validate_peer_key_package(provider, bytes, device_key)?;
    let supports = has_group_capabilities(kp.leaf_node().capabilities().extensions());
    if !supports {
        return Err(Error::Refused("peer build does not support group chats"));
    }
    if !key_package_has_profile_shape(&kp) {
        return Err(Error::Refused("key package outside the profile shape"));
    }
    Ok(kp)
}

fn validate_new_members<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
    peers: &[(Vec<u8>, Vec<u8>)],
    existing: &[Vec<u8>],
) -> Result<Vec<KeyPackage>, Error> {
    let mut seen: Vec<&[u8]> = Vec::with_capacity(peers.len());
    let mut kps = Vec::with_capacity(peers.len());
    for (kp, key) in peers {
        if key.as_slice() == identity.public_key()
            || existing.iter().any(|e| e == key)
            || seen.contains(&key.as_slice())
        {
            return Err(Error::Refused("member already in the group"));
        }
        seen.push(key);
        kps.push(validate_member_key_package(provider, kp, key)?);
    }
    Ok(kps)
}

/// A group chat this device just created (merged locally: there is no other
/// member yet who could commit concurrently).
#[derive(Debug, Clone)]
pub struct CreatedGroupChat {
    /// The new group's id (32 random bytes).
    pub group_id: Vec<u8>,
    /// The epoch after the creating Commit (1).
    pub epoch: u64,
    /// The Welcome for every invited member.
    pub welcome: Vec<u8>,
    /// Every member's device key, the creator's first.
    pub members: Vec<Vec<u8>>,
}

/// Create a group chat with this device as its only admin and every peer
/// (`(KeyPackage, expected device key)`) invited in one Commit.
pub fn create_group_chat<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
    peers: &[(Vec<u8>, Vec<u8>)],
) -> Result<CreatedGroupChat, Error> {
    let total = peers.len().saturating_add(1);
    if !(MIN_GROUP_CHAT_MEMBERS_AT_CREATION..=MAX_GROUP_MEMBERS).contains(&total) {
        return Err(Error::Refused("group chat size"));
    }
    let kps = validate_new_members(provider, identity, peers, &[])?;
    let own = identity.public_key().to_vec();
    let group_id = GroupId::from_slice(&provider.rand_bytes::<32>()?);
    let mut group = MlsGroup::new_with_group_id(
        provider,
        &identity.signer,
        &group_chat_config(core::slice::from_ref(&own))?,
        group_id,
        identity.credential_with_key(),
    )
    .map_err(mls)?;
    let (_commit, welcome, _info) = group
        .add_members(provider, &identity.signer, &kps)
        .map_err(mls)?;
    let welcome = welcome.tls_serialize_detached().map_err(mls)?;
    if welcome.len() > crate::MAX_WELCOME_BYTES {
        return Err(Error::TooLarge);
    }
    group.merge_pending_commit(provider).map_err(mls)?;
    Ok(CreatedGroupChat {
        group_id: group.group_id().as_slice().to_vec(),
        epoch: group.epoch().as_u64(),
        welcome,
        members: roster(&group)?.into_iter().map(|(_, k)| k).collect(),
    })
}

/// A Commit this device made and has NOT merged: it waits for the relay's
/// epoch gate ([`confirm_commit`] / [`discard_commit`]).
#[derive(Debug, Clone)]
pub struct OwnCommit {
    /// The group.
    pub group_id: Vec<u8>,
    /// The epoch the Commit is for (the group's current epoch).
    pub epoch: u64,
    /// The Commit (a `PrivateMessage`), for every current member but this one.
    pub commit: Vec<u8>,
    /// The Welcome for the added members, if any were added.
    pub welcome: Option<Vec<u8>>,
    /// Device keys of the members after the Commit.
    pub members_after: Vec<Vec<u8>>,
    /// Device keys added by the Commit.
    pub added: Vec<Vec<u8>>,
    /// Device keys removed by the Commit.
    pub removed: Vec<Vec<u8>>,
}

fn require_group_chat(group: &MlsGroup) -> Result<Vec<Vec<u8>>, Error> {
    admins_in(group.extensions())?.ok_or(Error::Refused("not a group chat"))
}

fn require_effective_admin(group: &MlsGroup, identity: &DeviceIdentity) -> Result<(), Error> {
    let admins = require_group_chat(group)?;
    let members = roster(group)?;
    if effective_admins(&admins, &members)
        .iter()
        .any(|a| a.as_slice() == identity.public_key())
    {
        Ok(())
    } else {
        Err(Error::Refused("only an admin may change the members"))
    }
}

fn own_commit(
    group: &MlsGroup,
    commit: Vec<u8>,
    welcome: Option<Vec<u8>>,
) -> Result<OwnCommit, Error> {
    // Never hand the relay something every member would refuse as too large.
    if commit.len() > crate::MAX_MESSAGE_BYTES
        || welcome
            .as_ref()
            .is_some_and(|w| w.len() > crate::MAX_WELCOME_BYTES)
    {
        return Err(Error::TooLarge);
    }
    let staged = group
        .pending_commit()
        .ok_or(Error::Mls("no pending commit".into()))?;
    let own_leaf = group.own_leaf_index();
    let change = check_any_commit(group, staged, own_leaf)?;
    Ok(OwnCommit {
        group_id: group.group_id().as_slice().to_vec(),
        epoch: group.epoch().as_u64(),
        commit,
        welcome,
        members_after: change.members_after,
        added: change.added,
        removed: change.removed,
    })
}

/// Add members to a group chat (this device must be an effective admin).
pub fn add_members<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
    group_id: &[u8],
    peers: &[(Vec<u8>, Vec<u8>)],
) -> Result<OwnCommit, Error> {
    let mut group = load_profile_group(provider, &GroupId::from_slice(group_id))?;
    require_effective_admin(&group, identity)?;
    if peers.is_empty() {
        return Err(Error::Refused("nothing to add"));
    }
    let existing: Vec<Vec<u8>> = roster(&group)?.into_iter().map(|(_, k)| k).collect();
    if existing.len().saturating_add(peers.len()) > MAX_GROUP_MEMBERS {
        return Err(Error::Refused("group chat size"));
    }
    if peers.len() > MAX_ADDS_PER_COMMIT {
        return Err(Error::Refused("too many members added in one change"));
    }
    let kps = validate_new_members(provider, identity, peers, &existing)?;
    let (commit, welcome, _info) = group
        .add_members(provider, &identity.signer, &kps)
        .map_err(mls)?;
    let commit = commit.tls_serialize_detached().map_err(mls)?;
    let welcome = welcome.tls_serialize_detached().map_err(mls)?;
    own_commit(&group, commit, Some(welcome))
}

/// Remove members from a group chat (this device must be an effective admin;
/// it cannot remove itself — that is [`leave`]).
pub fn remove_members<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
    group_id: &[u8],
    device_keys: &[Vec<u8>],
) -> Result<OwnCommit, Error> {
    let mut group = load_profile_group(provider, &GroupId::from_slice(group_id))?;
    require_effective_admin(&group, identity)?;
    if device_keys.is_empty() {
        return Err(Error::Refused("nothing to remove"));
    }
    let members = roster(&group)?;
    let mut leaves = Vec::with_capacity(device_keys.len());
    for key in device_keys {
        if key.as_slice() == identity.public_key() {
            return Err(Error::Refused("an admin leaves; it does not remove itself"));
        }
        let leaf = members
            .iter()
            .find(|(_, k)| k == key)
            .map(|(i, _)| *i)
            .ok_or(Error::Refused("not a member"))?;
        if !leaves.contains(&leaf) {
            leaves.push(leaf);
        }
    }
    let (commit, welcome, _info) = group
        .remove_members(provider, &identity.signer, &leaves)
        .map_err(mls)?;
    if welcome.is_some() {
        return Err(Error::Mls("unexpected welcome on removal".into()));
    }
    let commit = commit.tls_serialize_detached().map_err(mls)?;
    own_commit(&group, commit, None)
}

/// Commit the pending leave proposals of a group chat (any member may; design
/// R-C4). Refused when there is nothing to commit.
pub fn commit_leaves<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
    group_id: &[u8],
) -> Result<OwnCommit, Error> {
    let mut group = load_profile_group(provider, &GroupId::from_slice(group_id))?;
    require_group_chat(&group)?;
    if group.pending_proposals().next().is_none() {
        return Err(Error::Refused("no pending proposal"));
    }
    let (commit, welcome, _info) = group
        .commit_to_pending_proposals(provider, &identity.signer)
        .map_err(mls)?;
    if welcome.is_some() {
        return Err(Error::Mls("unexpected welcome on leave".into()));
    }
    let commit = commit.tls_serialize_detached().map_err(mls)?;
    own_commit(&group, commit, None)
}

/// Rotate this device's keys with a path-only Commit (post-compromise
/// security): in a group chat (any member, subject to
/// the relay's Commit rule) and, from profile 0.3, in a 1:1 conversation,
/// where it is the only Commit a peer accepts (`check_direct_commit`).
pub fn self_update<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
    group_id: &[u8],
) -> Result<OwnCommit, Error> {
    let mut group = load_profile_group(provider, &GroupId::from_slice(group_id))?;
    let bundle = group
        .self_update(
            provider,
            &identity.signer,
            openmls::prelude::LeafNodeParameters::default(),
        )
        .map_err(mls)?;
    let commit = bundle.into_commit().tls_serialize_detached().map_err(mls)?;
    own_commit(&group, commit, None)
}

/// Leave a group chat: an RFC 9420 Remove proposal for this device's own leaf,
/// sent to the group; another member's Commit covers it. Returns the proposal.
pub fn leave<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
    group_id: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut group = load_profile_group(provider, &GroupId::from_slice(group_id))?;
    require_group_chat(&group)?;
    let out = group.leave_group(provider, &identity.signer).map_err(mls)?;
    out.tls_serialize_detached().map_err(mls)
}

/// Change the group's AI-member state (this device must be an effective admin): a GroupContextExtensions Commit that
/// carries every current extension unchanged (a GCE proposal replaces the whole list) plus the new AI state. Every
/// receiver applies the same transition rules (`crate::ai::check_transition`).
pub fn set_ai_member<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
    group_id: &[u8],
    state: &crate::ai::AiMemberState,
) -> Result<OwnCommit, Error> {
    let mut group = load_profile_group(provider, &GroupId::from_slice(group_id))?;
    require_effective_admin(&group, identity)?;
    let before = crate::ai::ai_in(group.extensions())?;
    crate::ai::check_transition(before.as_ref(), Some(state))?;
    let mut exts: Vec<Extension> = group
        .extensions()
        .iter()
        .filter(|e| e.extension_type() != ExtensionType::Unknown(AI_MEMBER_EXTENSION_TYPE))
        .cloned()
        .collect();
    exts.push(Extension::Unknown(
        AI_MEMBER_EXTENSION_TYPE,
        UnknownExtension(state.encode()?),
    ));
    let exts = Extensions::from_vec(exts).map_err(mls)?;
    let (commit, welcome, _info) = group
        .update_group_context_extensions(provider, exts, &identity.signer)
        .map_err(mls)?;
    if welcome.is_some() {
        return Err(Error::Mls("unexpected welcome on an AI change".into()));
    }
    let commit = commit.tls_serialize_detached().map_err(mls)?;
    own_commit(&group, commit, None)
}

/// The group's current AI-member state (`None` = never configured, i.e. off).
pub fn ai_member<P: OpenMlsProvider>(
    provider: &P,
    group_id: &[u8],
) -> Result<Option<crate::ai::AiMemberState>, Error> {
    let group = load_profile_group(provider, &GroupId::from_slice(group_id))?;
    require_group_chat(&group)?;
    crate::ai::ai_in(group.extensions())
}

/// What a merged Commit changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupChange {
    /// The group.
    pub group_id: Vec<u8>,
    /// The epoch after the Commit.
    pub epoch: u64,
    /// The committer's device key.
    pub committer: Vec<u8>,
    /// Device keys added.
    pub added: Vec<Vec<u8>>,
    /// Device keys removed (this device's own key if it was removed).
    pub removed: Vec<Vec<u8>>,
    /// Device keys of the members after the Commit.
    pub members_after: Vec<Vec<u8>>,
    /// Admin set after the Commit.
    pub admins_after: Vec<Vec<u8>>,
    /// Device keys whose leaf the Commit replaced: the committer when it carried an UpdatePath, and every
    /// member whose Update proposal it committed. A device seeing its own key here has rotated its leaf.
    pub rotated: Vec<Vec<u8>>,
    /// The AI-member state after the Commit (`None` = never configured: off).
    pub ai: Option<crate::ai::AiMemberState>,
    /// The Commit changed the AI-member state (the app shows a visible notice to every member).
    pub ai_changed: bool,
    /// Silent listening is in force after the Commit ([`crate::ai::listening_active`]).
    pub ai_listening: bool,
}

/// Merge this device's own pending Commit after the relay accepted it.
pub fn confirm_commit<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
    group_id: &[u8],
) -> Result<GroupChange, Error> {
    let mut group = load_profile_group(provider, &GroupId::from_slice(group_id))?;
    let staged = group
        .pending_commit()
        .ok_or(Error::Refused("no pending commit"))?;
    let change = check_any_commit(&group, staged, group.own_leaf_index())?;
    group.merge_pending_commit(provider).map_err(mls)?;
    Ok(GroupChange {
        group_id: group_id.to_vec(),
        epoch: group.epoch().as_u64(),
        committer: identity.public_key().to_vec(),
        added: change.added,
        removed: change.removed,
        members_after: change.members_after,
        admins_after: change.admins_after,
        rotated: change.rotated,
        ai: change.ai,
        ai_changed: change.ai_changed,
        ai_listening: change.ai_listening,
    })
}

/// Drop this device's own pending Commit after the relay refused it (another
/// Commit won the epoch). A no-op when none is pending.
pub fn discard_commit<P: OpenMlsProvider>(provider: &P, group_id: &[u8]) -> Result<(), Error> {
    let mut group = load_profile_group(provider, &GroupId::from_slice(group_id))?;
    if group.pending_commit().is_some() {
        group
            .clear_pending_commit(provider.storage())
            .map_err(mls)?;
    }
    Ok(())
}

/// The outcome of checking a Commit against the policy (before merging).
pub(crate) struct CheckedCommit {
    pub(crate) rotated: Vec<Vec<u8>>,
    pub(crate) added: Vec<Vec<u8>>,
    pub(crate) removed: Vec<Vec<u8>>,
    pub(crate) members_after: Vec<Vec<u8>>,
    pub(crate) admins_after: Vec<Vec<u8>>,
    pub(crate) ai: Option<crate::ai::AiMemberState>,
    pub(crate) ai_changed: bool,
    pub(crate) ai_listening: bool,
}

fn sender_leaf(sender: &Sender) -> Option<LeafNodeIndex> {
    match sender {
        Sender::Member(l) => Some(*l),
        _ => None,
    }
}

/// The Commit policy for whichever kind of conversation `group` is.
pub(crate) fn check_any_commit(
    group: &MlsGroup,
    staged: &StagedCommit,
    committer: LeafNodeIndex,
) -> Result<CheckedCommit, Error> {
    if is_group_chat(group)? {
        check_commit(group, staged, committer)
    } else {
        check_direct_commit(group, staged, committer)
    }
}

/// Profile 0.3, 1:1 conversations: the only Commit accepted is a
/// path-only self-update — no proposals of any kind, an UpdatePath present,
/// and the new leaf carrying the committer's own signature key under a
/// self-bound credential (the same identity rule as GRP-R-1). Nobody is added
/// or removed, so the membership is unchanged.
pub(crate) fn check_direct_commit(
    group: &MlsGroup,
    staged: &StagedCommit,
    committer: LeafNodeIndex,
) -> Result<CheckedCommit, Error> {
    if is_group_chat(group)? {
        return Err(Error::Refused("not a 1:1 conversation"));
    }
    // A conversation made under an earlier profile (e.g. 0.3.1 by core rc5): its other device may run that profile,
    // which refuses every peer Commit, so no rotation is taken in it.
    if !requires_params_capability(group.extensions()) {
        return Err(Error::Refused(crate::DIFFERENT_PROFILE));
    }
    let members = roster(group)?;
    let committer_key = members
        .iter()
        .find(|(i, _)| *i == committer)
        .map(|(_, k)| k.clone())
        .ok_or(Error::Refused("committer is not a member"))?;
    if staged.queued_proposals().next().is_some() {
        return Err(Error::Refused(
            "1:1: only a path-only self-update is accepted",
        ));
    }
    let leaf = staged
        .update_path_leaf_node()
        .ok_or(Error::Refused("1:1: a self-update needs an update path"))?;
    if leaf.signature_key().as_slice() != committer_key.as_slice()
        || !credential_is_self_bound(leaf.credential(), leaf.signature_key().as_slice())
    {
        return Err(Error::IdentityMismatch);
    }
    // The rotated leaf keeps the profile's leaf shape (capabilities, no leaf extensions, size), as group chats require
    //.
    if !leaf_has_profile_shape(leaf) {
        return Err(Error::Refused("1:1: the new leaf is outside the profile"));
    }
    Ok(CheckedCommit {
        rotated: vec![committer_key],
        added: Vec::new(),
        removed: Vec::new(),
        members_after: members.into_iter().map(|(_, k)| k).collect(),
        admins_after: Vec::new(),
        ai: None,
        ai_changed: false,
        ai_listening: false,
    })
}

/// Design §3.4: the Commit policy, checked on the group's CURRENT state (its
/// admins and members) before anything is merged. `committer` is the leaf of
/// the Commit's sender.
pub(crate) fn check_commit(
    group: &MlsGroup,
    staged: &StagedCommit,
    committer: LeafNodeIndex,
) -> Result<CheckedCommit, Error> {
    let admins = require_group_chat(group)?;
    let members = roster(group)?;
    let committer_key = members
        .iter()
        .find(|(i, _)| *i == committer)
        .map(|(_, k)| k.clone())
        .ok_or(Error::Refused("committer is not a member"))?;
    let is_admin = effective_admins(&admins, &members).contains(&committer_key);

    let mut added: Vec<Vec<u8>> = Vec::new();
    let mut rotated: Vec<Vec<u8>> = Vec::new();
    let mut removed_leaves: Vec<LeafNodeIndex> = Vec::new();
    let mut admins_after = admins.clone();
    let mut gce_seen = false;
    let ai_before = crate::ai::ai_in(group.extensions())?;

    for queued in staged.queued_proposals() {
        let proposer = sender_leaf(queued.sender()).ok_or(Error::Refused("non-member proposal"))?;
        let by_reference = queued.proposal_or_ref_type() == ProposalOrRefType::Reference;
        // Only the committer's own proposals are inline; a by-reference
        // proposal from someone else is accepted only as a leave (R-C5).
        if !by_reference && proposer != committer {
            return Err(Error::Refused("inline proposal from a non-committer"));
        }
        match queued.proposal() {
            Proposal::Add(add) => {
                if !is_admin || proposer != committer {
                    return Err(Error::Refused("only an admin may add members"));
                }
                let leaf = add.key_package().leaf_node();
                if !key_package_has_profile_shape(add.key_package()) {
                    return Err(Error::Refused(
                        "added key package outside the profile shape",
                    ));
                }
                let key = leaf.signature_key().as_slice().to_vec();
                if add.key_package().ciphersuite() != CIPHERSUITE
                    || !credential_is_self_bound(leaf.credential(), &key)
                {
                    return Err(Error::IdentityMismatch);
                }
                // The 0.2 KeyPackage lifetime-range rule applies to members others add too.
                let life = add.key_package().life_time();
                if life.not_after() < life.not_before()
                    || life.not_after().saturating_sub(life.not_before())
                        > profile::MAX_KEY_PACKAGE_LIFETIME_RANGE_SECONDS
                {
                    return Err(Error::InvalidKeyPackage);
                }
                if !has_group_capabilities(leaf.capabilities().extensions()) {
                    return Err(Error::Refused("added member does not support group chats"));
                }
                if members.iter().any(|(_, k)| *k == key) || added.contains(&key) {
                    return Err(Error::Refused("member added twice"));
                }
                added.push(key);
            }
            // A member's Update proposal for its own leaf, committed by reference by an effective
            // admin (the relay accepts admins' Commits only, outside the 48 h fallback, which is path-only). The
            // new leaf keeps the proposer's identity (GRP-R-1 rule).
            Proposal::Update(up) => {
                if !by_reference {
                    return Err(Error::Refused("an update must be committed by reference"));
                }
                if !is_admin {
                    return Err(Error::Refused("only an admin may commit member updates"));
                }
                let proposer_key = members
                    .iter()
                    .find(|(i, _)| *i == proposer)
                    .map(|(_, k)| k.clone())
                    .ok_or(Error::Refused("update from a non-member"))?;
                check_update_leaf(up.leaf_node(), &proposer_key)?;
                if !rotated.contains(&proposer_key) {
                    rotated.push(proposer_key);
                }
            }
            Proposal::Remove(rm) => {
                let target = rm.removed();
                let is_leave = by_reference && proposer == target;
                if !(is_leave || (is_admin && proposer == committer)) {
                    return Err(Error::Refused("only an admin may remove members"));
                }
                if !removed_leaves.contains(&target) {
                    removed_leaves.push(target);
                }
            }
            Proposal::GroupContextExtensions(gce) => {
                if !is_admin || proposer != committer || gce_seen {
                    return Err(Error::Refused("only an admin may change the admins"));
                }
                gce_seen = true;
                admins_after = admins_in(gce.extensions())?
                    .ok_or(Error::Refused("the admin extension cannot be removed"))?;
                // The AI-member state changes only here (an admin's GroupContextExtensions Commit), under the
                // transition rules every receiver applies.
                crate::ai::check_transition(
                    ai_before.as_ref(),
                    crate::ai::ai_in(gce.extensions())?.as_ref(),
                )?;
            }
            _ => return Err(Error::Refused("proposal type outside the profile")),
        }
    }

    // GRP-R-1: the Commit's UpdatePath replaces the committer's leaf. OpenMLS checks only its capabilities
    // and lifetime, so a member could swap in another identity (or a credential that is not self-bound and
    // poisons the roster for good). Profile 0.3 has no key rotation of the identity: the new leaf must carry
    // the committer's own signature key under a self-bound credential.
    if let Some(leaf) = staged.update_path_leaf_node() {
        check_update_leaf(leaf, &committer_key)?;
        if !rotated.contains(&committer_key) {
            rotated.push(committer_key.clone());
        }
        if !leaf_has_profile_shape(leaf) {
            return Err(Error::Refused("updated leaf outside the profile shape"));
        }
    }
    let removed: Vec<Vec<u8>> = removed_leaves
        .iter()
        .map(|leaf| {
            members
                .iter()
                .find(|(i, _)| i == leaf)
                .map(|(_, k)| k.clone())
                .ok_or(Error::Refused("removed leaf is not a member"))
        })
        .collect::<Result<_, _>>()?;
    let mut members_after: Vec<Vec<u8>> = members
        .iter()
        .filter(|(i, _)| !removed_leaves.contains(i))
        .map(|(_, k)| k.clone())
        .collect();
    members_after.extend(added.iter().cloned());
    if members_after.len() > MAX_GROUP_MEMBERS {
        return Err(Error::Refused("group chat size"));
    }
    // Every member enforces the per-Commit add limit on receive too (a Commit from a build without it, or a
    // malicious admin, must be refused by everyone the same way).
    if added.len() > MAX_ADDS_PER_COMMIT {
        return Err(Error::Refused("too many members added in one change"));
    }
    // The staged context must still carry a valid admin set (a GCE without
    // our extension, or an inconsistent one, is refused).
    let staged_admins = admins_in(staged.group_context().extensions())?
        .ok_or(Error::Refused("the admin extension cannot be removed"))?;
    if staged_admins != admins_after {
        return Err(Error::Refused("admin set mismatch"));
    }
    // A group created by a build on an earlier profile (its context lacks the current PARAMS_CAPABILITY) takes no Commit
    // from this build at all; say so instead of reporting a dropped requirement. Such lab groups are re-created.
    if !requires_group_capabilities(group.extensions()) {
        // Same typed refusal as at invite/join time ; such lab groups are re-created.
        return Err(Error::Refused(crate::DIFFERENT_PROFILE));
    }
    // A GroupContextExtensions change cannot drop the group-chat capability requirements (current profile).
    if !requires_group_capabilities(staged.group_context().extensions()) {
        return Err(Error::Refused(
            "the group-chat capability requirement cannot be removed",
        ));
    }
    if gce_seen && !admins_after.iter().all(|a| members_after.contains(a)) {
        return Err(Error::Refused("admins must be members"));
    }
    // The AI state in force after the Commit: it may only differ from the current one through a GCE (checked above).
    // A change that names a listening sender must name a member; a sender that leaves only suspends listening
    //(refusing would wedge the group and keep the sender from leaving).
    let ai_after = crate::ai::ai_in(staged.group_context().extensions())?;
    let ai_changed = ai_after != ai_before;
    if !gce_seen && ai_changed {
        return Err(Error::Refused(
            "the AI state changes only by an admin's change",
        ));
    }
    crate::ai::check_named_sender(ai_before.as_ref(), ai_after.as_ref(), &members_after)?;
    // A suspended listening sender coming back (re-added under the same key) would resume listening under the old
    // listen_version; it may only be re-added once listening was turned off or another sender named.
    if let Some(crate::ai::AiMemberState {
        listen: true,
        listen_sender: Some(sender),
        ..
    }) = ai_after.as_ref()
    {
        if added.contains(sender)
            && !crate::ai::may_re_add_listening_sender(ai_before.as_ref(), ai_after.as_ref())
        {
            return Err(Error::Refused(
                "re-adding the listening sender needs listening off or a new sender first",
            ));
        }
    }
    let ai_listening = crate::ai::listening_active(ai_after.as_ref(), &members_after);
    Ok(CheckedCommit {
        rotated,
        added,
        removed,
        members_after,
        admins_after,
        ai: ai_after,
        ai_changed,
        ai_listening,
    })
}

/// The GRP-R-1 identity rule for a replacement leaf (UpdatePath or Update proposal): it keeps the member's own
/// signature key under a self-bound credential.
fn check_update_leaf(leaf: &openmls::prelude::LeafNode, member_key: &[u8]) -> Result<(), Error> {
    if leaf.signature_key().as_slice() != member_key
        || !credential_is_self_bound(leaf.credential(), leaf.signature_key().as_slice())
    {
        return Err(Error::IdentityMismatch);
    }
    Ok(())
}

/// What a standalone proposal accepted in a group chat asks for.
pub(crate) enum StandaloneProposal {
    /// A member's Remove of its own leaf.
    Leave(Vec<u8>),
    /// A member's Update of its own leaf: `(member, proposal reference)`.
    Update(Vec<u8>, Vec<u8>),
}

/// Design §3.5: the standalone proposals accepted in a group chat are a member's Remove of its own leaf (a
/// leave) and a member's Update of its own leaf keeping its identity (PCS, option C').
pub(crate) fn check_standalone_proposal(
    group: &MlsGroup,
    queued: &QueuedProposal,
) -> Result<StandaloneProposal, Error> {
    require_group_chat(group)?;
    let proposer = sender_leaf(queued.sender()).ok_or(Error::Refused("non-member proposal"))?;
    let proposer_key = roster(group)?
        .into_iter()
        .find(|(i, _)| *i == proposer)
        .map(|(_, k)| k)
        .ok_or(Error::Refused("unknown proposer"))?;
    match queued.proposal() {
        Proposal::Remove(rm) if rm.removed() == proposer => {
            Ok(StandaloneProposal::Leave(proposer_key))
        }
        Proposal::Update(up) => {
            // A group chat made under an earlier profile takes no Commit here, so its Update proposals are refused too
            // (they would otherwise block sending until expiry).
            if !requires_group_capabilities(group.extensions()) {
                return Err(Error::Refused(crate::DIFFERENT_PROFILE));
            }
            check_update_leaf(up.leaf_node(), &proposer_key)?;
            Ok(StandaloneProposal::Update(
                proposer_key,
                queued.proposal_reference_ref().as_slice().to_vec(),
            ))
        }
        _ => Err(Error::Refused("standalone proposal")),
    }
}

/// This device's own Update proposal, to send with `gsend` kind `gu`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnProposal {
    /// The group.
    pub group_id: Vec<u8>,
    /// The epoch it is for.
    pub epoch: u64,
    /// The proposal (a `PrivateMessage`).
    pub proposal: Vec<u8>,
    /// Its proposal reference (to discard it on expiry or refusal).
    pub proposal_ref: Vec<u8>,
}

/// Propose an Update of this device's own leaf in a group chat (members that are not admins). The
/// proposal is also stored as pending here, so this device cannot send until a Commit covers it or it is discarded.
pub fn propose_update<P: OpenMlsProvider>(
    provider: &P,
    identity: &DeviceIdentity,
    group_id: &[u8],
) -> Result<OwnProposal, Error> {
    let mut group = load_profile_group(provider, &GroupId::from_slice(group_id))?;
    require_group_chat(&group)?;
    let (msg, proposal_ref) = group
        .propose_self_update(
            provider,
            &identity.signer,
            openmls::prelude::LeafNodeParameters::default(),
        )
        .map_err(mls)?;
    Ok(OwnProposal {
        group_id: group_id.to_vec(),
        epoch: group.epoch().as_u64(),
        proposal: msg.tls_serialize_detached().map_err(mls)?,
        proposal_ref: proposal_ref.as_slice().to_vec(),
    })
}

fn find_pending(group: &MlsGroup, proposal_ref: &[u8]) -> Option<QueuedProposal> {
    group
        .pending_proposals()
        .find(|q| q.proposal_reference_ref().as_slice() == proposal_ref)
        .cloned()
}

/// A pending proposal by reference, without removing it (to keep a copy of this device's own Update proposal).
pub fn peek_pending_proposal<P: OpenMlsProvider>(
    provider: &P,
    group_id: &[u8],
    proposal_ref: &[u8],
) -> Result<Option<QueuedProposal>, Error> {
    let group = load_profile_group(provider, &GroupId::from_slice(group_id))?;
    Ok(find_pending(&group, proposal_ref))
}

/// Take a pending proposal out of the proposal store (expiry, refusal, or before an own Commit that must not cover
/// it) and return it. The caller parks it: a Commit that references it may still arrive (an admin that committed in
/// time but whose Commit reached this device late), and [`restore_proposals`] puts it back for that Commit.
/// `None` when it is not pending (any merged Commit already cleared the store).
pub fn take_pending_proposal<P: OpenMlsProvider>(
    provider: &P,
    group_id: &[u8],
    proposal_ref: &[u8],
) -> Result<Option<QueuedProposal>, Error> {
    let mut group = load_profile_group(provider, &GroupId::from_slice(group_id))?;
    let Some(q) = find_pending(&group, proposal_ref) else {
        return Ok(None);
    };
    group
        .remove_pending_proposal(provider.storage(), q.proposal_reference_ref())
        .map_err(mls)?;
    Ok(Some(q))
}

/// Put parked proposals back into the proposal store. They were validated when they arrived (or are this device's
/// own) and belong to the current epoch: the caller drops parked proposals on every merged Commit.
pub fn restore_proposals<P: OpenMlsProvider>(
    provider: &P,
    group_id: &[u8],
    proposals: Vec<QueuedProposal>,
) -> Result<(), Error> {
    let mut group = load_profile_group(provider, &GroupId::from_slice(group_id))?;
    // Storage-provider errors are `Storage` (transient: the delivery is Held), never `Mls`.
    for q in proposals {
        if find_pending(&group, q.proposal_reference_ref().as_slice()).is_none() {
            group
                .store_pending_proposal(provider.storage(), q)
                .map_err(crate::storage_err)?;
        }
    }
    Ok(())
}

/// Delete the leaf encryption keys of these own Update proposals unconditionally: for proposals of an earlier
/// membership, once a Welcome replaced the group (no current leaf of theirs can exist).
pub fn forget_update_keys<P: OpenMlsProvider>(
    provider: &P,
    own: &[QueuedProposal],
) -> Result<(), Error> {
    for q in own {
        if let Proposal::Update(up) = q.proposal() {
            openmls_traits::storage::StorageProvider::delete_encryption_key_pair(
                provider.storage(),
                up.leaf_node().encryption_key(),
            )
            .map_err(crate::storage_err)?;
        }
    }
    Ok(())
}

/// Delete the leaf encryption keys of this device's own Update proposals that no Commit applied (their epoch is
/// over). OpenMLS deletes only the key of the leaf a Commit installed. The key of the
/// leaf now in the tree is kept.
pub fn forget_own_update_keys<P: OpenMlsProvider>(
    provider: &P,
    group_id: &[u8],
    own: &[QueuedProposal],
) -> Result<(), Error> {
    let group = load_profile_group(provider, &GroupId::from_slice(group_id))?;
    let current = group.own_leaf_node().map(|l| l.encryption_key().clone());
    for q in own {
        if let Proposal::Update(up) = q.proposal() {
            let key = up.leaf_node().encryption_key();
            if current.as_ref() != Some(key) {
                openmls_traits::storage::StorageProvider::delete_encryption_key_pair(
                    provider.storage(),
                    key,
                )
                .map_err(crate::storage_err)?;
            }
        }
    }
    Ok(())
}

/// Public view of a stored group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupInfo {
    /// True for a group chat, false for a 1:1 conversation.
    pub group_chat: bool,
    /// Current epoch.
    pub epoch: u64,
    /// Member device keys in leaf order.
    pub members: Vec<Vec<u8>>,
    /// Admin set as stored (group chats; empty for conversations).
    pub admins: Vec<Vec<u8>>,
    /// Effective admins (design §3.3; empty for conversations).
    pub effective_admins: Vec<Vec<u8>>,
    /// Whether this device is still a member (false after its removal).
    pub active: bool,
    /// Whether an own Commit is waiting for the relay.
    pub commit_pending: bool,
    /// A group chat created by a build on an earlier profile (its context does not require the current
    /// `PARAMS_CAPABILITY`, e.g. `0xF0A2` of core rc5): this build
    /// takes no Commit in it. Always false for 1:1 conversations.
    pub legacy: bool,
    /// The group requires this build's parameter-set capability (`PARAMS_CAPABILITY`): it was made under the current
    /// profile. A 1:1 conversation made under an earlier profile (e.g. 0.3.1 by core rc5) is false: its peer may run
    /// that profile, which refuses every peer Commit, so this build never rotates in it.
    pub current_profile: bool,
    /// Members whose leave request (self-Remove proposal, §3.9) is stored and not yet committed (a
    /// repair must neither choose them as repairer nor re-invite them).
    pub leaving: Vec<Vec<u8>>,
}

/// Describe a stored group.
pub fn group_info<P: OpenMlsProvider>(provider: &P, group_id: &[u8]) -> Result<GroupInfo, Error> {
    let group = load_profile_group(provider, &GroupId::from_slice(group_id))?;
    let members = roster(&group)?;
    let admins = admins_in(group.extensions())?;
    let legacy = admins.is_some() && !requires_group_capabilities(group.extensions());
    let current_profile = requires_params_capability(group.extensions());
    let mut leaving = Vec::new();
    for p in group.pending_proposals() {
        if let Proposal::Remove(rm) = p.proposal() {
            if let Some((_, k)) = members.iter().find(|(i, _)| *i == rm.removed()) {
                if !leaving.contains(k) {
                    leaving.push(k.clone());
                }
            }
        }
    }
    Ok(GroupInfo {
        group_chat: admins.is_some(),
        epoch: group.epoch().as_u64(),
        effective_admins: admins
            .as_ref()
            .map(|a| effective_admins(a, &members))
            .unwrap_or_default(),
        admins: admins.unwrap_or_default(),
        members: members.into_iter().map(|(_, k)| k).collect(),
        active: group.is_active(),
        commit_pending: group.pending_commit().is_some(),
        legacy,
        current_profile,
        leaving,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_encoding_is_canonical() {
        let a = vec![1u8; 32];
        let b = vec![2u8; 32];
        let enc = encode_admins(&[b.clone(), a.clone(), b.clone()]).unwrap();
        assert_eq!(decode_admins(&enc).unwrap(), vec![a.clone(), b.clone()]);
        let mut unsorted = b.clone();
        unsorted.extend_from_slice(&a);
        assert_eq!(decode_admins(&unsorted), Err(Error::Malformed));
        let mut dup = a.clone();
        dup.extend_from_slice(&a);
        assert_eq!(decode_admins(&dup), Err(Error::Malformed));
        assert_eq!(decode_admins(&a[..31]), Err(Error::Malformed));
        assert_eq!(decode_admins(&[]), Err(Error::Malformed));
        assert!(decode_admins(&vec![0u8; 32 * 17]).is_err());
    }

    #[test]
    fn effective_admin_falls_back_to_lowest_leaf() {
        let m = vec![
            (LeafNodeIndex::new(3), vec![3u8; 32]),
            (LeafNodeIndex::new(1), vec![1u8; 32]),
        ];
        assert_eq!(effective_admins(&[vec![9u8; 32]], &m), vec![vec![1u8; 32]]);
        assert_eq!(effective_admins(&[vec![3u8; 32]], &m), vec![vec![3u8; 32]]);
    }
}
