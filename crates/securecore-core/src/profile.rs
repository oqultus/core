//! The oQulta MLS profile.
//!
//! Every value here is a configuration of OpenMLS, not new cryptography.

use openmls::prelude::{
    Capabilities, Ciphersuite, CredentialType, ExtensionType, Lifetime, MlsGroupCreateConfig,
    MlsGroupCreateConfigBuilder, MlsGroupJoinConfig, SenderRatchetConfiguration,
    PURE_CIPHERTEXT_WIRE_FORMAT_POLICY,
};

/// Version of this profile. Every SecureCore build (Android, iOS) reports it,
/// and two devices interoperate only on the same profile version. Changing any
/// value in this module that affects the wire or validation bumps it.
/// Specification: `docs/security/securecore-mls-profile-0.2.md`.
///
/// 0.3 adds group chats (design `docs/security/securecore-groups-design.md`):
/// the admin GroupContext extension `0xF0A1` in the leaf capabilities, the
/// group-chat Commit policy, leave proposals, future-epoch holding and the
/// 16-member cap. 1:1 conversations follow the 0.2 rules unchanged.
///
/// 0.3.1 changes the group-chat parameters: 50 members, 128 KiB per
/// message, 192 KiB per Welcome, 12 adds per Commit, enforced on the wire by capability `0xF0A2` (devices on 0.3
/// parameters are refused at invite/join time, not wedged later).
///
/// 0.3.2 adds post-compromise security: scheduled path-only self-updates (1:1 peers may commit
/// only those), and option C' in group chats (members send Update proposals that an effective admin commits).
/// It changes acceptance, so it has its own parameter-set capability `0xF0A3`.
///
/// 0.3.3 adds the AI-member GroupContext extension `0xF0B1` (required in group chats
/// and advertised by every leaf): admin-only changes under versioned transition rules, the group's trusted AI-gateway
/// key, and silent listening that is suspended while its sender is not a member. Capability `0xF0A4`.
///
/// 0.2 (core v0.2.0) keeps the 0.1 ciphersuite (0x004E) and changes the delivery rules: Welcome and first message in
/// one envelope, transactional processing, relay-sender binding (M2), the
/// durable inbox. 0.1 and 0.2 devices are not guaranteed to interoperate.
pub const PROFILE_VERSION: &str = "oqulta-mls-profile/0.3.3";

/// The profile ciphersuite: hybrid post-quantum
/// `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519` from
/// draft-ietf-mls-pq-ciphersuites (OpenMLS code point 0x004E, provisional).
/// Post-quantum protection is included in the
/// beta, on this suite (tested between Android and iOS devices). 0x004F
/// (`…AES128GCM_SHA256…`, the same X-Wing KEM) was measured as an alternative
/// (`docs/security/evidence/suite-comparison/`) and is NOT offered or
/// accepted.
///
/// Confidentiality is hybrid (X-Wing: ML-KEM-768 + X25519); authentication is
/// classical Ed25519. There is no fallback to a classical suite: a provider
/// without the post-quantum feature fails [`crate::check_provider`].
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519;

/// Application messages are padded to a multiple of this many bytes, so the
/// relay sees size buckets rather than exact lengths.
pub const PADDING_BYTES: usize = 256;

/// Epochs kept for decrypting late application messages.
pub const MAX_PAST_EPOCHS: usize = 3;

/// Out-of-order tolerance within one sender's ratchet.
pub const OUT_OF_ORDER_TOLERANCE: u32 = 32;

/// How far a sender's generation may jump ahead in one message.
pub const MAX_FORWARD_DISTANCE: u32 = 1000;

/// KeyPackage lifetime: 30 days.
pub const KEY_PACKAGE_LIFETIME_SECONDS: u64 = 30 * 24 * 60 * 60;

/// Largest `not_after - not_before` accepted in a peer's KeyPackage (RFC 9420
/// §10: applications MUST define and enforce a maximum total lifetime). The
/// profile lifetime plus OpenMLS's 1 h back-dating plus 1 h slack. The relay
/// enforces the same bound.
pub const MAX_KEY_PACKAGE_LIFETIME_RANGE_SECONDS: u64 = KEY_PACKAGE_LIFETIME_SECONDS + 2 * 60 * 60;

/// Leaf capabilities: exactly the profile ciphersuite and basic credentials,
/// plus the `last_resort` KeyPackage extension (RFC 9420 §17.3) and, from
/// profile 0.3, the group-chat admin GroupContext extension.
pub fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[CIPHERSUITE]),
        Some(&[
            ExtensionType::LastResort,
            ExtensionType::Unknown(crate::group::ADMINS_EXTENSION_TYPE),
            ExtensionType::Unknown(crate::group::PARAMS_CAPABILITY),
            ExtensionType::Unknown(crate::group::AI_MEMBER_EXTENSION_TYPE),
        ]),
        None,
        Some(&[CredentialType::Basic]),
    )
}

/// KeyPackage lifetime.
pub fn key_package_lifetime() -> Lifetime {
    Lifetime::new(KEY_PACKAGE_LIFETIME_SECONDS)
}

fn sender_ratchet() -> SenderRatchetConfiguration {
    SenderRatchetConfiguration::new(OUT_OF_ORDER_TOLERANCE, MAX_FORWARD_DISTANCE)
}

/// Configuration for groups this device creates.
///
/// * Pure-ciphertext wire format: handshakes and application messages are
///   `PrivateMessage`s, hiding sender and content type from the relay, and
///   every incoming `PublicMessage` is rejected. External commits are always
///   `PublicMessage`s, so this also refuses them; no GroupInfo is ever
///   published, so nobody can construct one either.
/// * The ratchet tree travels in the Welcome (no separate tree delivery).
pub fn create_config() -> Result<MlsGroupCreateConfig, crate::Error> {
    // Profile 0.3.1 : 1:1 conversations also require the parameter-set capability, so a
    // device on another parameter set cannot join one (MAX_MESSAGE_BYTES changed for every message). Fails closed:
    // no group is ever created without the requirement.
    let required =
        openmls::prelude::Extensions::single(openmls::prelude::Extension::RequiredCapabilities(
            openmls::prelude::RequiredCapabilitiesExtension::new(
                &[ExtensionType::Unknown(crate::group::PARAMS_CAPABILITY)],
                &[],
                &[],
            ),
        ))
        .map_err(|_| crate::Error::Mls("profile required capabilities".into()))?;
    Ok(create_config_builder()
        .with_group_context_extensions(required)
        .build())
}

/// The builder behind [`create_config`], for group chats to add their
/// GroupContext extensions to.
pub fn create_config_builder() -> MlsGroupCreateConfigBuilder {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .capabilities(capabilities())
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .padding_size(PADDING_BYTES)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .sender_ratchet_configuration(sender_ratchet())
        .use_ratchet_tree_extension(true)
}

/// Configuration for groups this device joins from a Welcome.
pub fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .padding_size(PADDING_BYTES)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .sender_ratchet_configuration(sender_ratchet())
        .use_ratchet_tree_extension(true)
        .build()
}

/// One-line, stable description of the profile parameters, for devices to
/// report and compare (`PROFILE_VERSION` is the identity; this is the detail).
pub fn descriptor() -> String {
    format!(
        "{PROFILE_VERSION}; suite=0x{:04x}; credential=basic(identity=ed25519 signature key); \
         wire_format=pure_ciphertext; external_commits=refused; ratchet_tree=in_welcome; \
         padding={PADDING_BYTES}; max_past_epochs={MAX_PAST_EPOCHS}; \
         out_of_order={OUT_OF_ORDER_TOLERANCE}; max_forward={MAX_FORWARD_DISTANCE}; \
         key_package_lifetime_s={KEY_PACKAGE_LIFETIME_SECONDS}; \
         max_key_package_range_s={MAX_KEY_PACKAGE_LIFETIME_RANGE_SECONDS}; \
         welcome=expected_peer_only; peer_commits=path_only_self_update(1:1); {}; \
         group_chats=admins_ext(0x{:04x}),max_members={},inviter_expected_admin,\
         commits=admin_policy,leave=self_remove_proposal,future_epoch=held,\
         past_epoch_app=current_members_only,\
         ai_member=ext(0x{:04x}),required,admin_gce_only,never_removed,version_step_1,ref_bound_to_enabling_version,gateway_key_pinned,listen_suspended_without_sender,readd_sender_needs_listen_off_or_new_sender,welcome_state_reachable; \
         params_capability=0x{:04x}(required in every group); \
         future_epoch_window={}; min_members_at_creation={}; \
         max_adds_per_commit={}; max_message_bytes={}; max_welcome_bytes={}; max_plaintext_bytes={}; \
         max_key_package_bytes={}; max_leaf_bytes={}; leaf_extension_types={:?}",
        u16::from(CIPHERSUITE),
        crate::pcs::descriptor_fields(),
        crate::group::ADMINS_EXTENSION_TYPE,
        crate::group::MAX_GROUP_MEMBERS,
        crate::group::AI_MEMBER_EXTENSION_TYPE,
        crate::group::PARAMS_CAPABILITY,
        crate::group::FUTURE_EPOCH_WINDOW,
        crate::group::MIN_GROUP_CHAT_MEMBERS_AT_CREATION,
        crate::group::MAX_ADDS_PER_COMMIT,
        crate::MAX_MESSAGE_BYTES,
        crate::MAX_WELCOME_BYTES,
        crate::MAX_PLAINTEXT_BYTES,
        crate::MAX_KEY_PACKAGE_BYTES,
        crate::group::MAX_LEAF_BYTES,
        crate::group::known_leaf_extension_types()
    )
}

/// Not covered on purpose (local resource bounds of the store, not acceptance rules): MAX_PENDING_*,
/// PENDING_TTL_SECONDS, MAX_DELIVERY_ATTEMPTS. Logic changes (e.g. the leaf-shape rules) remain a review rule.
///
/// Every parameter-set capability code ever used, with the SHA-256 of [`descriptor`] it stands for (hex). The
/// rule "a new code whenever a parameter changes" is CHECKED by the test below: changing anything in the
/// descriptor while keeping the code fails it; a new code must be appended here (old pairs stay, never reused).
/// 0xF0A2's hash was re-pinned before its first tag (rc5) after review; from rc5 on it is fixed.
pub const PARAMETER_SETS: &[(u16, &str)] = &[
    // 0.3.1, tagged in securecore-core-v0.3.0-rc5: frozen.
    (
        crate::group::PARAMS_0_3_1_CAPABILITY,
        "c06939192f84219321ff808352e92a48cd9a2655bf3362d308ee5e7287e520a8",
    ),
    // 0.3.2 (PCS + option C'): frozen (earlier lab builds carry it).
    (
        crate::group::PARAMS_0_3_2_CAPABILITY,
        "67b5d86e6a0a6fac7e8e858b242c39d1eace7b1218898300bd61a16bfeae479a",
    ),
    // 0.3.3 (0.3.2 + the AI-member extension 0xF0B1), tagged in securecore-core-v0.3.0-rc6: frozen.
    (
        crate::group::PARAMS_0_3_3_CAPABILITY,
        "96c362ed83a7117d0048437bbee5a64ef06a2c5f1560c668b8ceef44c9f84189",
    ),
];
