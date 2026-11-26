//! SecureCore store: a persistent [`OpenMlsProvider`] for one device.
//!
//! * crypto and randomness: `openmls_rust_crypto` (RustCrypto primitives,
//!   hpke-rs for HPKE, X-Wing / ML-KEM for the post-quantum suite);
//! * storage: the upstream `openmls_sqlite_storage` provider on one SQLite
//!   file in the app sandbox;
//! * small `securecore_*` tables in the same file: which key pair is this
//!   device's, which groups exist, expected peers, held invitations and
//!   messages, deliveries in flight.
//!
//! **At rest.** [`Device::open_sealed`] opens the file with SQLCipher
//! (page-level encryption of the whole database, WAL included) under a 32-byte
//! raw key the platform keeps wrapped by its keystore (Android Keystore, iOS
//! Keychain); the key never reaches the store's tables. [`Device::open`] opens
//! an unsealed file (tests and the lab apps). [`Device::at_rest_sealed`]
//! reports which one this is. SQLCipher's cipher provider is vendored OpenSSL,
//! admitted for this use only (deny.toml); MLS crypto never uses it.
//!
//! **Atomicity (SRLabs S1-3).** One SQLite connection holds the
//! OpenMLS state and the SecureCore tables, and every state-changing call runs
//! in one `BEGIN IMMEDIATE … COMMIT` transaction on it (the upstream storage
//! provider leaves transactions to the application). A delivery that is
//! rejected or held is rolled back entirely, so it leaves no trace — not even
//! OpenMLS's deletion of the KeyPackage it named. A crash at any point leaves
//! the last committed state.

use std::path::Path;

use zeroize::Zeroizing;

use openmls::prelude::QueuedProposal;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::RustCrypto;
use openmls_sqlite_storage::{Codec, SqliteStorageProvider};
use openmls_traits::OpenMlsProvider;
use rusqlite::{Connection, OptionalExtension as _};
use securecore_core::group::{self, GroupChange, GroupInfo};
use securecore_core::pcs;
use securecore_core::{DeviceIdentity, Error, Incoming, CIPHERSUITE};

/// JSON codec for the upstream SQLite storage provider (the codec its own
/// tests use).
#[derive(Default)]
pub struct JsonCodec;

impl Codec for JsonCodec {
    type Error = serde_json::Error;

    fn to_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }

    fn from_slice<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(slice)
    }
}

/// OpenMLS provider over the device's connection: RustCrypto (behind the profile's Ed25519-only signature guard) + SQLite
/// storage. Built per call so that it borrows the one connection whose transaction the call runs
/// in.
pub struct Provider<'a> {
    crypto: securecore_core::verify_guard::ProfileCrypto<'a, RustCrypto>,
    rand: &'a RustCrypto,
    storage: SqliteStorageProvider<JsonCodec, &'a Connection>,
}

impl<'a> OpenMlsProvider for Provider<'a> {
    type CryptoProvider = securecore_core::verify_guard::ProfileCrypto<'a, RustCrypto>;
    type RandProvider = RustCrypto;
    type StorageProvider = SqliteStorageProvider<JsonCodec, &'a Connection>;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        self.rand
    }
}

/// Messages of the [`Error::Storage`] values [`Device::open_sealed`] returns for PERMANENT open failures. They are
/// part of the v0.2 API (the FFI error enum is frozen): a platform treats these as "the store cannot be opened"
/// and anything else as transient.
pub const OPEN_ERR_KEY_DOES_NOT_OPEN: &str = "at-rest key does not open this store";
/// See [`OPEN_ERR_KEY_DOES_NOT_OPEN`]: the store is damaged (SQLite reported corruption while opening).
pub const OPEN_ERR_CORRUPT: &str = "store is corrupt";

/// Classify an error raised while opening the store (any layer: rusqlite directly, or wrapped by the storage
/// provider's migrations). SQLite's result code appears in the error's debug form (`NotADatabase`,
/// `DatabaseCorrupt`) for every wrapper.
fn open_err<E: core::fmt::Debug>(e: E) -> Error {
    let d = format!("{e:?}");
    if d.contains("NotADatabase") {
        Error::Storage(OPEN_ERR_KEY_DOES_NOT_OPEN.into())
    } else if d.contains("DatabaseCorrupt") {
        Error::Storage(OPEN_ERR_CORRUPT.into())
    } else {
        Error::Storage(d)
    }
}

fn st<E: core::fmt::Debug>(e: E) -> Error {
    Error::Storage(format!("{e:?}"))
}

const META_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS securecore_meta (
    k TEXT PRIMARY KEY NOT NULL,
    v BLOB NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS securecore_expected_peers (
    device_key BLOB PRIMARY KEY NOT NULL,
    added_at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS securecore_held_invitations (
    key_package_ref BLOB NOT NULL,
    inviter BLOB NOT NULL,
    group_id BLOB NOT NULL,
    welcome BLOB NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (key_package_ref, inviter)
) STRICT;
CREATE TABLE IF NOT EXISTS securecore_held_messages (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id BLOB NOT NULL,
    message BLOB NOT NULL,
    received_at INTEGER NOT NULL,
    envelope_id TEXT NOT NULL DEFAULT '',
    relay_sender BLOB
) STRICT;
CREATE TABLE IF NOT EXISTS securecore_inbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    envelope_id TEXT NOT NULL,
    group_id BLOB NOT NULL,
    sender BLOB NOT NULL,
    plaintext BLOB NOT NULL,
    received_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    kind TEXT NOT NULL DEFAULT 'app'
) STRICT;
CREATE TABLE IF NOT EXISTS securecore_deliveries_in_flight (
    envelope_id TEXT PRIMARY KEY NOT NULL,
    unfinished INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS securecore_groups (
    group_id BLOB PRIMARY KEY NOT NULL,
    created_at INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    min_epoch INTEGER NOT NULL DEFAULT 0,
    wedged_by BLOB,
    wedged_epoch INTEGER,
    wedged_authenticated INTEGER,
    pcs_rotated_at INTEGER NOT NULL DEFAULT 0,
    pcs_messages INTEGER NOT NULL DEFAULT 0,
    pcs_last_attempt INTEGER NOT NULL DEFAULT 0,
    pcs_gu_since INTEGER NOT NULL DEFAULT 0,
    pcs_gu_last INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE IF NOT EXISTS securecore_pending_updates (
    group_id BLOB NOT NULL,
    proposal_ref BLOB NOT NULL,
    member BLOB NOT NULL,
    received_at INTEGER NOT NULL,
    parked INTEGER NOT NULL DEFAULT 0,
    proposal BLOB,
    PRIMARY KEY (group_id, proposal_ref)
) STRICT;
CREATE TABLE IF NOT EXISTS securecore_group_ops (
    group_id BLOB PRIMARY KEY NOT NULL,
    envelope_id TEXT NOT NULL,
    op TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    message BLOB NOT NULL,
    welcome BLOB,
    members BLOB NOT NULL,
    added BLOB NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;";

/// Last-resort KeyPackages the store tracks for retirement. `publish_seq` is the order of confirmed publishes
/// (NULL = not confirmed yet): the one with the highest is the current one. A store with an earlier shape of
/// this table is migrated by `migrate_last_resort_table`.
const LAST_RESORT_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS securecore_last_resort_key_packages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_package_ref BLOB NOT NULL UNIQUE,
    not_after INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    published_at INTEGER,
    publish_seq INTEGER UNIQUE,
    superseded_at INTEGER
) STRICT;";

const DEVICE_KEY: &str = "device_signature_public_key";
/// Meta flag: last-resort KeyPackages created before the store tracked them have been adopted.
const LAST_RESORT_ADOPTED: &str = "last_resort_key_packages_adopted";
/// Meta flag: a retirement deleted keys and the WAL still has to be truncated. Written in the retirement's
/// own transaction with a fresh random token, and deleted only after a successful truncation and only while
/// it still holds the token read before that truncation (another connection's later retirement replaces it),
/// so a crash, a busy reader or a concurrent retirement in between leaves it set; retried after the next
/// transaction and on the next open.
const WAL_TRUNCATE_PENDING: &str = "wal_truncate_pending";

/// Invitations held until the user decides. At capacity new ones are left
/// on the relay (Held, not acked); nothing held is ever evicted.
pub const MAX_PENDING_INVITATIONS: i64 = 20;
/// Held invitations per KeyPackage of this device. A refused Welcome keeps
/// its KeyPackage, so without this bound one fetched KeyPackage
/// would buy an unlimited invitation flood. First come,
/// first kept; a held invitation is never replaced.
pub const MAX_INVITATIONS_PER_KEY_PACKAGE: i64 = 3;
/// Messages for not-yet-joined groups held locally. At capacity new ones are
/// left on the relay (Held, not acked); nothing held is evicted.
pub const MAX_PENDING_MESSAGES: i64 = 200;
/// Held messages per group; further ones stay on the relay (Held).
pub const MAX_PENDING_MESSAGES_PER_GROUP: i64 = 50;
/// Held future-epoch messages per relay sender, across all groups(one contact admin of several
/// groups cannot fill the global hold for every other group).
pub const MAX_PENDING_MESSAGES_PER_SENDER: i64 = 25;
/// Held invitations and early messages expire after 7 days.
pub const PENDING_TTL_SECONDS: i64 = 7 * 24 * 60 * 60;
/// Grace period of a replaced last-resort KeyPackage. It starts when the app
/// confirms that a newer one is published ([`Device::mark_last_resort_published`]),
/// not when the newer one is created: until then peers can only fetch the old
/// one. Once it has passed, the old one is eligible for retirement and its
/// private init and encryption keys are deleted at the next sweep (open, any
/// call that expires held items, or [`Device::sweep_last_resort_key_packages`]),
/// so a Welcome a peer built from the old KeyPackage before it learned the new
/// one can still be joined meanwhile. 7 days, the same as
/// [`PENDING_TTL_SECONDS`]: a Welcome that waited longer would also have aged
/// out of the held-invitation window. Only replaced KeyPackages are ever
/// retired: the current one (the newest confirmed published) and newer ones
/// not yet confirmed are kept, even past their lifetime.
pub const LAST_RESORT_GRACE_SECONDS: i64 = PENDING_TTL_SECONDS;
/// At most this many last-resort KeyPackages are kept unconfirmed (created but
/// not yet confirmed published). Creating one more retires the oldest
/// unconfirmed one at once; a confirmed one is never retired this way.
pub const MAX_UNCONFIRMED_LAST_RESORT_KEY_PACKAGES: i64 = 3;
/// A delivery whose processing was interrupted this many times (a crash or
/// panic: it never returned an outcome) is rejected instead of retried
/// forever (poison-pill guard). Clean outcomes, including transient storage
/// errors, do not count.
pub const MAX_DELIVERY_ATTEMPTS: i64 = 3;

/// Parked Update proposals kept per other member, and of this device's own (see `park_updates_where`).
const PARKED_UPDATES_PER_MEMBER: i64 = 3;
const PARKED_OWN_UPDATES: i64 = 48;

/// A `securecore_pending_updates` row: proposal reference and, when stored, the proposal.
type UpdateRow = (Vec<u8>, Option<QueuedProposal>);

/// The outcome of one relay delivery, deciding whether to ack it. This is
/// the single delivery policy shared by every platform (Android and iOS call
/// it through the FFI; neither re-implements it).
// A short-lived return value, one per delivery, moved once into the FFI record: boxing `Processed` would change the
// public API for no measurable gain (Adding `GroupChange::rotated`, which pushed it past the lint's threshold).
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Delivery {
    /// Processed: ack. If it was a join, messages held for that group are
    /// released with it, in order.
    Processed(Incoming, Accepted),
    /// Kept locally (an invitation awaiting the user, or a message for a
    /// group not joined yet): ack; it is acted on by [`Device::expect_peer`].
    Pending(Pending),
    /// Permanently refused (bad signature or MAC, replay, wrong suite,
    /// identity mismatch, profile violation, malformed): ack and show it.
    Rejected(Error),
    /// Transient failure (storage): do NOT ack; the relay keeps the only copy
    /// and redelivers it.
    Held(Error),
}

/// A conversation started with [`Device::start_conversation`].
#[derive(Debug, Clone)]
pub struct Started {
    /// The new group's id.
    pub group_id: Vec<u8>,
    /// Welcome for the peer.
    pub welcome: Vec<u8>,
    /// The first application message (a `PrivateMessage`).
    pub first_message: Vec<u8>,
    /// Size of the locally merged add Commit (measurements).
    pub commit_len: u64,
}

/// What [`Delivery::Pending`] kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pending {
    /// A Welcome from a device the user has not added (yet).
    Invitation {
        /// The group it invites to.
        group_id: Vec<u8>,
        /// The inviting device's key (self-bound credential).
        inviter: Vec<u8>,
    },
    /// A message for a group this device has not joined (yet).
    EarlyMessage {
        /// Its group id.
        group_id: Vec<u8>,
    },
}

/// An invitation held for the user's decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldInvitation {
    /// The group it invites to.
    pub group_id: Vec<u8>,
    /// The inviting device's key.
    pub inviter: Vec<u8>,
    /// When it arrived (unix seconds).
    pub received_at: i64,
}

/// A new last-resort KeyPackage ([`Device::new_last_resort_key_package_with_ref`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastResortKeyPackage {
    /// `MLSMessage` to publish.
    pub key_package: Vec<u8>,
    /// Its reference, for [`Device::mark_last_resort_published`] once the relay confirmed the publish.
    pub key_package_ref: Vec<u8>,
}

/// What [`Device::discard_held_invitation`] deleted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Discarded {
    /// Held invitations (Welcomes) deleted.
    pub invitations: u32,
    /// Held messages deleted.
    pub messages: u32,
}

/// What held state released (by accepting a peer, or by a join).
#[derive(Debug, Default)]
pub struct Accepted {
    /// Groups joined from held invitations, then held messages, in order.
    pub delivered: Vec<Incoming>,
    /// Held items that turned out to be invalid (shown, then dropped).
    pub rejected: Vec<Error>,
    /// Reserved; always `None` since core v0.2. Releases run inside one
    /// transaction, so a storage error rolls the whole release back and is
    /// returned as an error instead (nothing is half-done).
    pub interrupted: Option<Error>,
}

/// A decrypted application message kept in the store until the app confirms
/// it has persisted it ([`Device::inbox_done`]). It is written in the same
/// transaction that consumed its MLS secret, so a crash or an app storage
/// failure after that commit loses nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxItem {
    /// Store sequence number (pass it to [`Device::inbox_done`]).
    pub seq: i64,
    /// The relay envelope id the message arrived in (the sender's message id).
    pub envelope_id: String,
    /// Its group.
    pub group_id: Vec<u8>,
    /// MLS-authenticated sender device key.
    pub sender: Vec<u8>,
    /// Plaintext.
    pub plaintext: Vec<u8>,
    /// When it arrived (unix seconds).
    pub received_at: i64,
    /// `"app"`: an application message (plaintext = the app's bytes).
    /// `"group"`: a group-chat event recorded by the core itself, never by a
    /// sender (plaintext = [`GroupEvent::encode`]).
    pub kind: String,
}

/// A group-chat event the core writes to the inbox in the same transaction
/// that merged it, so the app shows membership changes exactly once even
/// across crashes. Encoded as a small JSON object with base64url-free hex keys
/// (the core has no base64 dependency).
// Built and encoded at once, one per merged change: boxing `Changed` would change the public API for no measurable gain
// (the AI-member fields pushed `GroupChange` past the lint's threshold, as `rotated` did for `Delivery`).
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupEvent {
    /// This device joined a group chat from a Welcome.
    Joined {
        /// Who invited it.
        inviter: Vec<u8>,
        /// Members at the join.
        members: Vec<Vec<u8>>,
        /// Epoch at the join.
        epoch: u64,
        /// The AI member is on at the join.
        ai_on: bool,
        /// Silent listening is in force at the join (the app shows the listening notice).
        ai_listening: bool,
    },
    /// A Commit was merged (own or another member's).
    Changed(GroupChange),
    /// A member proposed an Update of its own leaf: an effective admin commits pending proposals.
    UpdateRequested {
        /// The member.
        member: Vec<u8>,
    },
    /// A member asked to leave.
    LeaveRequested {
        /// The leaving member.
        member: Vec<u8>,
    },
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex_list(v: &[Vec<u8>]) -> String {
    let items: Vec<String> = v.iter().map(|k| format!("\"{}\"", hex(k))).collect();
    format!("[{}]", items.join(","))
}

impl GroupEvent {
    /// The inbox encoding: `{"t":"joined"|"changed"|"leave", ...}` with keys
    /// as lowercase hex.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            GroupEvent::Joined {
                inviter,
                members,
                epoch,
                ai_on,
                ai_listening,
            } => format!(
                "{{\"t\":\"joined\",\"epoch\":{epoch},\"inviter\":\"{}\",\"members\":{},\"ai_on\":{ai_on},\"ai_listening\":{ai_listening}}}",
                hex(inviter),
                hex_list(members)
            ),
            GroupEvent::Changed(c) => format!(
                "{{\"t\":\"changed\",\"epoch\":{},\"committer\":\"{}\",\"added\":{},\"removed\":{},\"members\":{},\"admins\":{},\"ai_changed\":{},\"ai_on\":{},\"ai_listening\":{}}}",
                c.epoch,
                hex(&c.committer),
                hex_list(&c.added),
                hex_list(&c.removed),
                hex_list(&c.members_after),
                hex_list(&c.admins_after),
                c.ai_changed,
                c.ai.as_ref().is_some_and(|a| a.enabled),
                c.ai_listening
            ),
            GroupEvent::LeaveRequested { member } => {
                format!("{{\"t\":\"leave\",\"member\":\"{}\"}}", hex(member))
            }
            GroupEvent::UpdateRequested { member } => {
                format!("{{\"t\":\"update\",\"member\":\"{}\"}}", hex(member))
            }
        }
        .into_bytes()
    }
}

/// An own group operation waiting for the relay (crash-safe re-send record).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupOp {
    /// The group.
    pub group_id: Vec<u8>,
    /// Relay envelope id to send it under (stable across re-sends).
    pub envelope_id: String,
    /// `"create"` (gcreate: Welcome only), `"commit"` (gcommit) or `"leave"`
    /// (gsend of the leave proposal).
    pub op: String,
    /// The epoch it is for (create: the epoch after the creating Commit).
    pub epoch: u64,
    /// The Commit, the leave proposal, or (create) the Welcome.
    pub message: Vec<u8>,
    /// The Welcome for added members (commit with adds).
    pub welcome: Option<Vec<u8>>,
    /// Members after the operation (the relay roster).
    pub members: Vec<Vec<u8>>,
    /// Members added (they get the Welcome).
    pub added: Vec<Vec<u8>>,
}

fn join_keys(v: &[Vec<u8>]) -> Vec<u8> {
    v.concat()
}

fn split_keys(b: &[u8]) -> Vec<Vec<u8>> {
    b.chunks(32).map(<[u8]>::to_vec).collect()
}

#[cfg(feature = "fault-injection")]
type FaultHook = (&'static str, Box<dyn FnOnce()>);

#[cfg(feature = "fault-injection")]
std::thread_local! {
    static FAULT_HOOK: std::cell::RefCell<Option<FaultHook>> = const { std::cell::RefCell::new(None) };
}

/// Test-only (feature `fault-injection`): run `hook` once, on this thread, the next time execution reaches the
/// fault point `point`, to interleave two connections deterministically. Must never be used in an app build.
#[cfg(feature = "fault-injection")]
#[doc(hidden)]
pub fn set_fault_hook(point: &'static str, hook: Box<dyn FnOnce()>) {
    FAULT_HOOK.with(|h| *h.borrow_mut() = Some((point, hook)));
}

/// Test-only crash point (feature `fault-injection`): aborts the process when
/// `SECURECORE_FAULT` names `point`, and runs a hook set for it with [`set_fault_hook`].
/// Compiled to nothing otherwise.
#[cfg(feature = "fault-injection")]
fn fault_point(point: &str) -> Result<(), Error> {
    if std::env::var("SECURECORE_FAULT").as_deref() == Ok(point) {
        std::process::abort();
    }
    // Taken before it runs: the hook may reach fault points itself.
    let hook = FAULT_HOOK.with(|h| {
        let mut h = h.borrow_mut();
        if h.as_ref().is_some_and(|(p, _)| *p == point) {
            h.take()
        } else {
            None
        }
    });
    if let Some((_, f)) = hook {
        f();
    }
    Ok(())
}

#[cfg(not(feature = "fault-injection"))]
#[inline(always)]
fn fault_point(_point: &str) -> Result<(), Error> {
    Ok(())
}

/// Plan M2: the MLS-authenticated sender (or, for a join, the other member)
/// must be the device the relay authenticated as the sender.
fn sender_matches(incoming: &Incoming, own: &[u8], relay_sender: Option<&[u8]>) -> bool {
    let Some(relay) = relay_sender else {
        return true;
    };
    match incoming {
        Incoming::Application { sender, .. } => sender.as_slice() == relay,
        // 1:1: the only other member; group chat: the member whose leaf signed
        // the Welcome.
        Incoming::Joined {
            members,
            inviter,
            group_chat,
            ..
        } => {
            inviter.as_slice() == relay
                && (*group_chat
                    || members
                        .iter()
                        .filter(|m| m.as_slice() != own)
                        .all(|m| m.as_slice() == relay))
        }
        Incoming::GroupChanged(change) => change.committer.as_slice() == relay,
        Incoming::LeaveRequested { member, .. } | Incoming::UpdateRequested { member, .. } => {
            member.as_slice() == relay
        }
    }
}

/// Create the last-resort tracking table, or replace one of an earlier shape (no `publish_seq`). The old rows
/// are not carried over: which of them was confirmed, or replaced, by which order is not known for sure, so
/// the table is recreated empty and every stored last-resort KeyPackage is adopted again (as confirmed, none
/// replaced; see `adopt_untracked_last_resort`). That only keeps keys longer, never retires one early. One
/// transaction: an interrupted migration leaves the old table as it was.
fn migrate_last_resort_table(conn: &Connection) -> Result<(), Error> {
    conn.execute_batch("BEGIN IMMEDIATE").map_err(open_err)?;
    let migrated = (|| {
        let columns: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('securecore_last_resort_key_packages')",
                [],
                |r| r.get(0),
            )
            .map_err(open_err)?;
        let current: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('securecore_last_resort_key_packages') \
                 WHERE name = 'publish_seq'",
                [],
                |r| r.get(0),
            )
            .map_err(open_err)?;
        if columns > 0 && current == 0 {
            conn.execute_batch("DROP TABLE securecore_last_resort_key_packages")
                .map_err(open_err)?;
            conn.execute(
                "DELETE FROM securecore_meta WHERE k = ?1",
                [LAST_RESORT_ADOPTED],
            )
            .map_err(open_err)?;
        }
        conn.execute_batch(LAST_RESORT_SCHEMA).map_err(open_err)
    })();
    match migrated.and_then(|()| conn.execute_batch("COMMIT").map_err(open_err)) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}

/// One device: its provider, its identity, and the group index.
pub struct Device {
    conn: Connection,
    crypto: RustCrypto,
    identity: DeviceIdentity,
    sealed: bool,
    /// A retirement deleted keys (or an earlier truncation is still pending): truncate the WAL after the
    /// transaction commits.
    wal_dirty: std::cell::Cell<bool>,
    /// The last error of a retirement that runs by itself (on open and with other calls); see
    /// [`Device::last_resort_retirement_error`].
    last_resort_error: std::cell::RefCell<Option<Error>>,
}

/// Length of the at-rest key for [`Device::open_sealed`].
pub const AT_REST_KEY_BYTES: usize = 32;

impl Device {
    /// Open (or create) the device state in the SQLite file at `path`.
    ///
    /// On first open a device key pair is generated and stored; afterwards the
    /// same key pair is loaded, so the device keeps its identity across app
    /// restarts.
    pub fn open(path: &Path) -> Result<Self, Error> {
        Self::open_with(path, None)
    }

    /// Open (or create) the device state sealed at rest with SQLCipher under
    /// `key` (exactly [`AT_REST_KEY_BYTES`] random bytes, held by the platform
    /// keystore). A wrong key, or an existing unsealed file, fails with
    /// [`Error::Storage`] and changes nothing.
    pub fn open_sealed(path: &Path, key: &[u8]) -> Result<Self, Error> {
        if key.len() != AT_REST_KEY_BYTES {
            return Err(Error::Storage("at-rest key must be 32 bytes".into()));
        }
        Self::open_with(path, Some(key))
    }

    fn open_with(path: &Path, key: Option<&[u8]>) -> Result<Self, Error> {
        let mut conn = Connection::open(path).map_err(open_err)?;
        // Before the key check: a store busy for a moment is not a wrong key.
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(open_err)?;
        if let Some(key) = key {
            // Raw-key form (x'…'): no passphrase KDF; the key is already uniformly random.
            let mut pragma = Zeroizing::new(String::with_capacity(96));
            pragma.push_str("PRAGMA key = \"x'");
            for b in key {
                // No intermediate String: every copy of the key stays in `pragma`, which is zeroized.
                for nibble in [b >> 4, b & 0x0f] {
                    pragma.push(char::from_digit(u32::from(nibble), 16).unwrap_or('0'));
                }
            }
            pragma.push_str("'\";");
            conn.execute_batch(&pragma).map_err(open_err)?;
            // SQLCipher only checks the key on first page access. Only "not a database" means the key does not
            // open the store; busy or I/O errors stay transient.
            conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
                r.get::<_, i64>(0)
            })
            .map_err(open_err)?;
            let cipher: Option<String> = conn
                .query_row("PRAGMA cipher_version", [], |r| r.get(0))
                .optional()
                .map_err(open_err)?;
            if cipher.is_none() {
                return Err(Error::Storage("SQLCipher not available".into()));
            }
        }
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(open_err)?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(open_err)?;
        // Deleted rows (retired KeyPackage keys among them) are overwritten with zeros in the database pages
        // instead of only being unlinked. Not a guarantee of erasure: see `retire_last_resort`.
        conn.pragma_update(None, "secure_delete", "ON")
            .map_err(open_err)?;
        SqliteStorageProvider::<JsonCodec, &mut Connection>::new(&mut conn)
            .run_migrations()
            .map_err(open_err)?;
        conn.execute_batch(META_SCHEMA).map_err(open_err)?;
        migrate_last_resort_table(&conn)?;
        // v0.2 WIP stores created before these columns.
        for (table, column, ddl) in [
            ("securecore_held_messages", "envelope_id", "ALTER TABLE securecore_held_messages ADD COLUMN envelope_id TEXT NOT NULL DEFAULT ''"),
            ("securecore_held_messages", "relay_sender", "ALTER TABLE securecore_held_messages ADD COLUMN relay_sender BLOB"),
            ("securecore_inbox", "attempts", "ALTER TABLE securecore_inbox ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0"),
            // Profile 0.3 (group chats).
            ("securecore_inbox", "kind", "ALTER TABLE securecore_inbox ADD COLUMN kind TEXT NOT NULL DEFAULT 'app'"),
            ("securecore_groups", "status", "ALTER TABLE securecore_groups ADD COLUMN status TEXT NOT NULL DEFAULT 'active'"),
            ("securecore_groups", "min_epoch", "ALTER TABLE securecore_groups ADD COLUMN min_epoch INTEGER NOT NULL DEFAULT 0"),
            ("securecore_groups", "wedged_by", "ALTER TABLE securecore_groups ADD COLUMN wedged_by BLOB"),
            ("securecore_groups", "wedged_epoch", "ALTER TABLE securecore_groups ADD COLUMN wedged_epoch INTEGER"),
            ("securecore_groups", "wedged_authenticated", "ALTER TABLE securecore_groups ADD COLUMN wedged_authenticated INTEGER"),
            // PCS self-update: when this device last rotated its own leaf, and own messages since. 0 = unknown
            // (a group recorded before this column): `created_at` stands in.
            ("securecore_groups", "pcs_rotated_at", "ALTER TABLE securecore_groups ADD COLUMN pcs_rotated_at INTEGER NOT NULL DEFAULT 0"),
            ("securecore_groups", "pcs_messages", "ALTER TABLE securecore_groups ADD COLUMN pcs_messages INTEGER NOT NULL DEFAULT 0"),
            ("securecore_groups", "pcs_last_attempt", "ALTER TABLE securecore_groups ADD COLUMN pcs_last_attempt INTEGER NOT NULL DEFAULT 0"),
            ("securecore_groups", "pcs_gu_since", "ALTER TABLE securecore_groups ADD COLUMN pcs_gu_since INTEGER NOT NULL DEFAULT 0"),
            ("securecore_groups", "pcs_gu_last", "ALTER TABLE securecore_groups ADD COLUMN pcs_gu_last INTEGER NOT NULL DEFAULT 0"),
            ("securecore_pending_updates", "parked", "ALTER TABLE securecore_pending_updates ADD COLUMN parked INTEGER NOT NULL DEFAULT 0"),
            ("securecore_pending_updates", "proposal", "ALTER TABLE securecore_pending_updates ADD COLUMN proposal BLOB"),
        ] {
            let present: bool = conn
                .query_row(
                    "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2",
                    [table, column],
                    |r| r.get::<_, i64>(0),
                )
                .map_err(open_err)?
                > 0;
            if !present {
                conn.execute_batch(ddl).map_err(open_err)?;
            }
        }
        let crypto = RustCrypto::default();
        let provider = Provider {
            crypto: securecore_core::verify_guard::ProfileCrypto(&crypto),
            rand: &crypto,
            storage: SqliteStorageProvider::new(&conn),
        };
        securecore_core::check_provider(&provider)?;

        let stored: Option<Vec<u8>> = conn
            .query_row(
                "SELECT v FROM securecore_meta WHERE k = ?1",
                [DEVICE_KEY],
                |r| r.get(0),
            )
            .optional()
            .map_err(open_err)?;
        let identity = match stored {
            Some(public) => {
                let kp = SignatureKeyPair::read(
                    provider.storage(),
                    &public,
                    CIPHERSUITE.signature_algorithm(),
                )
                .ok_or_else(|| Error::Storage("device key pair missing".into()))?;
                DeviceIdentity::from_key_pair(kp)?
            }
            None => {
                let id = DeviceIdentity::generate()?;
                conn.execute_batch("BEGIN IMMEDIATE").map_err(open_err)?;
                let stored = id
                    .key_pair()
                    .store(provider.storage())
                    .map_err(open_err)
                    .and_then(|()| {
                        conn.execute(
                            "INSERT INTO securecore_meta (k, v) VALUES (?1, ?2)",
                            rusqlite::params![DEVICE_KEY, id.public_key()],
                        )
                        .map_err(open_err)
                    });
                match stored {
                    Ok(_) => conn.execute_batch("COMMIT").map_err(open_err)?,
                    Err(e) => {
                        let _ = conn.execute_batch("ROLLBACK");
                        return Err(e);
                    }
                }
                id
            }
        };
        let wal_pending: bool = conn
            .query_row(
                "SELECT COUNT(*) FROM securecore_meta WHERE k = ?1",
                [WAL_TRUNCATE_PENDING],
                |r| r.get::<_, i64>(0),
            )
            .map_err(open_err)?
            > 0;
        let device = Self {
            conn,
            crypto,
            identity,
            sealed: key.is_some(),
            wal_dirty: std::cell::Cell::new(wal_pending),
            last_resort_error: std::cell::RefCell::new(None),
        };
        // A restart (or a crash in an earlier retirement) finishes any retirement that is due, and any WAL
        // truncation an earlier one could not do (its commit runs the pending one). A failing retirement never
        // stops the store from opening: it keeps the keys and is retried later.
        device.in_tx(|| {
            device.retire_fail_safe(|| {
                device.adopt_untracked_last_resort()?;
                device.retire_last_resort(false)
            })
        })?;
        Ok(device)
    }

    fn provider(&self) -> Provider<'_> {
        Provider {
            crypto: securecore_core::verify_guard::ProfileCrypto(&self.crypto),
            rand: &self.crypto,
            storage: SqliteStorageProvider::new(&self.conn),
        }
    }

    /// Run `f` in one IMMEDIATE transaction: commit on `Ok`, roll back on
    /// `Err` (and if the commit itself fails).
    fn in_tx<T>(&self, f: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
        self.conn.execute_batch("BEGIN IMMEDIATE").map_err(st)?;
        match f() {
            Ok(v) => match fault_point("before_commit")
                .and_then(|()| self.conn.execute_batch("COMMIT").map_err(st))
            {
                Ok(()) => {
                    self.truncate_wal_after_retirement();
                    Ok(v)
                }
                Err(e) => {
                    let _ = self.conn.execute_batch("ROLLBACK");
                    Err(e)
                }
            },
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Whether the state is sealed at rest (opened with [`Device::open_sealed`]).
    pub fn at_rest_sealed(&self) -> bool {
        self.sealed
    }

    /// This device's public signature key (= its relay identity).
    pub fn public_key(&self) -> Vec<u8> {
        self.identity.public_key().to_vec()
    }

    /// Sign a relay challenge nonce (domain-separated).
    pub fn sign_relay_challenge(&self, nonce: &[u8]) -> Result<Vec<u8>, Error> {
        self.identity.sign_relay_challenge(nonce)
    }

    /// Sign an AI gateway challenge for one gateway host (domain-separated from
    /// the relay's).
    pub fn sign_gateway_challenge(&self, audience: &str, nonce: &[u8]) -> Result<Vec<u8>, Error> {
        self.identity.sign_gateway_challenge(audience, nonce)
    }

    /// Mark a peer device key as expected: a Welcome is accepted only from a
    /// group of this device plus one expected peer. The app calls this when
    /// the user adds a contact (after comparing its fingerprint out of band).
    /// Invitations from that peer held earlier are then joined, and messages
    /// held for any joined group released.
    ///
    /// All of it is one transaction: a storage error rolls everything back
    /// (nothing is lost; the held items stay held for the next attempt).
    pub fn expect_peer(&self, device_key: &[u8]) -> Result<Accepted, Error> {
        self.in_tx(|| {
            self.mark_expected(device_key)?;
            self.purge_expired()?;
            let mut out = Accepted::default();
            self.accept_held_invitations(device_key, &mut out)?;
            for group_id in self.groups()? {
                self.release_held_messages(&group_id, &mut out)?;
            }
            Ok(out)
        })
    }

    fn mark_expected(&self, device_key: &[u8]) -> Result<(), Error> {
        if device_key.len() != 32 {
            return Err(Error::Malformed);
        }
        self.conn
            .execute(
                "INSERT OR IGNORE INTO securecore_expected_peers (device_key, added_at) VALUES (?1, ?2)",
                rusqlite::params![device_key, now_secs()],
            )
            .map_err(st)?;
        Ok(())
    }

    fn accept_held_invitations(&self, inviter: &[u8], out: &mut Accepted) -> Result<(), Error> {
        let held: Vec<(Vec<u8>, Vec<u8>)> = {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT key_package_ref, welcome FROM securecore_held_invitations \
                     WHERE inviter = ?1 ORDER BY received_at",
                )
                .map_err(st)?;
            let rows = stmt
                .query_map([inviter], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(st)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(st)?
        };
        for (kp_ref, welcome) in held {
            match self.process_incoming_inner(&welcome) {
                Ok(joined) => {
                    self.forget_invitation(&kp_ref, inviter)?;
                    out.delivered.push(joined);
                }
                Err(e @ Error::Storage(_)) => return Err(e),
                Err(e) => {
                    self.forget_invitation(&kp_ref, inviter)?;
                    out.rejected.push(e);
                }
            }
        }
        Ok(())
    }

    /// Deliver the messages held for `group_id`, oldest first. A storage error
    /// is returned (the caller's transaction then rolls back).
    fn release_held_messages(&self, group_id: &[u8], out: &mut Accepted) -> Result<(), Error> {
        // A released Commit can make further held messages current (design
        // §3.7), so repeat while a pass delivers something.
        loop {
            let before = out.delivered.len();
            self.release_held_pass(group_id, out)?;
            if out.delivered.len() == before {
                return Ok(());
            }
        }
    }

    fn release_held_pass(&self, group_id: &[u8], out: &mut Accepted) -> Result<(), Error> {
        type Row = (i64, Vec<u8>, String, Option<Vec<u8>>);
        let held: Vec<Row> = {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT seq, message, envelope_id, relay_sender FROM securecore_held_messages \
                     WHERE group_id = ?1 ORDER BY seq",
                )
                .map_err(st)?;
            let rows = stmt
                .query_map([group_id], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .map_err(st)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(st)?
        };
        for (seq, message, envelope_id, relay_sender) in held {
            // Each held message under its own savepoint, so a refusal consumes nothing: the genuine
            // copy, if the relay delivers one, still decrypts.
            self.conn.execute_batch("SAVEPOINT held").map_err(st)?;
            match self.process_incoming_inner(&message) {
                // Plan M2 for held messages too: the relay sender recorded when it
                // was held must be the MLS-authenticated sender.
                Ok(m)
                    if !sender_matches(&m, self.identity.public_key(), relay_sender.as_deref()) =>
                {
                    self.conn
                        .execute_batch("ROLLBACK TO held; RELEASE held")
                        .map_err(st)?;
                    // A wedging Commit that was first held is detected like a direct one.
                    self.note_wedge(&message, &envelope_id, relay_sender.as_deref(), true)?;
                    out.rejected.push(Error::IdentityMismatch);
                }
                Ok(m) => {
                    self.after_processed(&m)?;
                    self.inbox_put(&envelope_id, &m)?;
                    self.conn.execute_batch("RELEASE held").map_err(st)?;
                    out.delivered.push(m);
                }
                Err(e @ Error::Storage(_)) => return Err(e),
                // Still ahead of this device's epoch: keep it held.
                Err(Error::FutureEpoch { .. }) => {
                    self.conn
                        .execute_batch("ROLLBACK TO held; RELEASE held")
                        .map_err(st)?;
                    continue;
                }
                Err(e) => {
                    self.conn
                        .execute_batch("ROLLBACK TO held; RELEASE held")
                        .map_err(st)?;
                    self.note_wedge(&message, &envelope_id, relay_sender.as_deref(), true)?;
                    out.rejected.push(e);
                }
            }
            self.conn
                .execute("DELETE FROM securecore_held_messages WHERE seq = ?1", [seq])
                .map_err(st)?;
        }
        Ok(())
    }

    fn forget_invitation(&self, kp_ref: &[u8], inviter: &[u8]) -> Result<(), Error> {
        self.conn
            .execute(
                "DELETE FROM securecore_held_invitations WHERE key_package_ref = ?1 AND inviter = ?2",
                rusqlite::params![kp_ref, inviter],
            )
            .map_err(st)?;
        Ok(())
    }

    fn purge_expired(&self) -> Result<(), Error> {
        self.retire_fail_safe(|| self.retire_last_resort(false))?;
        let cutoff = now_secs().saturating_sub(PENDING_TTL_SECONDS);
        for (table, column) in [
            ("securecore_held_invitations", "received_at"),
            ("securecore_held_messages", "received_at"),
            ("securecore_deliveries_in_flight", "updated_at"),
        ] {
            self.conn
                .execute(
                    &format!("DELETE FROM {table} WHERE {column} < ?1"),
                    [cutoff],
                )
                .map_err(st)?;
        }
        Ok(())
    }

    /// Invitations held for the user's decision.
    pub fn pending_invitations(&self) -> Result<Vec<HeldInvitation>, Error> {
        self.in_tx(|| self.purge_expired())?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT group_id, inviter, received_at FROM securecore_held_invitations \
                 ORDER BY received_at",
            )
            .map_err(st)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(HeldInvitation {
                    group_id: r.get(0)?,
                    inviter: r.get(1)?,
                    received_at: r.get(2)?,
                })
            })
            .map_err(st)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(st)
    }

    /// The user dismissed the invitation from `inviter`: delete every invitation held from that
    /// device, and the messages held for a group not joined yet that either one of those invitations named or
    /// that device sent, so a later [`Device::expect_peer`] releases none of them.
    ///
    /// Narrow on purpose. It changes nothing else: no MLS or KeyPackage state, no expected peer, no joined
    /// group and no message held for one (a future-epoch message of an established group is never removed),
    /// and no held message of a group another inviter's still-held invitation names. Nothing is remembered
    /// about `inviter` either: a later invitation from it is held, and reported, like a first one.
    ///
    /// Scope of "relayed by `inviter`": it also covers messages `inviter` relayed into a
    /// group whose invitation has not arrived yet, including a third party's group chat whose Welcome is still
    /// in flight. Those texts are deleted too, so if that third party's invitation is accepted later, the
    /// dismissed sender's early texts in it are gone. "Other inviters untouched" means invitations already held.
    ///
    /// One transaction: on a storage error nothing is deleted. Idempotent (a second call deletes nothing).
    pub fn discard_held_invitation(&self, inviter: &[u8]) -> Result<Discarded, Error> {
        if inviter.len() != 32 {
            return Err(Error::Malformed);
        }
        self.in_tx(|| {
            // Messages first, while the inviter's invitation rows still name their groups.
            let messages = self
                .conn
                .execute(
                    "DELETE FROM securecore_held_messages \
                     WHERE group_id NOT IN (SELECT group_id FROM securecore_groups) \
                       AND group_id NOT IN \
                         (SELECT group_id FROM securecore_held_invitations WHERE inviter != ?1) \
                       AND (relay_sender = ?1 OR group_id IN \
                         (SELECT group_id FROM securecore_held_invitations WHERE inviter = ?1))",
                    [inviter],
                )
                .map_err(st)?;
            fault_point("discard_between_deletes")?;
            let invitations = self
                .conn
                .execute(
                    "DELETE FROM securecore_held_invitations WHERE inviter = ?1",
                    [inviter],
                )
                .map_err(st)?;
            Ok(Discarded {
                invitations: u32::try_from(invitations).unwrap_or(u32::MAX),
                messages: u32::try_from(messages).unwrap_or(u32::MAX),
            })
        })
    }

    /// Process one relay delivery and decide whether to ack it (see
    /// [`Delivery`]). `envelope_id` is the relay's id for this delivery; it is
    /// used only to detect a delivery whose processing keeps crashing.
    pub fn process_delivery(&self, envelope_id: &str, bytes: &[u8]) -> Delivery {
        self.process_envelope(envelope_id, &[bytes], None)
            .into_iter()
            .next()
            .unwrap_or(Delivery::Rejected(Error::Malformed))
    }

    /// Process every MLS message of one relay envelope (e.g. a Welcome and the
    /// first application message, wire `k:"w"`) in ONE transaction, in order.
    /// Each item runs under its own savepoint: a rejected item is rolled back
    /// alone. If any item is `Held`, the whole envelope is rolled back and
    /// every outcome is `Held` (do not ack; nothing was stored, nothing may be
    /// shown). Otherwise ack: each item is Processed, Pending or Rejected.
    ///
    /// `relay_sender`, when given, is the sender the relay authenticated for
    /// this envelope (its socket key). Plan rule M2: an application message
    /// is accepted only if its MLS-authenticated sender is that same device,
    /// and a Welcome only if the inviting member is; otherwise the item is
    /// Rejected (and rolled back) before anything is committed.
    pub fn process_envelope(
        &self,
        envelope_id: &str,
        items: &[&[u8]],
        relay_sender: Option<&[u8]>,
    ) -> Vec<Delivery> {
        let all_held = |e: Error| -> Vec<Delivery> {
            items.iter().map(|_| Delivery::Held(e.clone())).collect()
        };
        if items.is_empty() || items.len() > 8 {
            return items
                .iter()
                .map(|_| Delivery::Rejected(Error::Malformed))
                .collect();
        }
        match self.begin_attempt(envelope_id) {
            Ok(true) => {}
            Ok(false) => {
                // A Commit dropped as a poison pill also counts for wedge detection (headers only;
                // nothing of it is merged).
                let dropped = self.in_tx(|| {
                    self.end_attempt(envelope_id)?;
                    for item in items {
                        // No probe: processing this item is what kept crashing.
                        self.note_wedge(item, envelope_id, relay_sender, false)?;
                    }
                    Ok(())
                });
                return match dropped {
                    Ok(()) => items
                        .iter()
                        .map(|_| {
                            Delivery::Rejected(Error::Refused(
                                "delivery processing was interrupted repeatedly; dropped",
                            ))
                        })
                        .collect(),
                    Err(e) => all_held(e),
                };
            }
            Err(e) => return all_held(e),
        }
        let outcomes = match self.conn.execute_batch("BEGIN IMMEDIATE") {
            Err(e) => all_held(st(e)),
            Ok(()) => {
                let mut out = Vec::with_capacity(items.len());
                let mut held = None;
                // The wire carries one application message per envelope, and the envelope id is its
                // message id; a second one would share that id.
                let mut application_seen = false;
                for item in items {
                    if let Err(e) = self.conn.execute_batch("SAVEPOINT item") {
                        held = Some(st(e));
                        break;
                    }
                    let d = match self.decide(item, envelope_id, relay_sender) {
                        Delivery::Processed(incoming, released)
                            if !sender_matches(
                                &incoming,
                                self.identity.public_key(),
                                relay_sender,
                            ) =>
                        {
                            drop(released);
                            Delivery::Rejected(Error::IdentityMismatch)
                        }
                        Delivery::Processed(Incoming::Application { .. }, _)
                            if application_seen =>
                        {
                            Delivery::Rejected(Error::Refused(
                                "more than one application message in one envelope",
                            ))
                        }
                        // The plaintext goes to the inbox inside this item's savepoint: it commits with
                        // the MLS state that consumed it, or not at all.
                        Delivery::Processed(incoming, released) => {
                            application_seen |= matches!(incoming, Incoming::Application { .. });
                            Delivery::Processed(incoming, released)
                        }
                        other => other,
                    };
                    let step = match &d {
                        Delivery::Processed(..) | Delivery::Pending(_) => {
                            self.conn.execute_batch("RELEASE item").map_err(st)
                        }
                        Delivery::Rejected(_) => self
                            .conn
                            .execute_batch("ROLLBACK TO item; RELEASE item")
                            .map_err(st)
                            .and_then(|()| self.note_wedge(item, envelope_id, relay_sender, true)),
                        Delivery::Held(e) => Err(e.clone()),
                    };
                    if let Err(e) = step {
                        held = Some(e);
                        break;
                    }
                    out.push(d);
                }
                match held {
                    Some(e) => {
                        let _ = self.conn.execute_batch("ROLLBACK");
                        all_held(e)
                    }
                    None => match fault_point("before_commit")
                        .and_then(|()| self.conn.execute_batch("COMMIT").map_err(st))
                    {
                        Ok(()) => {
                            self.truncate_wal_after_retirement();
                            out
                        }
                        Err(e) => {
                            let _ = self.conn.execute_batch("ROLLBACK");
                            all_held(e)
                        }
                    },
                }
            }
        };
        // Any outcome that returns, including a transient Held, clears the
        // in-flight mark: only interrupted processing counts.
        if let Err(e) = self.end_attempt(envelope_id) {
            return all_held(e);
        }
        outcomes
    }

    /// Start a conversation with a peer: validate its KeyPackage against the
    /// key the user chose, create the two-member group, and encrypt the first
    /// message, in one transaction. The Welcome and the first message travel
    /// together in one envelope.
    pub fn start_conversation(
        &self,
        peer_key_package: &[u8],
        peer_device_key: &[u8],
        first_plaintext: &[u8],
    ) -> Result<Started, Error> {
        self.in_tx(|| {
            let created = securecore_core::create_group_with_peer(
                &self.provider(),
                &self.identity,
                peer_key_package,
                peer_device_key,
            )?;
            self.record_group(&created.group_id)?;
            self.mark_expected(peer_device_key)?;
            let first_message = securecore_core::encrypt(
                &self.provider(),
                &self.identity,
                &created.group_id,
                first_plaintext,
            )?;
            Ok(Started {
                group_id: created.group_id,
                welcome: created.welcome,
                first_message,
                commit_len: created.commit_len,
            })
        })
    }

    /// The active conversation group with `peer_device_key`, if any.
    ///
    /// When both devices start a conversation at the same time there are two
    /// two-member groups. Both devices pick the same one, deterministically:
    /// the group created by the lower device key (the creator is leaf 0), and
    /// among those the lowest group id. The other group stays readable (late
    /// messages still decrypt) but nothing new is sent to it.
    pub fn conversation_for(&self, peer_device_key: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let own = self.identity.public_key();
        let lower: &[u8] = if own < peer_device_key {
            own
        } else {
            peer_device_key
        };
        let mut best: Option<(bool, Vec<u8>)> = None;
        for group_id in self.groups()? {
            // Only groups on the profile suite are conversations.
            if self.group_ciphersuite(&group_id)? != u16::from(CIPHERSUITE) {
                continue;
            }
            // A group chat is never a 1:1 conversation, even with two members
            // left (design §3.2).
            if self.group_info(&group_id)?.group_chat {
                continue;
            }
            let members = self.group_members(&group_id)?;
            let pair = members.len() == 2
                && members.iter().any(|m| m.as_slice() == own)
                && members.iter().any(|m| m.as_slice() == peer_device_key);
            if !pair {
                continue;
            }
            let by_lower = members.first().is_some_and(|c| c.as_slice() == lower);
            let better = match &best {
                None => true,
                Some((b_lower, b_id)) => {
                    (by_lower && !b_lower) || (by_lower == *b_lower && group_id < *b_id)
                }
            };
            if better {
                best = Some((by_lower, group_id));
            }
        }
        Ok(best.map(|(_, id)| id))
    }

    fn decide(&self, bytes: &[u8], envelope_id: &str, relay_sender: Option<&[u8]>) -> Delivery {
        match self.process_incoming_inner(bytes) {
            Ok(incoming) => {
                if let Err(e) = self.after_processed(&incoming) {
                    return Delivery::Held(e);
                }
                // The item's own inbox row first (a Commit's event before the messages it unlocks, GRP-R-9).
                // It commits with the MLS state that consumed it, or not at all: the caller
                // rolls this item's savepoint back on any later refusal (M2, one application per envelope).
                if let Err(e) = self.inbox_put(envelope_id, &incoming) {
                    return Delivery::Held(e);
                }
                let mut released = Accepted::default();
                let unlocks = match &incoming {
                    Incoming::Joined { group_id, .. } => Some(group_id),
                    Incoming::GroupChanged(c) => Some(&c.group_id),
                    _ => None,
                };
                if let Some(group_id) = unlocks {
                    if let Err(e) = self.release_held_messages(group_id, &mut released) {
                        // Roll back the join/merge too; it is redelivered.
                        return Delivery::Held(e);
                    }
                }
                Delivery::Processed(incoming, released)
            }
            Err(e @ Error::Storage(_)) => Delivery::Held(e),
            Err(Error::FutureEpoch { group_id }) => {
                // GRP-R-3: the epoch in the clear header is unauthenticated. Hold only what a current member
                // sent (per the relay), and at capacity refuse instead of blocking the queue behind it.
                let from_member = match (relay_sender, self.group_members(&group_id)) {
                    (Some(r), Ok(m)) => m.iter().any(|k| k.as_slice() == r),
                    // Without a relay-reported sender there is nothing to bound it by.
                    (None, Ok(_)) => false,
                    (_, Err(e @ Error::Storage(_))) => return Delivery::Held(e),
                    (_, Err(e)) => return Delivery::Rejected(e),
                };
                if !from_member {
                    return Delivery::Rejected(Error::Refused(
                        "future-epoch message from a non-member",
                    ));
                }
                match self.held_from_sender(relay_sender) {
                    Ok(n) if n >= MAX_PENDING_MESSAGES_PER_SENDER => {
                        return Delivery::Rejected(Error::Refused(
                            "held future-epoch messages from this sender at capacity",
                        ));
                    }
                    Ok(_) => {}
                    Err(e) => return Delivery::Held(e),
                }
                match self.hold_message(&group_id, bytes, envelope_id, relay_sender) {
                    Ok(true) => Delivery::Pending(Pending::EarlyMessage { group_id }),
                    Ok(false) => {
                        Delivery::Rejected(Error::Refused("held future-epoch messages at capacity"))
                    }
                    Err(e) => Delivery::Held(e),
                }
            }
            Err(Error::NotExpected {
                group_id,
                peers,
                key_package_ref,
                inviter,
                group_chat,
            }) if !inviter.is_empty()
                && !key_package_ref.is_empty()
                && (group_chat || peers.len() == 1) =>
            {
                // Plan M2: an invitation is held only from the relay-authenticated sender.
                if relay_sender.is_some_and(|r| r != inviter.as_slice()) {
                    return Delivery::Rejected(Error::IdentityMismatch);
                }
                match self.hold_invitation(&key_package_ref, &inviter, &group_id, bytes) {
                    Ok(true) => Delivery::Pending(Pending::Invitation { group_id, inviter }),
                    // At capacity: do not ack; the relay keeps it.
                    Ok(false) => Delivery::Held(Error::Refused(
                        "held invitations at capacity; left on the relay",
                    )),
                    Err(e) => Delivery::Held(e),
                }
            }
            Err(Error::UnknownGroup) => match securecore_core::message_group_id(bytes) {
                Some(group_id) => {
                    match self.hold_message(&group_id, bytes, envelope_id, relay_sender) {
                        Ok(true) => Delivery::Pending(Pending::EarlyMessage { group_id }),
                        Ok(false) => Delivery::Held(Error::Refused(
                            "held messages at capacity; left on the relay",
                        )),
                        Err(e) => Delivery::Held(e),
                    }
                }
                None => Delivery::Rejected(Error::UnknownGroup),
            },
            Err(e) => Delivery::Rejected(e),
        }
    }

    /// Hold an invitation. First come, first kept: an existing (KeyPackage,
    /// inviter) row is never replaced, and at most
    /// [`MAX_INVITATIONS_PER_KEY_PACKAGE`] inviters per KeyPackage are held.
    /// Returns false when refused by those bounds.
    fn hold_invitation(
        &self,
        kp_ref: &[u8],
        inviter: &[u8],
        group_id: &[u8],
        welcome: &[u8],
    ) -> Result<bool, Error> {
        self.purge_expired()?;
        let same: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM securecore_held_invitations \
                 WHERE key_package_ref = ?1 AND inviter = ?2",
                rusqlite::params![kp_ref, inviter],
                |r| r.get(0),
            )
            .map_err(st)?;
        if same > 0 {
            // Already holding this inviter's invitation on this KeyPackage.
            return Ok(true);
        }
        let per_kp: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM securecore_held_invitations WHERE key_package_ref = ?1",
                [kp_ref],
                |r| r.get(0),
            )
            .map_err(st)?;
        let total: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM securecore_held_invitations",
                [],
                |r| r.get(0),
            )
            .map_err(st)?;
        if per_kp >= MAX_INVITATIONS_PER_KEY_PACKAGE || total >= MAX_PENDING_INVITATIONS {
            return Ok(false);
        }
        self.conn
            .execute(
                "INSERT INTO securecore_held_invitations \
                 (key_package_ref, inviter, group_id, welcome, received_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![kp_ref, inviter, group_id, welcome, now_secs()],
            )
            .map_err(st)?;
        Ok(true)
    }

    /// Hold a message for a group not joined yet. Returns false when the
    /// group's bound is reached.
    fn hold_message(
        &self,
        group_id: &[u8],
        message: &[u8],
        envelope_id: &str,
        relay_sender: Option<&[u8]>,
    ) -> Result<bool, Error> {
        self.purge_expired()?;
        let per_group: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM securecore_held_messages WHERE group_id = ?1",
                [group_id],
                |r| r.get(0),
            )
            .map_err(st)?;
        let total: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM securecore_held_messages", [], |r| {
                r.get(0)
            })
            .map_err(st)?;
        if per_group >= MAX_PENDING_MESSAGES_PER_GROUP || total >= MAX_PENDING_MESSAGES {
            return Ok(false);
        }
        self.conn
            .execute(
                "INSERT INTO securecore_held_messages \
                 (group_id, message, received_at, envelope_id, relay_sender) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![group_id, message, now_secs(), envelope_id, relay_sender],
            )
            .map_err(st)?;
        Ok(true)
    }

    fn held_from_sender(&self, relay_sender: Option<&[u8]>) -> Result<i64, Error> {
        let Some(sender) = relay_sender else {
            return Ok(0);
        };
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM securecore_held_messages WHERE relay_sender = ?1",
                [sender],
                |r| r.get(0),
            )
            .map_err(st)
    }

    fn inbox_put(&self, envelope_id: &str, incoming: &Incoming) -> Result<(), Error> {
        let (group_id, sender, plaintext, kind): (&[u8], &[u8], Vec<u8>, &str) = match incoming {
            // A group this device left: still decrypted (it is a member until a Commit removes it, GRP-R-2), but
            // never shown.
            Incoming::Application { group_id, .. }
                if self.status(group_id)?.as_deref() == Some("left") =>
            {
                return Ok(());
            }
            Incoming::Application {
                group_id,
                sender,
                plaintext,
            } => (group_id, sender, plaintext.clone(), "app"),
            Incoming::Joined {
                group_id,
                members,
                inviter,
                group_chat: true,
                ai,
                ai_listening,
            } => (
                group_id,
                inviter,
                GroupEvent::Joined {
                    inviter: inviter.clone(),
                    members: members.clone(),
                    epoch: self.group_epoch(group_id)?,
                    ai_on: ai.as_ref().is_some_and(|a| a.enabled),
                    ai_listening: *ai_listening,
                }
                .encode(),
                "group",
            ),
            // A 1:1 peer's key rotation changes nothing the user sees; no event.
            Incoming::GroupChanged(c)
                if !group::group_info(&self.provider(), &c.group_id)?.group_chat =>
            {
                return Ok(());
            }
            Incoming::GroupChanged(c) => (
                &c.group_id,
                &c.committer,
                GroupEvent::Changed(c.clone()).encode(),
                "group",
            ),
            Incoming::LeaveRequested { group_id, member } => (
                group_id,
                member,
                GroupEvent::LeaveRequested {
                    member: member.clone(),
                }
                .encode(),
                "group",
            ),
            Incoming::UpdateRequested {
                group_id, member, ..
            } => (
                group_id,
                member,
                GroupEvent::UpdateRequested {
                    member: member.clone(),
                }
                .encode(),
                "group",
            ),
            Incoming::Joined { .. } => return Ok(()),
        };
        self.conn
            .execute(
                "INSERT INTO securecore_inbox \
                 (envelope_id, group_id, sender, plaintext, received_at, kind) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![envelope_id, group_id, sender, plaintext, now_secs(), kind],
            )
            .map_err(st)?;
        Ok(())
    }

    /// Bookkeeping after an incoming item was processed (inside its
    /// savepoint): a merged Commit that removed this device marks the group
    /// removed, and an own operation for an epoch that is now past is dropped
    /// (another member's Commit won the epoch).
    fn after_processed(&self, incoming: &Incoming) -> Result<(), Error> {
        if let Incoming::GroupChanged(c) = incoming {
            self.after_merge(c)?;
        }
        Ok(())
    }

    /// Bookkeeping after any merged Commit (own or another member's).
    fn after_merge(&self, c: &GroupChange) -> Result<(), Error> {
        self.conn
            .execute(
                "UPDATE securecore_groups SET wedged_by = NULL, wedged_epoch = NULL, wedged_authenticated = NULL \
                 WHERE group_id = ?1",
                [&c.group_id],
            )
            .map_err(st)?;
        let removed_self = c
            .removed
            .iter()
            .any(|k| k.as_slice() == self.identity.public_key());
        if removed_self {
            self.set_status(&c.group_id, "removed")?;
            // Delete the leaf keys of own Update proposals no Commit applied. Best effort:
            // a removal is processed even if the removed group can no longer be read.
            if let Ok(own) = self.update_rows(
                "member = ?2",
                rusqlite::params![c.group_id, self.identity.public_key()],
            ) {
                let own: Vec<_> = own.into_iter().filter_map(|(_, q)| q).collect();
                let _ = group::forget_own_update_keys(&self.provider(), &c.group_id, &own);
            }
            for table in ["securecore_group_ops", "securecore_pending_updates"] {
                self.conn
                    .execute(
                        &format!("DELETE FROM {table} WHERE group_id = ?1"),
                        [&c.group_id],
                    )
                    .map_err(st)?;
            }
            return Ok(());
        }
        // Any merged Commit cleared the proposal store (OpenMLS) and ended the epoch: no Update proposal is pending
        // or parked any more. Own Update proposals no Commit applied leave a leaf key behind: delete it.
        let own = self.update_rows(
            "member = ?2",
            rusqlite::params![c.group_id, self.identity.public_key()],
        )?;
        let own: Vec<_> = own.into_iter().filter_map(|(_, q)| q).collect();
        if !own.is_empty() {
            group::forget_own_update_keys(&self.provider(), &c.group_id, &own)?;
        }
        self.conn
            .execute(
                "DELETE FROM securecore_pending_updates WHERE group_id = ?1",
                [&c.group_id],
            )
            .map_err(st)?;
        // This device's own leaf was replaced (its UpdatePath, or its Update proposal committed by an admin).
        if c.rotated
            .iter()
            .any(|k| k.as_slice() == self.identity.public_key())
        {
            self.conn
                .execute(
                    "UPDATE securecore_groups SET pcs_rotated_at = ?2, pcs_messages = 0, pcs_gu_since = 0, pcs_gu_last = 0 \
                     WHERE group_id = ?1",
                    rusqlite::params![c.group_id, now_secs()],
                )
                .map_err(st)?;
        }
        // An own Commit or Update proposal for an epoch that is now past lost to this one: drop it (the Update
        // is proposed again by the PCS schedule, like a leave is renewed).
        self.conn
            .execute(
                "DELETE FROM securecore_group_ops WHERE group_id = ?1 AND op IN ('commit', 'update') AND epoch < ?2",
                rusqlite::params![c.group_id, i64::try_from(c.epoch).unwrap_or(i64::MAX)],
            )
            .map_err(st)?;
        // GRP-R-2: a leave lives until a merged Commit removes this device. A Commit that did not cover it
        // (it raced, or the committer had its own Commit pending) moved the epoch on and invalidated the
        // proposal: make a new one for the new epoch, to be re-sent (`pending_group_ops`).
        if self.status(&c.group_id)?.as_deref() == Some("left") {
            self.conn
                .execute(
                    "DELETE FROM securecore_group_ops WHERE group_id = ?1",
                    [&c.group_id],
                )
                .map_err(st)?;
            self.put_leave_op(&c.group_id)?;
        }
        Ok(())
    }

    fn put_leave_op(&self, group_id: &[u8]) -> Result<GroupOp, Error> {
        let proposal = group::leave(&self.provider(), &self.identity, group_id)?;
        let info = group::group_info(&self.provider(), group_id)?;
        let op = GroupOp {
            group_id: group_id.to_vec(),
            envelope_id: self.new_envelope_id()?,
            op: "leave".into(),
            epoch: info.epoch,
            message: proposal,
            welcome: None,
            members: info.members,
            added: Vec::new(),
        };
        self.put_op(&op)?;
        Ok(op)
    }

    /// Design §3.10 (DS-R-3): a Commit for this group chat's CURRENT epoch that the relay
    /// delivered (it won the relay's epoch gate) but this device refused — it violates the policy or does not
    /// process. Every honest member refuses it the same way, so the group is wedged: the relay's epoch is past every
    /// honest member and no further Commit can be accepted. Recorded (with the relay-reported sender, the suspected
    /// offender) and announced once as a durable group event; cleared by the next merged Commit. A replay is never
    /// counted: it names a past epoch.
    fn note_wedge(
        &self,
        item: &[u8],
        envelope_id: &str,
        relay_sender: Option<&[u8]>,
        probe: bool,
    ) -> Result<(), Error> {
        let (Some((epoch, 3)), Some(group_id), Some(sender)) = (
            securecore_core::message_epoch_and_type(item),
            securecore_core::message_group_id(item),
            relay_sender,
        ) else {
            return Ok(());
        };
        let info = match group::group_info(&self.provider(), &group_id) {
            Ok(i) => i,
            Err(_) => return Ok(()),
        };
        if !info.group_chat
            || !info.active
            || info.epoch != epoch
            || !info.members.iter().any(|m| m == sender)
        {
            return Ok(());
        }
        // A group made by a build before profile 0.3.1 refuses every Commit here because of its
        // parameter set, not because of the committer. It is never "wedged" (no suspect, no Repair that would remove
        // an honest member): it is marked legacy (read-only) and announced once, to be re-created by the users.
        if info.legacy {
            let changed = self
                .conn
                .execute(
                    "UPDATE securecore_groups SET status = 'legacy' WHERE group_id = ?1 \
                     AND (status IS NULL OR status = 'active')",
                    [&group_id],
                )
                .map_err(st)?;
            if changed > 0 {
                self.conn
                    .execute(
                        "INSERT INTO securecore_inbox (envelope_id, group_id, sender, plaintext, received_at, kind) \
                         VALUES (?1, ?2, ?3, ?4, ?5, 'group')",
                        rusqlite::params![envelope_id, group_id, sender, b"{\"t\":\"legacy\"}".to_vec(), now_secs()],
                    )
                    .map_err(st)?;
            }
            return Ok(());
        }
        let already: Option<i64> = self
            .conn
            .query_row(
                "SELECT wedged_epoch FROM securecore_groups WHERE group_id = ?1",
                [&group_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(st)?
            .flatten();
        if already == i64::try_from(epoch).ok() {
            return Ok(());
        }
        // Is the offender authenticated (its MLS signature verified and the Commit broke this
        // profile's policy), or only named by the relay? Probed in a savepoint that is always rolled back.
        let signed_by = if probe {
            self.conn
                .execute_batch("SAVEPOINT wedge_probe")
                .map_err(st)?;
            let s = securecore_core::refused_commit_authenticated_sender(&self.provider(), item);
            self.conn
                .execute_batch("ROLLBACK TO wedge_probe; RELEASE wedge_probe")
                .map_err(st)?;
            s
        } else {
            None
        };
        let authenticated = signed_by.as_deref() == Some(sender);
        self.conn
            .execute(
                "UPDATE securecore_groups SET wedged_by = ?2, wedged_epoch = ?3, wedged_authenticated = ?4 \
                 WHERE group_id = ?1",
                rusqlite::params![
                    group_id,
                    sender,
                    i64::try_from(epoch).unwrap_or(i64::MAX),
                    i64::from(authenticated)
                ],
            )
            .map_err(st)?;
        let event = format!(
            "{{\"t\":\"wedged\",\"epoch\":{epoch},\"by\":\"{}\",\"authenticated\":{authenticated}}}",
            hex(sender)
        );
        self.conn
            .execute(
                "INSERT INTO securecore_inbox (envelope_id, group_id, sender, plaintext, received_at, kind) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 'group')",
                rusqlite::params![envelope_id, group_id, sender, event.into_bytes(), now_secs()],
            )
            .map_err(st)?;
        Ok(())
    }

    /// Group chats this device cannot follow (wedged): an admin's re-add may replace them.
    fn wedged_groups(&self) -> Result<Vec<Vec<u8>>, Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT group_id FROM securecore_groups WHERE wedged_by IS NOT NULL")
            .map_err(st)?;
        let rows = stmt.query_map([], |r| r.get(0)).map_err(st)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(st)
    }

    /// The suspected offender of a wedged group chat and whether its Commit was authenticated (see `note_wedge`).
    pub fn group_wedge(&self, group_id: &[u8]) -> Result<Option<(Vec<u8>, bool)>, Error> {
        self.conn
            .query_row(
                "SELECT wedged_by, wedged_authenticated FROM securecore_groups WHERE group_id = ?1",
                [group_id],
                |r| Ok((r.get::<_, Option<Vec<u8>>>(0)?, r.get::<_, Option<i64>>(1)?)),
            )
            .optional()
            .map_err(st)
            .map(|row| match row {
                Some((Some(by), auth)) => Some((by, auth == Some(1))),
                _ => None,
            })
    }

    /// The suspected offender of a wedged group chat (see `note_wedge`), if any.
    pub fn group_wedged_by(&self, group_id: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        self.conn
            .query_row(
                "SELECT wedged_by FROM securecore_groups WHERE group_id = ?1",
                [group_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(st)
            .map(Option::flatten)
    }

    fn set_status(&self, group_id: &[u8], status: &str) -> Result<(), Error> {
        self.conn
            .execute(
                "UPDATE securecore_groups SET status = ?2 WHERE group_id = ?1",
                rusqlite::params![group_id, status],
            )
            .map_err(st)?;
        Ok(())
    }

    fn status(&self, group_id: &[u8]) -> Result<Option<String>, Error> {
        self.conn
            .query_row(
                "SELECT status FROM securecore_groups WHERE group_id = ?1",
                [group_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(st)
    }

    /// Decrypted application messages the app has not yet confirmed as
    /// persisted, oldest first. The app persists each, then calls
    /// [`Device::inbox_done`]; after a crash it reads them again (persisting
    /// must therefore be idempotent by `envelope_id`).
    pub fn inbox(&self) -> Result<Vec<InboxItem>, Error> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT seq, envelope_id, group_id, sender, plaintext, received_at, kind \
                 FROM securecore_inbox ORDER BY seq",
            )
            .map_err(st)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(InboxItem {
                    seq: r.get(0)?,
                    envelope_id: r.get(1)?,
                    group_id: r.get(2)?,
                    sender: r.get(3)?,
                    plaintext: r.get(4)?,
                    received_at: r.get(5)?,
                    kind: r.get(6)?,
                })
            })
            .map_err(st)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(st)
    }

    /// The app tried to apply this inbox item and could not. Returns how many
    /// times that has happened; the app gives up (and reports it) after a
    /// bound, so one poisoned item cannot be retried forever.
    pub fn inbox_attempt(&self, seq: i64) -> Result<i64, Error> {
        self.in_tx(|| {
            self.conn
                .execute(
                    "UPDATE securecore_inbox SET attempts = attempts + 1 WHERE seq = ?1",
                    [seq],
                )
                .map_err(st)?;
            self.conn
                .query_row(
                    "SELECT attempts FROM securecore_inbox WHERE seq = ?1",
                    [seq],
                    |r| r.get(0),
                )
                .optional()
                .map_err(st)
                .map(Option::unwrap_or_default)
        })
    }

    /// The app has durably persisted these inbox items: forget their plaintext.
    pub fn inbox_done(&self, seqs: &[i64]) -> Result<(), Error> {
        self.in_tx(|| {
            for seq in seqs {
                self.conn
                    .execute("DELETE FROM securecore_inbox WHERE seq = ?1", [seq])
                    .map_err(st)?;
            }
            Ok(())
        })
    }

    /// Mark a delivery in flight. Returns false if earlier processing of the
    /// same delivery was interrupted [`MAX_DELIVERY_ATTEMPTS`] times.
    fn begin_attempt(&self, envelope_id: &str) -> Result<bool, Error> {
        if envelope_id.is_empty() || envelope_id.len() > 128 {
            return Err(Error::Malformed);
        }
        // One transaction: the expiry and last-resort retirement it runs, and the attempt count, commit
        // together or not at all.
        self.in_tx(|| self.begin_attempt_in_tx(envelope_id))
    }

    fn begin_attempt_in_tx(&self, envelope_id: &str) -> Result<bool, Error> {
        self.purge_expired()?;
        let unfinished: i64 = self
            .conn
            .query_row(
                "SELECT unfinished FROM securecore_deliveries_in_flight WHERE envelope_id = ?1",
                [envelope_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(st)?
            .unwrap_or(0);
        if unfinished >= MAX_DELIVERY_ATTEMPTS {
            return Ok(false);
        }
        self.conn
            .execute(
                "INSERT INTO securecore_deliveries_in_flight (envelope_id, unfinished, updated_at) \
                 VALUES (?1, 1, ?2) ON CONFLICT(envelope_id) DO UPDATE SET \
                 unfinished = unfinished + 1, updated_at = ?2",
                rusqlite::params![envelope_id, now_secs()],
            )
            .map_err(st)?;
        Ok(true)
    }

    fn end_attempt(&self, envelope_id: &str) -> Result<(), Error> {
        self.conn
            .execute(
                "DELETE FROM securecore_deliveries_in_flight WHERE envelope_id = ?1",
                [envelope_id],
            )
            .map_err(st)?;
        Ok(())
    }

    /// The expected peer device keys.
    pub fn expected_peers(&self) -> Result<Vec<Vec<u8>>, Error> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT device_key FROM securecore_expected_peers ORDER BY added_at, device_key",
            )
            .map_err(st)?;
        let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0)).map_err(st)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(st)
    }

    /// Generate this device's next last-resort KeyPackage (to publish in place
    /// of the current one). See [`Device::new_last_resort_key_package_with_ref`],
    /// which also returns the reference [`Device::mark_last_resort_published`]
    /// needs; without it the publish can only be confirmed by
    /// [`Device::pending_last_resort_key_packages`].
    pub fn new_last_resort_key_package(&self) -> Result<Vec<u8>, Error> {
        Ok(self.new_last_resort_key_package_with_ref()?.key_package)
    }

    /// Generate this device's next last-resort KeyPackage, with the reference
    /// to pass to [`Device::mark_last_resort_published`].
    ///
    /// Creating it replaces nothing: until the app confirms it is published,
    /// peers can still only fetch the current one, so every confirmed one is
    /// kept. If publishing fails, publish the same bytes again rather than
    /// creating another one ([`Device::last_resort_key_package`] returns them,
    /// also after a restart). At most
    /// [`MAX_UNCONFIRMED_LAST_RESORT_KEY_PACKAGES`] are kept unconfirmed:
    /// creating one more retires the oldest unconfirmed one at once (never a
    /// confirmed one), so a Welcome to it can no longer be joined.
    pub fn new_last_resort_key_package_with_ref(&self) -> Result<LastResortKeyPackage, Error> {
        self.in_tx(|| {
            self.adopt_untracked_last_resort()?;
            loop {
                let oldest: Option<(i64, Vec<u8>)> = self
                    .conn
                    .query_row(
                        "SELECT COUNT(*), (SELECT key_package_ref FROM securecore_last_resort_key_packages \
                         WHERE publish_seq IS NULL AND superseded_at IS NULL ORDER BY id LIMIT 1) \
                         FROM securecore_last_resort_key_packages \
                         WHERE publish_seq IS NULL AND superseded_at IS NULL",
                        [],
                        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<Vec<u8>>>(1)?)),
                    )
                    .map_err(st)
                    .map(|(n, oldest)| oldest.map(|o| (n, o)))?;
                match oldest {
                    Some((n, kp_ref)) if n >= MAX_UNCONFIRMED_LAST_RESORT_KEY_PACKAGES => {
                        self.retire_one_last_resort(&kp_ref)?;
                    }
                    _ => break,
                }
            }
            let kp = securecore_core::new_last_resort_key_package_with_ref(
                &self.provider(),
                &self.identity,
            )?;
            self.conn
                .execute(
                    "INSERT INTO securecore_last_resort_key_packages \
                     (key_package_ref, not_after, created_at, published_at, publish_seq, superseded_at) \
                     VALUES (?1, ?2, ?3, NULL, NULL, NULL)",
                    rusqlite::params![
                        kp.key_package_ref,
                        i64::try_from(kp.not_after).unwrap_or(i64::MAX),
                        now_secs()
                    ],
                )
                .map_err(st)?;
            self.retire_fail_safe(|| self.retire_last_resort(false))?;
            Ok(LastResortKeyPackage {
                key_package: kp.message,
                key_package_ref: kp.key_package_ref,
            })
        })
    }

    /// The `MLSMessage` bytes of the tracked last-resort KeyPackage
    /// `key_package_ref`, exactly as [`Device::new_last_resort_key_package_with_ref`]
    /// returned them (to publish the same one again, for example after a
    /// restart). `None` once it is retired, or if this store does not track it.
    pub fn last_resort_key_package(
        &self,
        key_package_ref: &[u8],
    ) -> Result<Option<Vec<u8>>, Error> {
        let tracked: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM securecore_last_resort_key_packages WHERE key_package_ref = ?1",
                [key_package_ref],
                |r| r.get(0),
            )
            .optional()
            .map_err(st)?;
        if tracked.is_none() {
            return Ok(None);
        }
        securecore_core::stored_key_package_message(&self.provider(), key_package_ref)
    }

    /// The last-resort KeyPackages created but not yet confirmed published,
    /// oldest first (at most [`MAX_UNCONFIRMED_LAST_RESORT_KEY_PACKAGES`]).
    pub fn pending_last_resort_key_packages(&self) -> Result<Vec<LastResortKeyPackage>, Error> {
        let refs: Vec<Vec<u8>> = {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT key_package_ref FROM securecore_last_resort_key_packages \
                     WHERE publish_seq IS NULL AND superseded_at IS NULL ORDER BY id",
                )
                .map_err(st)?;
            let rows = stmt.query_map([], |r| r.get(0)).map_err(st)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(st)?
        };
        let mut out = Vec::with_capacity(refs.len());
        for kp_ref in refs {
            if let Some(key_package) =
                securecore_core::stored_key_package_message(&self.provider(), &kp_ref)?
            {
                out.push(LastResortKeyPackage {
                    key_package,
                    key_package_ref: kp_ref,
                });
            }
        }
        Ok(out)
    }

    /// The app has published the last-resort KeyPackage `key_package_ref`
    /// (from [`Device::new_last_resort_key_package_with_ref`]) and the relay
    /// confirmed it. Call it in the order the relay confirmed the publishes:
    /// the latest confirmed one is the current one, whatever order they were
    /// created in. Every other confirmed one counts as replaced from now:
    /// their private init and encryption keys are deleted once
    /// [`LAST_RESORT_GRACE_SECONDS`] have passed (at the next sweep after
    /// that), so a Welcome to one of them still joins meanwhile. One created
    /// but not confirmed is never replaced by a confirmation (its publish may
    /// still be confirmed later); only [`MAX_UNCONFIRMED_LAST_RESORT_KEY_PACKAGES`]
    /// bounds those.
    ///
    /// Calling it again for one already confirmed changes nothing. A reference
    /// this store does not track (or no longer does), or one already replaced,
    /// is refused. Returns how many were retired by the sweep it runs.
    pub fn mark_last_resort_published(&self, key_package_ref: &[u8]) -> Result<u32, Error> {
        self.in_tx(|| {
            self.adopt_untracked_last_resort()?;
            let row: Option<(i64, Option<i64>, Option<i64>)> = self
                .conn
                .query_row(
                    "SELECT id, publish_seq, superseded_at FROM securecore_last_resort_key_packages \
                     WHERE key_package_ref = ?1",
                    [key_package_ref],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(st)?;
            let Some((id, publish_seq, superseded_at)) = row else {
                return Err(Error::Refused("unknown last-resort KeyPackage"));
            };
            if superseded_at.is_some() {
                return Err(Error::Refused("last-resort KeyPackage already replaced"));
            }
            if publish_seq.is_none() {
                let now = now_secs();
                self.conn
                    .execute(
                        "UPDATE securecore_last_resort_key_packages SET published_at = ?1, \
                         publish_seq = (SELECT COALESCE(MAX(publish_seq), 0) + 1 \
                         FROM securecore_last_resort_key_packages) WHERE id = ?2",
                        rusqlite::params![now, id],
                    )
                    .map_err(st)?;
                // Every other confirmed one; never one that is not confirmed.
                self.conn
                    .execute(
                        "UPDATE securecore_last_resort_key_packages SET superseded_at = ?1 \
                         WHERE id != ?2 AND publish_seq IS NOT NULL AND superseded_at IS NULL",
                        rusqlite::params![now, id],
                    )
                    .map_err(st)?;
            }
            self.retire_fail_safe(|| self.retire_last_resort(false))
        })
    }

    /// Delete now the private keys of every last-resort KeyPackage that has
    /// been replaced by a newer confirmed one ([`Device::mark_last_resort_published`]),
    /// without waiting for the grace period (for example after a suspected
    /// compromise, together with publishing a new one). A Welcome to a retired
    /// KeyPackage can no longer be joined, and invitations held for it are
    /// dropped. The current one, and ones not yet confirmed, are kept, even
    /// when expired: publish a new one and confirm it first to retire it.
    /// Returns how many were retired; calling it again retires nothing more.
    /// An error is returned (unlike the retirement that runs by itself).
    pub fn retire_superseded_last_resort_key_packages(&self) -> Result<u32, Error> {
        let n = self.in_tx(|| self.retire_last_resort(true))?;
        self.last_resort_error.replace(None);
        Ok(n)
    }

    /// Retire the replaced last-resort KeyPackages whose grace period is over
    /// (replaced at least [`LAST_RESORT_GRACE_SECONDS`] ago). Runs by itself on
    /// open and with other calls; apps may also call it periodically, and
    /// should after [`Device::last_resort_retirement_error`] reported one.
    /// Returns how many were retired, or the error.
    pub fn sweep_last_resort_key_packages(&self) -> Result<u32, Error> {
        let n = self.in_tx(|| self.retire_last_resort(false))?;
        self.last_resort_error.replace(None);
        Ok(n)
    }

    /// The error of the last retirement that ran by itself (on open, or with
    /// another call) and failed, until one succeeds. Such a failure never fails
    /// the call or the open: everything that retirement had done is rolled
    /// back, so the keys it was deleting are kept (and still due), and it is
    /// retried with the next call, the next sweep and the next open.
    pub fn last_resort_retirement_error(&self) -> Option<Error> {
        self.last_resort_error.borrow().clone()
    }

    /// Run a retirement that runs by itself inside a savepoint of the caller's transaction. On failure it is
    /// rolled back (nothing deleted, the WAL flag not set), the error is kept for
    /// [`Device::last_resort_retirement_error`], and the caller goes on (0 retired).
    fn retire_fail_safe(&self, f: impl FnOnce() -> Result<u32, Error>) -> Result<u32, Error> {
        self.conn
            .execute_batch("SAVEPOINT last_resort_retire")
            .map_err(st)?;
        match f() {
            Ok(n) => {
                self.conn
                    .execute_batch("RELEASE last_resort_retire")
                    .map_err(st)?;
                self.last_resort_error.replace(None);
                Ok(n)
            }
            Err(e) => {
                // If the savepoint cannot be rolled back, the caller's transaction fails instead.
                self.conn
                    .execute_batch("ROLLBACK TO last_resort_retire; RELEASE last_resort_retire")
                    .map_err(|_| e.clone())?;
                self.last_resort_error.replace(Some(e));
                Ok(0)
            }
        }
    }

    /// Delete the private bundle of each due last-resort KeyPackage ([`Device::retire_one_last_resort`]).
    /// Only replaced ones are ever due. Must run inside the caller's transaction, so an interrupted retirement
    /// leaves nothing half done, and a repeated one finds nothing more to do; after the commit the WAL is
    /// truncated ([`Device::truncate_wal_after_retirement`]).
    ///
    /// Clock: a time recorded in the future (the clock was set back since) is moved to now, so a backward
    /// jump only lengthens the grace period. A forward jump can shorten the grace of already replaced ones;
    /// it never makes the current one due.
    fn retire_last_resort(&self, immediate: bool) -> Result<u32, Error> {
        if self.conn.is_autocommit() {
            return Err(Error::Storage(
                "last-resort retirement outside a transaction".into(),
            ));
        }
        let now = now_secs();
        for column in ["created_at", "published_at", "superseded_at"] {
            self.conn
                .execute(
                    &format!(
                        "UPDATE securecore_last_resort_key_packages SET {column} = ?1 WHERE {column} > ?1"
                    ),
                    [now],
                )
                .map_err(st)?;
        }
        let cutoff = now.saturating_sub(LAST_RESORT_GRACE_SECONDS);
        let due: Vec<Vec<u8>> = {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT key_package_ref FROM securecore_last_resort_key_packages \
                     WHERE superseded_at IS NOT NULL AND (?1 OR superseded_at <= ?2) \
                     ORDER BY id",
                )
                .map_err(st)?;
            let rows = stmt
                .query_map(rusqlite::params![immediate, cutoff], |r| r.get(0))
                .map_err(st)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(st)?
        };
        let mut retired: u32 = 0;
        for kp_ref in due {
            self.retire_one_last_resort(&kp_ref)?;
            retired = retired.saturating_add(1);
        }
        Ok(retired)
    }

    /// Delete the private bundle of the last-resort KeyPackage `kp_ref` through the OpenMLS storage API (a
    /// real `DELETE` of its row; with `secure_delete` its bytes are overwritten in the database pages), drop
    /// the invitations held for it, then its tracking row, and record (in the same transaction) that the WAL
    /// must be truncated: the flag gets a fresh token, so a truncation that started before this commit (on
    /// another connection) cannot clear it.
    fn retire_one_last_resort(&self, kp_ref: &[u8]) -> Result<(), Error> {
        if self.conn.is_autocommit() {
            return Err(Error::Storage(
                "last-resort retirement outside a transaction".into(),
            ));
        }
        securecore_core::delete_key_package(&self.provider(), kp_ref)?;
        if securecore_core::has_key_package(&self.provider(), kp_ref)? {
            return Err(Error::Storage(
                "retired last-resort KeyPackage still stored".into(),
            ));
        }
        fault_point("last_resort_retire")?;
        self.conn
            .execute(
                "DELETE FROM securecore_held_invitations WHERE key_package_ref = ?1",
                [kp_ref],
            )
            .map_err(st)?;
        self.conn
            .execute(
                "DELETE FROM securecore_last_resort_key_packages WHERE key_package_ref = ?1",
                [kp_ref],
            )
            .map_err(st)?;
        self.conn
            .execute(
                "INSERT OR REPLACE INTO securecore_meta (k, v) VALUES (?1, randomblob(16))",
                [WAL_TRUNCATE_PENDING],
            )
            .map_err(st)?;
        self.wal_dirty.set(true);
        Ok(())
    }

    /// After a committed transaction, while a WAL truncation is pending (the flag a retirement wrote):
    /// `PRAGMA wal_checkpoint(TRUNCATE)`, which copies the committed pages (the zeroed ones among them) into
    /// the database file and truncates the WAL, so it no longer holds copies of the deleted keys. Only then is
    /// the flag deleted, and only if it still holds the token read before the checkpoint (compare-and-delete):
    /// a retirement another connection committed after that read replaced the token, and its duty stays. After
    /// the delete the WAL is truncated once more (that delete wrote to it); if that fails, the WAL holds only
    /// the delete's frame and frames committed later, and a later retirement among them set the flag again.
    /// Best effort, never fails the call: while another connection is reading, SQLite cannot truncate; the flag
    /// stays and the next transaction, or the next open, retries it. A crash before it also leaves the flag.
    fn truncate_wal_after_retirement(&self) {
        if !self.wal_dirty.get() || !self.conn.is_autocommit() {
            return;
        }
        let token = self
            .conn
            .query_row(
                "SELECT v FROM securecore_meta WHERE k = ?1",
                [WAL_TRUNCATE_PENDING],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional();
        let token = match token {
            // Rolled back (or done by an earlier call): nothing to do.
            Ok(None) => {
                self.wal_dirty.set(false);
                return;
            }
            Ok(Some(token)) => token,
            // Unknown: keep the duty, retry after the next transaction.
            Err(_) => return,
        };
        let _ = fault_point("before_wal_truncate");
        let _ = self
            .conn
            .busy_timeout(std::time::Duration::from_millis(100));
        let checkpoint = || {
            self.conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                    r.get::<_, i64>(0)
                })
                .is_ok_and(|b| b == 0)
        };
        // Exactly one row deleted: the duty was still the one this checkpoint discharged. None: another
        // connection's retirement replaced the token after the read above; its duty stays (retried after this
        // connection's next transaction too).
        if checkpoint()
            && fault_point("after_wal_checkpoint").is_ok()
            && self
                .conn
                .execute(
                    "DELETE FROM securecore_meta WHERE k = ?1 AND v = ?2",
                    rusqlite::params![WAL_TRUNCATE_PENDING, token],
                )
                .is_ok_and(|n| n == 1)
        {
            // The delete above wrote one more frame (no key material): truncate that too.
            let _ = checkpoint();
            self.wal_dirty.set(false);
        }
        let _ = self.conn.busy_timeout(std::time::Duration::from_secs(5));
    }

    /// Once per store: track the last-resort KeyPackages created before this store tracked them. They are found
    /// by decoding the storage provider's own rows (OpenMLS has no API to list KeyPackages) and kept only when
    /// OpenMLS itself finds the bundle under the recomputed reference (same reference, current provider
    /// version). Which of them peers can fetch is unknown, so all of them count as confirmed and none as
    /// replaced: they are replaced together when a newer one is confirmed published.
    fn adopt_untracked_last_resort(&self) -> Result<(), Error> {
        let done: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM securecore_meta WHERE k = ?1",
                [LAST_RESORT_ADOPTED],
                |r| r.get(0),
            )
            .optional()
            .map_err(st)?;
        if done.is_some() {
            return Ok(());
        }
        let blobs: Vec<Vec<u8>> = {
            let mut stmt = self
                .conn
                .prepare("SELECT key_package FROM openmls_key_packages")
                .map_err(st)?;
            let rows = stmt.query_map([], |r| r.get(0)).map_err(st)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(st)?
        };
        let provider = self.provider();
        let mut found = Vec::new();
        for blob in blobs {
            // A row that does not decode is left as it is (OpenMLS reads bundles only by ref, so it is as harmless
            // as before); it must never make the store fail to open.
            let Ok(bundle) = JsonCodec::from_slice::<openmls::prelude::KeyPackageBundle>(&blob)
            else {
                continue;
            };
            let Ok(kp) = securecore_core::stored_key_package(&provider, bundle) else {
                continue;
            };
            if kp.last_resort
                && securecore_core::has_key_package(&provider, &kp.key_package_ref).unwrap_or(false)
            {
                found.push(kp);
            }
        }
        // Oldest first, so the ids follow creation as far as the lifetimes tell.
        found.sort_by(|a, b| {
            (a.not_before, &a.key_package_ref).cmp(&(b.not_before, &b.key_package_ref))
        });
        let now = now_secs();
        for kp in &found {
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO securecore_last_resort_key_packages \
                     (key_package_ref, not_after, created_at, published_at, publish_seq, superseded_at) \
                     VALUES (?1, ?2, ?3, ?3, (SELECT COALESCE(MAX(publish_seq), 0) + 1 \
                     FROM securecore_last_resort_key_packages), NULL)",
                    rusqlite::params![
                        kp.key_package_ref,
                        i64::try_from(kp.not_after).unwrap_or(i64::MAX),
                        now
                    ],
                )
                .map_err(st)?;
        }
        self.conn
            .execute(
                "INSERT INTO securecore_meta (k, v) VALUES (?1, X'01')",
                [LAST_RESORT_ADOPTED],
            )
            .map_err(st)?;
        Ok(())
    }

    /// Generate `count` KeyPackages (at most 100 per call).
    pub fn new_key_packages(&self, count: u32) -> Result<Vec<Vec<u8>>, Error> {
        if count > 100 {
            return Err(Error::TooLarge);
        }
        self.in_tx(|| {
            (0..count)
                .map(|_| securecore_core::new_key_package(&self.provider(), &self.identity))
                .collect()
        })
    }

    fn record_group(&self, group_id: &[u8]) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO securecore_groups (group_id, created_at, pcs_rotated_at) VALUES (?1, ?2, ?2)",
                rusqlite::params![group_id, now_secs()],
            )
            .map_err(st)?;
        Ok(())
    }

    /// Create a group with the peer whose KeyPackage was fetched for
    /// `peer_device_key`; returns the group id and the Welcome to deliver.
    pub fn create_group_with_peer(
        &self,
        peer_key_package: &[u8],
        peer_device_key: &[u8],
    ) -> Result<securecore_core::CreatedGroup, Error> {
        self.in_tx(|| {
            let created = securecore_core::create_group_with_peer(
                &self.provider(),
                &self.identity,
                peer_key_package,
                peer_device_key,
            )?;
            self.record_group(&created.group_id)?;
            // Having started a conversation with this device (its KeyPackage
            // validated against the key the user chose) makes it expected.
            self.mark_expected(peer_device_key)?;
            Ok(created)
        })
    }

    /// Process one message from the delivery service.
    /// One transaction: nothing is stored if it fails.
    pub fn process_incoming(&self, bytes: &[u8]) -> Result<Incoming, Error> {
        self.in_tx(|| self.process_incoming_inner(bytes))
    }

    fn process_incoming_inner(&self, bytes: &[u8]) -> Result<Incoming, Error> {
        // GRP-R-6 / DELTA-3: content from before a merged removal is NOT refused here. Refusing it lost honest
        // messages (a committer merges its own removal before its inbound queue reaches messages the relay accepted
        // earlier) and protected nothing: the removed member could read that content at the relay anyway. What
        // closes it is the relay's epoch gate on `gsend` (only content at the current epoch is accepted).
        let expected = self.expected_peers()?;
        let wedged = self.wedged_groups()?;
        let incoming = match securecore_core::process_incoming_replacing(
            &self.provider(),
            &self.identity,
            bytes,
            &expected,
            &wedged,
        ) {
            Ok(incoming) => incoming,
            Err(e) => self.retry_with_parked(bytes, &expected)?.ok_or(e)?,
        };
        if let Incoming::UpdateRequested {
            group_id,
            member,
            proposal_ref,
        } = &incoming
        {
            // A row that exists already keeps its arrival time and order; it is pending again (the
            // proposal is back in the OpenMLS store), so expiry can park it again.
            self.conn
                .execute(
                    "INSERT INTO securecore_pending_updates (group_id, proposal_ref, member, received_at) \
                     VALUES (?1, ?2, ?3, ?4) ON CONFLICT(group_id, proposal_ref) DO UPDATE SET parked = 0",
                    rusqlite::params![group_id, proposal_ref, member, now_secs()],
                )
                .map_err(st)?;
        }
        if let Incoming::Joined { group_id, .. } = &incoming {
            self.record_group(group_id)?;
            // Added again after a removal or leave (GRP-R-5): a fresh membership.
            self.conn
                .execute(
                    "UPDATE securecore_groups SET status = 'active', min_epoch = 0, wedged_by = NULL, wedged_epoch = NULL, \
                     wedged_authenticated = NULL, pcs_rotated_at = ?2, \
                     pcs_messages = 0, pcs_last_attempt = 0, pcs_gu_since = 0, pcs_gu_last = 0 WHERE group_id = ?1",
                    // The joined leaf may be up to 30 days old (its KeyPackage): due about a day after joining.
                    rusqlite::params![
                        group_id,
                        now_secs().saturating_sub(
                            i64::try_from(pcs::SELF_UPDATE_MAX_AGE_SECONDS - pcs::SELF_UPDATE_AFTER_JOIN_SECONDS)
                                .unwrap_or_default()
                        )
                    ],
                )
                .map_err(st)?;
            // Rows of an earlier membership (its removal Commit may never have reached this device) belong to an
            // old epoch; their own leaf keys are dead too.
            let own: Vec<_> = self
                .update_rows(
                    "member = ?2",
                    rusqlite::params![group_id, self.identity.public_key()],
                )?
                .into_iter()
                .filter_map(|(_, q)| q)
                .collect();
            group::forget_update_keys(&self.provider(), &own)?;
            self.conn
                .execute(
                    "DELETE FROM securecore_pending_updates WHERE group_id = ?1",
                    [group_id],
                )
                .map_err(st)?;
        }
        Ok(incoming)
    }

    /// Encrypt an application message for a group.
    pub fn encrypt(&self, group_id: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        self.in_tx(|| {
            self.require_active(group_id)?;
            // An Update proposal no Commit covered in time no longer blocks sending.
            self.park_updates_older_than(
                group_id,
                u64::try_from(now_secs()).unwrap_or_default(),
                pcs::UPDATE_PROPOSAL_EXPIRY_SECONDS,
            )?;
            // Nothing is sent while an own Commit waits for the relay: a
            // message written after "remove C" must not be readable by C
            // (OpenMLS would still encrypt it at the old epoch).
            if self.pending_commit_for(group_id)? {
                return Err(Error::Refused(
                    "a membership change is waiting for the relay",
                ));
            }
            let out =
                securecore_core::encrypt(&self.provider(), &self.identity, group_id, plaintext)?;
            // One more own message since the last rotation of the own leaf (saturating).
            self.conn
                .execute(
                    "UPDATE securecore_groups SET pcs_messages = MIN(pcs_messages + 1, 9223372036854775806) \
                     WHERE group_id = ?1",
                    [group_id],
                )
                .map_err(st)?;
            Ok(out)
        })
    }

    /// This device's own-leaf state in a group (when it last rotated, own messages since).
    pub fn own_leaf_state(&self, group_id: &[u8]) -> Result<pcs::OwnLeaf, Error> {
        let (created, rotated, messages): (i64, i64, i64) = self
            .conn
            .query_row(
                "SELECT created_at, pcs_rotated_at, pcs_messages FROM securecore_groups WHERE group_id = ?1",
                [group_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(st)?
            .ok_or(Error::Refused("unknown group"))?;
        let at = if rotated > 0 { rotated } else { created };
        Ok(pcs::OwnLeaf {
            rotated_at_s: u64::try_from(at).unwrap_or_default(),
            messages_since: u64::try_from(messages).unwrap_or_default(),
        })
    }

    /// Whether 1:1 conversations rotate their leaf. OFF by default: two peers rotating in the same epoch would
    /// split a conversation for good unless the relay epoch-gates 1:1 Commits (`gcreate kind:"direct"`).
    /// The app turns it on once its relay does.
    pub fn set_direct_rotation(&self, enabled: bool) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT INTO securecore_meta (k, v) VALUES ('pcs_direct_rotation', ?1) \
                 ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                [if enabled { &b"1"[..] } else { &b"0"[..] }],
            )
            .map_err(st)?;
        Ok(())
    }

    fn direct_rotation_enabled(&self) -> Result<bool, Error> {
        let v: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT v FROM securecore_meta WHERE k = 'pcs_direct_rotation'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(st)?;
        Ok(v.as_deref() == Some(&b"1"[..]))
    }

    /// Post-compromise security: if this device's own leaf in `group_id` is due for rotation at `now_s`, make
    /// the path-only self-update Commit and return it as the operation to send — exactly like
    /// [`Device::group_self_update`] (two-phase: merged on the relay's accept, re-sent after a crash).
    ///
    /// `None` when: not due ([`pcs::self_update_due`], with this device's fixed jitter on the age trigger); an own
    /// Commit is already waiting; the last attempt was less than [`pcs::SELF_UPDATE_RETRY_SECONDS`] ago; the
    /// conversation is inactive; or a 1:1 while [`Device::set_direct_rotation`] is off. In a group chat a member that
    /// is not an effective admin gets an `update` op (an Update proposal, option C') instead of a Commit, until its
    /// 48 h fallback is due.
    /// Call it after start-up/connect and after a send; NOT before one, since sending waits while an own Commit is
    /// pending.
    pub fn self_update_if_due(
        &self,
        group_id: &[u8],
        now_s: u64,
    ) -> Result<Option<GroupOp>, Error> {
        self.in_tx(|| {
            if self.status(group_id)?.as_deref() != Some("active") {
                return Ok(None);
            }
            let info = group::group_info(&self.provider(), group_id)?;
            let member_only = info.group_chat
                && !info.effective_admins.iter().any(|k| k.as_slice() == self.identity.public_key());
            if !info.group_chat && !self.direct_rotation_enabled()? {
                return Ok(None);
            }
            // Never in a group made under an earlier profile: a legacy group chat takes no Commit, and a peer on that
            // profile (e.g. core rc5) refuses every 1:1 Commit, which would split the conversation.
            if info.legacy || !info.current_profile {
                return Ok(None);
            }
            let last: i64 = self
                .conn
                .query_row(
                    "SELECT pcs_last_attempt FROM securecore_groups WHERE group_id = ?1",
                    [group_id],
                    |r| r.get(0),
                )
                .map_err(st)?;
            let last = u64::try_from(last).unwrap_or_default();
            // A clock that moved back before the last attempt does not hold the schedule.
            if last > 0 && now_s >= last && now_s < last.saturating_add(pcs::SELF_UPDATE_RETRY_SECONDS) {
                return Ok(None);
            }
            let mut leaf = self.own_leaf_state(group_id)?;
            leaf.rotated_at_s = leaf
                .rotated_at_s
                .saturating_add(pcs::jitter_seconds(self.identity.public_key(), group_id));
            let pending = self.pending_commit_for(group_id)?;
            match pcs::self_update_due(leaf, now_s, pending) {
                pcs::Due::ByAge | pcs::Due::ByCount => {
                    self.conn
                        .execute(
                            "UPDATE securecore_groups SET pcs_last_attempt = ?2 WHERE group_id = ?1",
                            rusqlite::params![group_id, i64::try_from(now_s).unwrap_or(i64::MAX)],
                        )
                        .map_err(st)?;
                    if member_only && !self.update_fallback_ready(group_id, now_s)? {
                        // Option C': propose; an online admin commits it (the relay refuses it with no admin online).
                        // Also right before the fallback when the last proposal is stale: the relay accepts the
                        // fallback only from a member still asking (latest `gu` within 2 h).
                        return Ok(Some(self.put_update_op(group_id, now_s)?));
                    }
                    // An admin (or a member whose proposals found no admin for 48 h: the relay's fallback) commits a
                    // path-only rotation itself.
                    self.prepare_own_commit(group_id)?;
                    Ok(Some(self.commit_op(group::self_update(
                        &self.provider(),
                        &self.identity,
                        group_id,
                    )?)?))
                }
                pcs::Due::No | pcs::Due::Deferred => Ok(None),
            }
        })
    }

    /// A member whose Update proposals were refused (no effective admin online) for at least
    /// [`pcs::UPDATE_FALLBACK_SECONDS`] may commit a path-only rotation itself; the relay applies the same rule.
    /// The relay accepts that Commit only while the member is still asking: its latest `gu` within 2 h.
    /// So the fallback is used only when this device's last proposal is younger than
    /// [`pcs::UPDATE_FALLBACK_REFRESH_SECONDS`]; otherwise it proposes once more first.
    fn update_fallback_ready(&self, group_id: &[u8], now_s: u64) -> Result<bool, Error> {
        let (since, last): (i64, i64) = self
            .conn
            .query_row(
                "SELECT pcs_gu_since, pcs_gu_last FROM securecore_groups WHERE group_id = ?1",
                [group_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(st)?;
        let (mut since, last) = (
            u64::try_from(since).unwrap_or_default(),
            u64::try_from(last).unwrap_or_default(),
        );
        if since > now_s {
            // Recorded under a clock that ran ahead: start the 48 h from now instead.
            since = now_s;
            self.conn
                .execute(
                    "UPDATE securecore_groups SET pcs_gu_since = ?2 WHERE group_id = ?1",
                    rusqlite::params![group_id, i64::try_from(now_s).unwrap_or(i64::MAX)],
                )
                .map_err(st)?;
        }
        Ok(since > 0
            && now_s >= since.saturating_add(pcs::UPDATE_FALLBACK_SECONDS)
            && now_s >= last
            && now_s < last.saturating_add(pcs::UPDATE_FALLBACK_REFRESH_SECONDS))
    }

    ///  OpenMLS builds every own Commit over the whole proposal store. Before one:
    /// - an effective admin commits EVERY pending Update (the relay relies on it: the relay turns the `gu`
    ///   rows of the epoch into ordinary rows and resets their senders' clocks when it accepts the Commit), except
    ///   that MLS allows one Update per leaf, so only the newest pending Update of each member stays; members that
    ///   parked one already put it back for the Commit ([`Device::retry_with_parked`]);
    /// - any other member parks them all (only an admin may commit them, so they would make the core refuse the
    ///   member's own Commit).
    fn prepare_own_commit(&self, group_id: &[u8]) -> Result<(), Error> {
        let info = group::group_info(&self.provider(), group_id)?;
        let admin = info
            .effective_admins
            .iter()
            .any(|k| k.as_slice() == self.identity.public_key());
        if admin {
            // Put back the newest parked Update of each other member that has nothing newer pending (it was parked
            // here after 120 s, but the member is still waiting for it): the Commit then really covers every
            // member that asked, as the relay assumes.
            let back = self.update_rows(
                "parked = 1 AND member != ?2 AND NOT EXISTS (SELECT 1 FROM securecore_pending_updates AS n \
                 WHERE n.group_id = securecore_pending_updates.group_id \
                 AND n.member = securecore_pending_updates.member \
                 AND (n.parked = 0 OR (n.received_at, n.rowid) > \
                 (securecore_pending_updates.received_at, securecore_pending_updates.rowid)))",
                rusqlite::params![group_id, self.identity.public_key()],
            )?;
            let mut restore = Vec::new();
            for (r, q) in back {
                if let Some(q) = q {
                    restore.push(q);
                    self.conn
                        .execute(
                            "UPDATE securecore_pending_updates SET parked = 0 \
                             WHERE group_id = ?1 AND proposal_ref = ?2",
                            rusqlite::params![group_id, r],
                        )
                        .map_err(st)?;
                }
            }
            group::restore_proposals(&self.provider(), group_id, restore)?;
            self.park_updates_where(
                group_id,
                "EXISTS (SELECT 1 FROM securecore_pending_updates AS n WHERE n.group_id = \
                 securecore_pending_updates.group_id AND n.member = securecore_pending_updates.member \
                 AND n.parked = 0 AND (n.received_at, n.rowid) > \
                 (securecore_pending_updates.received_at, securecore_pending_updates.rowid))",
                [group_id],
            )
        } else {
            self.park_updates_where(group_id, "1", rusqlite::params![group_id])
        }
    }

    /// Rows of `securecore_pending_updates` of the group bound to `?1` that match `cond`: ref and stored proposal.
    fn update_rows(
        &self,
        cond: &str,
        params: impl rusqlite::Params,
    ) -> Result<Vec<UpdateRow>, Error> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT proposal_ref, proposal FROM securecore_pending_updates WHERE group_id = ?1 AND {cond}"
            ))
            .map_err(st)?;
        let rows = stmt
            .query_map(params, |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<Vec<u8>>>(1)?))
            })
            .map_err(st)?;
        let rows = rows.collect::<Result<Vec<_>, _>>().map_err(st)?;
        // A blob that no longer decodes (e.g. an OpenMLS format change) counts as missing: it must never fail a
        // merge, a send or a delivery. Such a row is deleted with the epoch.
        Ok(rows
            .into_iter()
            .map(|(r, q)| (r, q.and_then(|b| serde_json::from_slice(&b).ok())))
            .collect())
    }

    /// An incoming message failed while this group has parked Update proposals: if it is a Commit that references
    /// one of them (an admin's Commit that reached this device after it parked the proposal),
    /// put them back and process it once more. Kept only if that merges a Commit; otherwise everything
    /// is rolled back and the original error stands.
    fn retry_with_parked(
        &self,
        bytes: &[u8],
        expected: &[Vec<u8>],
    ) -> Result<Option<Incoming>, Error> {
        // Only a Commit for this device's current epoch can reference a parked proposal
        // (anything else would pay a restore and a second processing for nothing).
        let Some(group_id) = securecore_core::message_group_id(bytes) else {
            return Ok(None);
        };
        // Storage errors propagate: the delivery is then Held and redelivered, never
        // acked as Rejected. Any other failure of the retry keeps the original error.
        let current = match securecore_core::group_epoch(&self.provider(), &group_id) {
            Ok(epoch) => epoch,
            Err(e @ Error::Storage(_)) => return Err(e),
            Err(_) => return Ok(None),
        };
        if securecore_core::message_epoch_and_type(bytes) != Some((current, 3)) {
            return Ok(None);
        }
        let parked: Vec<QueuedProposal> = self
            .update_rows("parked = 1", [&group_id])?
            .into_iter()
            .filter_map(|(_, q)| q)
            .collect();
        if parked.is_empty() {
            return Ok(None);
        }
        self.conn
            .execute_batch("SAVEPOINT parked_retry")
            .map_err(st)?;
        let retried =
            group::restore_proposals(&self.provider(), &group_id, parked).and_then(|()| {
                securecore_core::process_incoming(&self.provider(), &self.identity, bytes, expected)
            });
        match retried {
            Ok(incoming @ Incoming::GroupChanged(_)) => {
                self.conn
                    .execute_batch("RELEASE parked_retry")
                    .map_err(st)?;
                Ok(Some(incoming))
            }
            Err(e @ Error::Storage(_)) => {
                let _ = self
                    .conn
                    .execute_batch("ROLLBACK TO parked_retry; RELEASE parked_retry");
                Err(e)
            }
            Ok(_) | Err(_) => {
                self.conn
                    .execute_batch("ROLLBACK TO parked_retry; RELEASE parked_retry")
                    .map_err(st)?;
                Ok(None)
            }
        }
    }

    fn put_update_op(&self, group_id: &[u8], now_s: u64) -> Result<GroupOp, Error> {
        let p = group::propose_update(&self.provider(), &self.identity, group_id)?;
        // A copy of the own proposal: its leaf key is deleted after the epoch if no Commit applied it.
        let own = group::peek_pending_proposal(&self.provider(), group_id, &p.proposal_ref)?
            .map(|q| serde_json::to_vec(&q).map_err(|_| Error::Malformed))
            .transpose()?;
        self.conn
            .execute(
                "INSERT OR REPLACE INTO securecore_pending_updates \
                 (group_id, proposal_ref, member, received_at, parked, proposal) VALUES (?1, ?2, ?3, ?4, 0, ?5)",
                rusqlite::params![group_id, p.proposal_ref, self.identity.public_key(), now_secs(), own],
            )
            .map_err(st)?;
        // The 48 h fallback clock starts at the first Update attempt not followed by a rotation of this device's
        // leaf, accepted by the relay or not; only that rotation clears it (`after_merge`:
        // an admin that stays online and never commits must not keep resetting it).
        self.conn
            .execute(
                "UPDATE securecore_groups SET pcs_gu_since = CASE WHEN pcs_gu_since = 0 THEN ?2 ELSE pcs_gu_since END, \
                 pcs_gu_last = ?2 WHERE group_id = ?1",
                rusqlite::params![group_id, i64::try_from(now_s).unwrap_or(i64::MAX)],
            )
            .map_err(st)?;
        let members = group::group_info(&self.provider(), group_id)?.members;
        let op = GroupOp {
            group_id: group_id.to_vec(),
            envelope_id: self.new_envelope_id()?,
            op: "update".into(),
            epoch: p.epoch,
            message: p.proposal,
            welcome: None,
            members,
            added: Vec::new(),
        };
        self.put_op(&op)?;
        Ok(op)
    }

    /// Park the pending (not yet parked) Update proposals of a group matching `cond` (`?1` = the group): out of the
    /// OpenMLS proposal store, so they block neither sending nor an own Commit, but kept until the next merged
    /// Commit in case a Commit that references them still arrives (`retry_with_parked`).
    fn park_updates_where(
        &self,
        group_id: &[u8],
        cond: &str,
        params: impl rusqlite::Params,
    ) -> Result<(), Error> {
        let rows = self.update_rows(&format!("parked = 0 AND ({cond})"), params)?;
        for (r, _) in &rows {
            match group::take_pending_proposal(&self.provider(), group_id, r)? {
                Some(q) => {
                    let blob = serde_json::to_vec(&q).map_err(|_| Error::Malformed)?;
                    self.conn
                        .execute(
                            "UPDATE securecore_pending_updates SET parked = 1, proposal = ?3 \
                             WHERE group_id = ?1 AND proposal_ref = ?2",
                            rusqlite::params![group_id, r, blob],
                        )
                        .map_err(st)?;
                }
                None => {
                    self.conn
                        .execute(
                            "DELETE FROM securecore_pending_updates WHERE group_id = ?1 AND proposal_ref = ?2",
                            rusqlite::params![group_id, r],
                        )
                        .map_err(st)?;
                }
            }
        }
        // Bound the parked rows: keep the newest
        // PARKED_UPDATES_PER_MEMBER of each other member (a delayed admin Commit may reference one that is not the
        // newest) and the newest PARKED_OWN_UPDATES of this device's own; the dropped own ones lose their leaf key.
        self.conn
            .execute(
                "DELETE FROM securecore_pending_updates AS o WHERE o.group_id = ?1 AND o.parked = 1 \
                 AND o.member != ?2 AND (SELECT COUNT(*) FROM securecore_pending_updates AS n \
                 WHERE n.group_id = o.group_id AND n.member = o.member AND n.parked = 1 \
                 AND (n.received_at, n.rowid) > (o.received_at, o.rowid)) >= ?3",
                rusqlite::params![group_id, self.identity.public_key(), PARKED_UPDATES_PER_MEMBER],
            )
            .map_err(st)?;
        let excess = self.update_rows(
            "member = ?2 AND parked = 1 AND (SELECT COUNT(*) FROM securecore_pending_updates AS n \
             WHERE n.group_id = securecore_pending_updates.group_id AND n.member = ?2 AND n.parked = 1 \
             AND (n.received_at, n.rowid) > (securecore_pending_updates.received_at, securecore_pending_updates.rowid)) >= ?3",
            rusqlite::params![group_id, self.identity.public_key(), PARKED_OWN_UPDATES],
        )?;
        if !excess.is_empty() {
            let own: Vec<_> = excess.iter().filter_map(|(_, q)| q.clone()).collect();
            group::forget_own_update_keys(&self.provider(), group_id, &own)?;
            for (r, _) in &excess {
                self.conn
                    .execute(
                        "DELETE FROM securecore_pending_updates WHERE group_id = ?1 AND proposal_ref = ?2",
                        rusqlite::params![group_id, r],
                    )
                    .map_err(st)?;
            }
        }
        Ok(())
    }

    fn park_updates_older_than(&self, group_id: &[u8], now_s: u64, age: u64) -> Result<(), Error> {
        let cutoff = i64::try_from(now_s.saturating_sub(age)).unwrap_or(i64::MAX);
        self.park_updates_where(
            group_id,
            "received_at <= ?2",
            rusqlite::params![group_id, cutoff],
        )
    }

    /// An Update proposal that no Commit covered within
    /// [`pcs::UPDATE_PROPOSAL_EXPIRY_SECONDS`] of its arrival here is parked, so a pending proposal (which blocks
    /// sending, GRP-R-4) can never freeze a group on an admin that accepted it and then vanished. If that admin's
    /// Commit arrives later after all, the parked proposal is put back for it. `encrypt` does this for its group
    /// first; the app may call this on a timer. One group failing does not stop the others.
    pub fn expire_stale_updates(&self, now_s: u64) -> Result<(), Error> {
        self.in_tx(|| {
            let cutoff = i64::try_from(now_s.saturating_sub(pcs::UPDATE_PROPOSAL_EXPIRY_SECONDS))
                .unwrap_or(i64::MAX);
            let groups: Vec<Vec<u8>> = {
                let mut stmt = self
                    .conn
                    .prepare(
                        "SELECT DISTINCT group_id FROM securecore_pending_updates \
                         WHERE parked = 0 AND received_at <= ?1",
                    )
                    .map_err(st)?;
                let rows = stmt
                    .query_map([cutoff], |r| r.get::<_, Vec<u8>>(0))
                    .map_err(st)?;
                rows.collect::<Result<Vec<_>, _>>().map_err(st)?
            };
            for g in &groups {
                self.conn
                    .execute_batch("SAVEPOINT expire_group")
                    .map_err(st)?;
                let step = match self.park_updates_older_than(
                    g,
                    now_s,
                    pcs::UPDATE_PROPOSAL_EXPIRY_SECONDS,
                ) {
                    Ok(()) => "RELEASE expire_group",
                    Err(_) => "ROLLBACK TO expire_group; RELEASE expire_group",
                };
                self.conn.execute_batch(step).map_err(st)?;
            }
            Ok(())
        })
    }

    /// Ids of the groups this device created or joined, oldest first.
    pub fn groups(&self) -> Result<Vec<Vec<u8>>, Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT group_id FROM securecore_groups ORDER BY created_at, group_id")
            .map_err(st)?;
        let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0)).map_err(st)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(st)
    }

    /// Member signature keys of a group.
    pub fn group_members(&self, group_id: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        securecore_core::group_members(&self.provider(), group_id)
    }

    /// Current epoch of a group.
    pub fn group_epoch(&self, group_id: &[u8]) -> Result<u64, Error> {
        securecore_core::group_epoch(&self.provider(), group_id)
    }

    /// The group's RFC 9420 epoch authenticator (for out-of-band comparison).
    pub fn group_epoch_authenticator(&self, group_id: &[u8]) -> Result<Vec<u8>, Error> {
        securecore_core::group_epoch_authenticator(&self.provider(), group_id)
    }

    fn pending_commit_for(&self, group_id: &[u8]) -> Result<bool, Error> {
        let n: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM securecore_group_ops WHERE group_id = ?1 AND op = 'commit'",
                [group_id],
                |r| r.get(0),
            )
            .map_err(st)?;
        Ok(n > 0)
    }

    fn require_active(&self, group_id: &[u8]) -> Result<(), Error> {
        match self.status(group_id)?.as_deref() {
            None | Some("active") => Ok(()),
            Some(_) => Err(Error::Refused("this device is no longer a member")),
        }
    }

    fn new_envelope_id(&self) -> Result<String, Error> {
        use openmls_traits::random::OpenMlsRand as _;
        let id: [u8; 16] = self
            .crypto
            .random_array()
            .map_err(|e| Error::Mls(format!("rng: {e:?}")))?;
        Ok(format!("g{}", hex(&id)))
    }

    fn put_op(&self, op: &GroupOp) -> Result<(), Error> {
        let pending: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM securecore_group_ops WHERE group_id = ?1",
                [&op.group_id],
                |r| r.get(0),
            )
            .map_err(st)?;
        if pending > 0 {
            return Err(Error::Refused(
                "another group operation is waiting for the relay",
            ));
        }
        self.conn
            .execute(
                "INSERT INTO securecore_group_ops \
                 (group_id, envelope_id, op, epoch, message, welcome, members, added, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                rusqlite::params![
                    op.group_id,
                    op.envelope_id,
                    op.op,
                    i64::try_from(op.epoch).unwrap_or(i64::MAX),
                    op.message,
                    op.welcome,
                    join_keys(&op.members),
                    join_keys(&op.added),
                    now_secs()
                ],
            )
            .map_err(st)?;
        Ok(())
    }

    fn commit_op(&self, c: group::OwnCommit) -> Result<GroupOp, Error> {
        let op = GroupOp {
            group_id: c.group_id,
            envelope_id: self.new_envelope_id()?,
            op: "commit".into(),
            epoch: c.epoch,
            message: c.commit,
            welcome: c.welcome,
            members: c.members_after,
            added: c.added,
        };
        self.put_op(&op)?;
        Ok(op)
    }

    /// Create a group chat (design §5): this device is its admin; every peer
    /// (`(KeyPackage, device key)`, chosen by the user from its contacts) is
    /// invited. Returns the `create` operation to send (relay `gcreate`). The
    /// group exists locally at once; the operation is re-sent after a crash
    /// until [`Device::group_op_done`].
    pub fn create_group_chat(&self, peers: &[(Vec<u8>, Vec<u8>)]) -> Result<GroupOp, Error> {
        self.in_tx(|| {
            let created = group::create_group_chat(&self.provider(), &self.identity, peers)?;
            self.record_group(&created.group_id)?;
            let op = GroupOp {
                group_id: created.group_id,
                envelope_id: self.new_envelope_id()?,
                op: "create".into(),
                epoch: created.epoch,
                message: created.welcome,
                welcome: None,
                members: created.members,
                added: peers.iter().map(|(_, k)| k.clone()).collect(),
            };
            self.put_op(&op)?;
            Ok(op)
        })
    }

    /// Add members (admin only). The Commit stays pending until the relay
    /// accepts it ([`Device::group_op_done`]).
    pub fn group_add(
        &self,
        group_id: &[u8],
        peers: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<GroupOp, Error> {
        self.in_tx(|| {
            self.require_active(group_id)?;
            self.prepare_own_commit(group_id)?;
            self.commit_op(group::add_members(
                &self.provider(),
                &self.identity,
                group_id,
                peers,
            )?)
        })
    }

    /// Remove members (admin only).
    pub fn group_remove(&self, group_id: &[u8], device_keys: &[Vec<u8>]) -> Result<GroupOp, Error> {
        self.in_tx(|| {
            self.require_active(group_id)?;
            self.prepare_own_commit(group_id)?;
            self.commit_op(group::remove_members(
                &self.provider(),
                &self.identity,
                group_id,
                device_keys,
            )?)
        })
    }

    /// Change the group's AI-member state (admin only). Every member applies the same transition
    /// rules on receive.
    pub fn group_set_ai_member(
        &self,
        group_id: &[u8],
        state: &securecore_core::ai::AiMemberState,
    ) -> Result<GroupOp, Error> {
        self.in_tx(|| {
            self.require_active(group_id)?;
            self.prepare_own_commit(group_id)?;
            self.commit_op(group::set_ai_member(
                &self.provider(),
                &self.identity,
                group_id,
                state,
            )?)
        })
    }

    /// The group's AI-member state (`None` = never configured: off).
    pub fn group_ai_member(
        &self,
        group_id: &[u8],
    ) -> Result<Option<securecore_core::ai::AiMemberState>, Error> {
        group::ai_member(&self.provider(), group_id)
    }

    /// Whether silent listening is in force (on, and its sender is a member).
    pub fn group_ai_listening(&self, group_id: &[u8]) -> Result<bool, Error> {
        let state = group::ai_member(&self.provider(), group_id)?;
        let members = group::group_info(&self.provider(), group_id)?.members;
        Ok(securecore_core::ai::listening_active(
            state.as_ref(),
            &members,
        ))
    }

    /// Commit the pending leave requests (any member).
    pub fn group_commit_leaves(&self, group_id: &[u8]) -> Result<GroupOp, Error> {
        self.group_commit_pending(group_id)
    }

    /// Commit the pending proposals: leave requests (any member) and members' Update proposals (option C';
    /// effective admins only — the core refuses otherwise). An admin's client calls it when an `update` group event
    /// arrives; it covers every pending Update (newest per member), as the relay expects. Members that parked one
    /// put it back when this Commit arrives.
    pub fn group_commit_pending(&self, group_id: &[u8]) -> Result<GroupOp, Error> {
        self.in_tx(|| {
            self.require_active(group_id)?;
            self.prepare_own_commit(group_id)?;
            self.commit_op(group::commit_leaves(
                &self.provider(),
                &self.identity,
                group_id,
            )?)
        })
    }

    /// Rotate this device's keys in the group (any member).
    pub fn group_self_update(&self, group_id: &[u8]) -> Result<GroupOp, Error> {
        self.in_tx(|| {
            self.require_active(group_id)?;
            // A 1:1 rotation needs the relay's 1:1 epoch gate; without it two peers rotating at
            // once would split the conversation. Same switch as `self_update_if_due`.
            if !group::group_info(&self.provider(), group_id)?.group_chat
                && !self.direct_rotation_enabled()?
            {
                return Err(Error::Refused(
                    "1:1 rotation is off until the relay epoch-gates 1:1 Commits",
                ));
            }
            let info = group::group_info(&self.provider(), group_id)?;
            if info.legacy || !info.current_profile {
                return Err(Error::Refused(securecore_core::DIFFERENT_PROFILE));
            }
            self.prepare_own_commit(group_id)?;
            self.commit_op(group::self_update(
                &self.provider(),
                &self.identity,
                group_id,
            )?)
        })
    }

    /// Leave a group chat: the group is marked left at once (nothing more is
    /// sent to it) and the leave proposal is returned for the relay.
    /// The leave is durable (GRP-R-2): the operation stays recorded — and is renewed for every new epoch —
    /// until a merged Commit removes this device. Calling it again while left returns the current one.
    pub fn group_leave(&self, group_id: &[u8]) -> Result<GroupOp, Error> {
        self.in_tx(|| {
            match self.status(group_id)?.as_deref() {
                None | Some("active") => {}
                Some("left") => {
                    if let Some(op) = self
                        .pending_group_ops()?
                        .into_iter()
                        .find(|o| o.group_id == group_id)
                    {
                        return Ok(op);
                    }
                    return self.put_leave_op(group_id);
                }
                Some(_) => return Err(Error::Refused("this device is no longer a member")),
            }
            if self.pending_commit_for(group_id)? {
                return Err(Error::Refused(
                    "a membership change is waiting for the relay",
                ));
            }
            self.set_status(group_id, "left")?;
            self.put_leave_op(group_id)
        })
    }

    /// Own group operations waiting for the relay, for re-sending after a
    /// crash or reconnect (same envelope id; the relay is idempotent).
    pub fn pending_group_ops(&self) -> Result<Vec<GroupOp>, Error> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT group_id, envelope_id, op, epoch, message, welcome, members, added \
                 FROM securecore_group_ops ORDER BY created_at",
            )
            .map_err(st)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(GroupOp {
                    group_id: r.get(0)?,
                    envelope_id: r.get(1)?,
                    op: r.get(2)?,
                    epoch: u64::try_from(r.get::<_, i64>(3)?).unwrap_or_default(),
                    message: r.get(4)?,
                    welcome: r.get(5)?,
                    members: split_keys(&r.get::<_, Vec<u8>>(6)?),
                    added: split_keys(&r.get::<_, Vec<u8>>(7)?),
                })
            })
            .map_err(st)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(st)
    }

    /// The relay answered the group operation `envelope_id` of `group_id`:
    /// `accepted` merges an own Commit (its change also goes to the inbox as a
    /// group event), a conflict drops it (the user's action is then re-run on
    /// the new epoch). Unknown or already-resolved operations are a no-op
    /// (`None`), so a late or repeated answer changes nothing.
    pub fn group_op_done(
        &self,
        group_id: &[u8],
        envelope_id: &str,
        accepted: bool,
    ) -> Result<Option<GroupChange>, Error> {
        self.in_tx(|| {
            let op: Option<String> = self
                .conn
                .query_row(
                    "SELECT op FROM securecore_group_ops WHERE group_id = ?1 AND envelope_id = ?2",
                    rusqlite::params![group_id, envelope_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(st)?;
            let Some(op) = op else { return Ok(None) };
            if op == "leave" {
                // Kept until a Commit removes this device (GRP-R-2); a repeat send is idempotent at the relay.
                return Ok(None);
            }
            if op == "update" {
                // The relay relayed this device's Update proposal (an admin was online) or refused
                // it (no admin online, or rate-limited). Either way the op is done; on a refusal the proposal is
                // parked (this device can send again at once; an admin's Commit of it still merges).
                self.conn
                    .execute(
                        "DELETE FROM securecore_group_ops WHERE group_id = ?1 AND envelope_id = ?2",
                        rusqlite::params![group_id, envelope_id],
                    )
                    .map_err(st)?;
                if !accepted {
                    // Parked, not dropped: a refusal does not prove nobody saw it (a
                    // malicious relay, or a re-send re-evaluated); if an admin commits it after all, the key is needed.
                    self.park_updates_where(
                        group_id,
                        "member = ?2",
                        rusqlite::params![group_id, self.identity.public_key()],
                    )?;
                }
                return Ok(None);
            }
            self.conn
                .execute(
                    "DELETE FROM securecore_group_ops WHERE group_id = ?1",
                    [group_id],
                )
                .map_err(st)?;
            if op == "create" {
                // Refused by the relay (the id is taken, or the roster invalid): the local group never reached
                // anyone and is closed (GRP-R-11).
                if !accepted {
                    self.set_status(group_id, "failed")?;
                }
                return Ok(None);
            }
            if !accepted {
                group::discard_commit(&self.provider(), group_id)?;
                return Ok(None);
            }
            let change = group::confirm_commit(&self.provider(), &self.identity, group_id)?;
            self.after_merge(&change)?;
            let incoming = Incoming::GroupChanged(change.clone());
            self.inbox_put(envelope_id, &incoming)?;
            let mut released = Accepted::default();
            self.release_held_messages(group_id, &mut released)?;
            Ok(Some(change))
        })
    }

    /// Describe a group: kind, epoch, members, admins, and whether this device
    /// is still an active member (`false` after leaving or removal).
    pub fn group_info(&self, group_id: &[u8]) -> Result<GroupInfo, Error> {
        let mut info = group::group_info(&self.provider(), group_id)?;
        info.active =
            info.active && matches!(self.status(group_id)?.as_deref(), None | Some("active"));
        Ok(info)
    }

    /// The ciphersuite code point of a group (0x004E for profile-0.2 groups).
    pub fn group_ciphersuite(&self, group_id: &[u8]) -> Result<u16, Error> {
        securecore_core::group_ciphersuite(&self.provider(), group_id).map(u16::from)
    }
}

#[cfg(test)]
mod profile_crypto_tests {
    use super::*;
    use openmls_traits::crypto::OpenMlsCrypto;
    use openmls_traits::types::{CryptoError, SignatureScheme};

    /// The provider every Device operation uses is the Ed25519-only guard,
    /// so no path (KeyPackage, Commit Add proposal, Welcome) can reach ECDSA verification.
    #[test]
    fn the_device_provider_refuses_a_valid_p256_signature() {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "securecore-guard-{}-{}.sqlite",
            std::process::id(),
            now_secs()
        ));
        let d = Device::open(&path).unwrap();
        let raw = RustCrypto::default();
        let alg = SignatureScheme::ECDSA_SECP256R1_SHA256;
        let (sk, pk) = raw.signature_key_gen(alg).unwrap();
        let sig = raw.sign(alg, b"m", &sk).unwrap();
        raw.verify_signature(alg, b"m", &pk, &sig).unwrap();
        assert_eq!(
            d.provider().crypto().verify_signature(alg, b"m", &pk, &sig),
            Err(CryptoError::UnsupportedSignatureScheme)
        );
        drop(d);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }
}
