//! Post-compromise security policy: when a device rotates its own leaf.
//!
//! MLS gives post-compromise security only when members actually update their leaf: a Commit with an update path
//! replaces the committer's HPKE and encryption secrets, so an attacker who copied the old ones stops reading new
//! epochs. Nothing in OpenMLS does that on a schedule; this module is the schedule. It is pure policy — no I/O, no
//! clock, no OpenMLS calls — so it can be tested exhaustively. The caller (the group commit path) keeps, per group,
//! when this device last rotated its own leaf and how many application messages it sent since, asks
//! [`self_update_due`] on send and on start-up, and when it answers [`Due::ByAge`] or [`Due::ByCount`] issues ONE
//! path-only self-update Commit through the ordinary two-phase commit (pending, then merged on the relay's accept).
//!
//! Values are part of the MLS profile from 0.3 on ([`descriptor_fields`]).

/// Rotate the own leaf at least this often (7 days).
pub const SELF_UPDATE_MAX_AGE_SECONDS: u64 = 7 * 24 * 60 * 60;

/// Rotate the own leaf at least every this many own application messages in the group.
pub const SELF_UPDATE_MAX_MESSAGES: u64 = 1_000;

/// Spread of the age trigger: each device starts rotating a group's leaf up to this much after the 7 days, by a
/// fixed per-device, per-group offset ([`jitter_seconds`]). Two peers created or migrated at the same moment then do
/// not race to commit in the same epoch.
pub const SELF_UPDATE_JITTER_SECONDS: u64 = 24 * 60 * 60;

/// After an attempt (accepted or refused by the relay), no new attempt in the same group for this long, so a relay
/// that keeps refusing cannot make every send wait on a doomed Commit.
pub const SELF_UPDATE_RETRY_SECONDS: u64 = 60 * 60;

/// A device that JOINED a group (from a Welcome) holds a leaf made from a KeyPackage that may be up to 30 days old;
/// its first rotation is due this long after joining (plus jitter), not 7 days later.
pub const SELF_UPDATE_AFTER_JOIN_SECONDS: u64 = 24 * 60 * 60;

/// The fixed age-trigger offset of this device (`device_key`) in `group_id`, in `0..SELF_UPDATE_JITTER_SECONDS`.
/// Deterministic, so it needs no storage and survives restarts.
pub fn jitter_seconds(device_key: &[u8], group_id: &[u8]) -> u64 {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"oqulta-pcs-jitter-v1\0");
    h.update(device_key);
    h.update(group_id);
    let d = h.finalize();
    let mut eight = [0u8; 8];
    for (dst, src) in eight.iter_mut().zip(d.iter()) {
        *dst = *src;
    }
    u64::from_be_bytes(eight) % SELF_UPDATE_JITTER_SECONDS
}

/// Option C': a pending Update proposal is discarded by every member this long after it arrived
/// if no Commit covered it, so a proposal (which blocks sending) can never freeze a group on a vanished admin.
pub const UPDATE_PROPOSAL_EXPIRY_SECONDS: u64 = 120;

/// Option C' fallback: a member whose Update proposals were refused (no effective admin online) for this long may
/// commit a path-only rotation itself; the relay applies the same rule and rate-limits it.
pub const UPDATE_FALLBACK_SECONDS: u64 = 48 * 60 * 60;

/// The fallback Commit is sent only while this device's latest Update proposal is younger than this
/// (90 min); otherwise it proposes once more first. The relay accepts the fallback only from a member whose latest
/// `gu` is within 2 h, so a device that was offline around the 48 h mark refreshes before committing.
pub const UPDATE_FALLBACK_REFRESH_SECONDS: u64 = 90 * 60;

/// What this device knows about its own leaf in one group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnLeaf {
    /// Unix seconds when this device last rotated its own leaf in the group (joined, created, or self-updated).
    pub rotated_at_s: u64,
    /// Own application messages sent in the group since then.
    pub messages_since: u64,
}

impl OwnLeaf {
    /// A leaf just created or rotated at `now_s`.
    pub fn fresh(now_s: u64) -> Self {
        Self {
            rotated_at_s: now_s,
            messages_since: 0,
        }
    }

    /// The counter after one more own application message (saturating: it can only ever ask for a rotation).
    pub fn after_send(self) -> Self {
        Self {
            messages_since: self.messages_since.saturating_add(1),
            ..self
        }
    }
}

/// Whether a self-update is due, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    /// Not due.
    No,
    /// The leaf is [`SELF_UPDATE_MAX_AGE_SECONDS`] old or older.
    ByAge,
    /// [`SELF_UPDATE_MAX_MESSAGES`] or more own messages since the last rotation.
    ByCount,
    /// Due, but this device already has a Commit pending in the group: wait for its outcome. Never two at once.
    Deferred,
}

/// Whether this device should rotate its own leaf in a group now.
///
/// A clock that moved backwards (`now_s` before `rotated_at_s`) counts as age zero: it can delay an age-based
/// rotation until the clock passes the recorded time again, and the message count still applies. It can never cause
/// a rotation loop.
pub fn self_update_due(leaf: OwnLeaf, now_s: u64, commit_pending: bool) -> Due {
    let reason = if leaf.messages_since >= SELF_UPDATE_MAX_MESSAGES {
        Due::ByCount
    } else if now_s.saturating_sub(leaf.rotated_at_s) >= SELF_UPDATE_MAX_AGE_SECONDS {
        Due::ByAge
    } else {
        return Due::No;
    };
    if commit_pending {
        Due::Deferred
    } else {
        reason
    }
}

/// The profile descriptor fields for this policy (`pcs_max_age_s=…; pcs_max_messages=…`).
pub fn descriptor_fields() -> String {
    format!(
        "pcs_max_age_s={SELF_UPDATE_MAX_AGE_SECONDS}; pcs_max_messages={SELF_UPDATE_MAX_MESSAGES}; \
         member_pcs=update_proposal(admin_commits); update_proposal_expiry_s={UPDATE_PROPOSAL_EXPIRY_SECONDS}; \
         member_fallback_s={UPDATE_FALLBACK_SECONDS}; member_fallback_refresh_s={UPDATE_FALLBACK_REFRESH_SECONDS}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000;

    #[test]
    fn a_fresh_leaf_is_not_due() {
        assert_eq!(self_update_due(OwnLeaf::fresh(T0), T0, false), Due::No);
    }

    #[test]
    fn due_by_age_exactly_at_seven_days_not_a_second_before() {
        let leaf = OwnLeaf::fresh(T0);
        assert_eq!(
            self_update_due(leaf, T0 + SELF_UPDATE_MAX_AGE_SECONDS - 1, false),
            Due::No
        );
        assert_eq!(
            self_update_due(leaf, T0 + SELF_UPDATE_MAX_AGE_SECONDS, false),
            Due::ByAge
        );
    }

    #[test]
    fn due_by_count_exactly_at_one_thousand_messages() {
        let mut leaf = OwnLeaf::fresh(T0);
        for _ in 0..SELF_UPDATE_MAX_MESSAGES - 1 {
            leaf = leaf.after_send();
        }
        assert_eq!(self_update_due(leaf, T0, false), Due::No);
        assert_eq!(self_update_due(leaf.after_send(), T0, false), Due::ByCount);
    }

    #[test]
    fn count_wins_when_both_are_due() {
        let leaf = OwnLeaf {
            rotated_at_s: T0,
            messages_since: SELF_UPDATE_MAX_MESSAGES,
        };
        assert_eq!(
            self_update_due(leaf, T0 + SELF_UPDATE_MAX_AGE_SECONDS, false),
            Due::ByCount
        );
    }

    #[test]
    fn a_pending_commit_defers_and_never_doubles() {
        let leaf = OwnLeaf {
            rotated_at_s: T0,
            messages_since: SELF_UPDATE_MAX_MESSAGES,
        };
        assert_eq!(self_update_due(leaf, T0, true), Due::Deferred);
        // Not due at all stays No, pending or not.
        assert_eq!(self_update_due(OwnLeaf::fresh(T0), T0, true), Due::No);
    }

    #[test]
    fn a_clock_that_moved_back_is_age_zero_and_never_loops() {
        let leaf = OwnLeaf::fresh(T0);
        assert_eq!(self_update_due(leaf, T0 - 86_400, false), Due::No);
        assert_eq!(self_update_due(leaf, 0, false), Due::No);
    }

    #[test]
    fn the_message_counter_saturates_instead_of_wrapping() {
        let leaf = OwnLeaf {
            rotated_at_s: T0,
            messages_since: u64::MAX,
        };
        assert_eq!(leaf.after_send().messages_since, u64::MAX);
        assert_eq!(self_update_due(leaf.after_send(), T0, false), Due::ByCount);
    }

    #[test]
    fn rotation_resets_both_triggers() {
        let old = OwnLeaf {
            rotated_at_s: T0,
            messages_since: SELF_UPDATE_MAX_MESSAGES,
        };
        let now = T0 + SELF_UPDATE_MAX_AGE_SECONDS;
        assert_ne!(self_update_due(old, now, false), Due::No);
        assert_eq!(self_update_due(OwnLeaf::fresh(now), now, false), Due::No);
    }

    #[test]
    fn jitter_is_stable_bounded_and_differs_between_devices() {
        let j = jitter_seconds(b"device-a", b"group-1");
        assert_eq!(j, jitter_seconds(b"device-a", b"group-1"));
        assert!(j < SELF_UPDATE_JITTER_SECONDS);
        let others: Vec<u64> = (0..16u8)
            .map(|i| jitter_seconds(&[i; 32], b"group-1"))
            .collect();
        assert!(
            others.iter().any(|o| *o != j),
            "jitter must differ between devices"
        );
        assert!(others.iter().all(|o| *o < SELF_UPDATE_JITTER_SECONDS));
    }

    #[test]
    fn descriptor_fields_name_every_value() {
        assert_eq!(
            descriptor_fields(),
            "pcs_max_age_s=604800; pcs_max_messages=1000; member_pcs=update_proposal(admin_commits); \
             update_proposal_expiry_s=120; member_fallback_s=172800; member_fallback_refresh_s=5400"
        );
    }
}
