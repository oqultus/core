//! The AI member of a group chat.
//!
//! The group's AI state travels in a private-use GroupContext extension ([`AI_MEMBER_EXTENSION_TYPE`]), so every
//! member reads the same state at every epoch, joiners receive it in their Welcome, and changes are ordered by
//! epoch. Only an effective admin's Commit may change it (GroupContextExtensions proposals are admin-only in
//! [`crate::group`]), and every receiver checks each change against the transition rules before merging.
//!
//! Absent extension = AI off. Once present it is never removed; turning the AI off is `enabled = false`.
//!
//! **What core does not guarantee.** The AI is not a member of the MLS group: it has no leaf. Its replies enter the
//! group as application messages from a human member's device (the requester, or the listening sender). Core
//! authenticates that device only. The group agrees on the AI gateway's reply-signing key ([`AiMemberState::gateway_key`]);
//! the app verifies a reply's gateway signature against that key before showing it as the AI's. Core does not parse
//! application messages, and does not enforce the `listen_version` marking of messages (the app does).

use openmls::prelude::{Extensions, GroupContext, UnknownExtension};

use crate::Error;

/// GroupContext extension carrying the group's AI-member state (RFC 9420 §17.3 private-use range). Extension
/// types live at `0xF0B1` and up; parameter-set codes are the `0xF0A2…` sequence (see the table in
/// [`crate::group`]).
pub const AI_MEMBER_EXTENSION_TYPE: u16 = 0xF0B1;

const FORMAT: u8 = 1;
const KEY_LEN: usize = 32;
const KEY_LEN_U8: u8 = 32;
const LEN_NO_SENDER: usize = 1 + 1 + 4 + 4 + KEY_LEN + KEY_LEN + 1 + 4 + 1;

/// A group's AI-member state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiMemberState {
    /// The AI member is on.
    pub enabled: bool,
    /// Steps by exactly one with every change of this state (orders changes and cannot be exhausted).
    pub version: u32,
    /// The version of the disclosure members must have seen: stays or steps by one, and is at least 1 while the AI
    /// is on.
    pub disclosure_version: u32,
    /// Reference set anew on every off→on and unchanged otherwise: its first four bytes are the big-endian `version`
    /// of that change and the rest is random, so an older reference can never come back (versions only step up). The
    /// only group reference the AI gateway ever sees is a hash of it, never the MLS group id.
    pub ai_ref: [u8; KEY_LEN],
    /// The AI gateway's Ed25519 reply-signing public key that this group trusts (required while the AI is on). The
    /// app shows a message as the AI's only if its gateway signature verifies under this key.
    pub gateway_key: [u8; KEY_LEN],
    /// Silent listening is on; requires `enabled`.
    pub listen: bool,
    /// Steps by one on every listening off→on (messages are marked with it by the app; never reused).
    pub listen_version: u32,
    /// The one device (identity key) that sends listening batches; required while `listen` is on. Listening is
    /// suspended while this device is not a member ([`listening_active`]); an admin names a new one.
    pub listen_sender: Option<Vec<u8>>,
}

impl AiMemberState {
    /// Canonical encoding.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.well_formed()?;
        let mut out = Vec::with_capacity(LEN_NO_SENDER.saturating_add(KEY_LEN));
        out.push(FORMAT);
        out.push(u8::from(self.enabled));
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.disclosure_version.to_be_bytes());
        out.extend_from_slice(&self.ai_ref);
        out.extend_from_slice(&self.gateway_key);
        out.push(u8::from(self.listen));
        out.extend_from_slice(&self.listen_version.to_be_bytes());
        match &self.listen_sender {
            Some(k) => {
                out.push(KEY_LEN_U8);
                out.extend_from_slice(k);
            }
            None => out.push(0),
        }
        Ok(out)
    }

    /// Decode, refusing anything that is not the canonical encoding of a well-formed state.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let fixed = bytes.get(..LEN_NO_SENDER).ok_or(Error::Malformed)?;
        let [format, enabled, v0, v1, v2, v3, d0, d1, d2, d3, rest @ ..] = fixed else {
            return Err(Error::Malformed);
        };
        let (ai_ref, rest) = rest.split_at(KEY_LEN);
        let (gateway_key, rest) = rest.split_at(KEY_LEN);
        let [listen, l0, l1, l2, l3, sender_len] = rest else {
            return Err(Error::Malformed);
        };
        if *format != FORMAT {
            return Err(Error::Malformed);
        }
        let sender_bytes = bytes.get(LEN_NO_SENDER..).ok_or(Error::Malformed)?;
        let listen_sender = match (*sender_len, sender_bytes.len()) {
            (0, 0) => None,
            (32, 32) => Some(sender_bytes.to_vec()),
            _ => return Err(Error::Malformed),
        };
        let state = AiMemberState {
            enabled: flag(*enabled)?,
            version: u32::from_be_bytes([*v0, *v1, *v2, *v3]),
            disclosure_version: u32::from_be_bytes([*d0, *d1, *d2, *d3]),
            ai_ref: ai_ref.try_into().map_err(|_| Error::Malformed)?,
            gateway_key: gateway_key.try_into().map_err(|_| Error::Malformed)?,
            listen: flag(*listen)?,
            listen_version: u32::from_be_bytes([*l0, *l1, *l2, *l3]),
            listen_sender,
        };
        state.well_formed()?;
        Ok(state)
    }

    fn well_formed(&self) -> Result<(), Error> {
        if self.listen && !self.enabled {
            return Err(Error::Refused("listening needs the AI member on"));
        }
        if self.listen != self.listen_sender.is_some() {
            return Err(Error::Refused("listening needs exactly one sender"));
        }
        if self
            .listen_sender
            .as_ref()
            .is_some_and(|k| k.len() != KEY_LEN)
        {
            return Err(Error::Malformed);
        }
        if self.enabled && self.ai_ref == [0; KEY_LEN] {
            return Err(Error::Refused("the AI reference must be random"));
        }
        if self.enabled && self.gateway_key == [0; KEY_LEN] {
            return Err(Error::Refused("the AI needs the gateway's key"));
        }
        if self.enabled && self.disclosure_version == 0 {
            return Err(Error::Refused("the AI needs a disclosure version"));
        }
        if self.version == 0 {
            return Err(Error::Refused("an AI state starts at version 1"));
        }
        Ok(())
    }

    fn off() -> Self {
        AiMemberState {
            enabled: false,
            version: 0,
            disclosure_version: 0,
            ai_ref: [0; KEY_LEN],
            gateway_key: [0; KEY_LEN],
            listen: false,
            listen_version: 0,
            listen_sender: None,
        }
    }
}

fn flag(b: u8) -> Result<bool, Error> {
    match b {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::Malformed),
    }
}

/// The AI state of a group context (`None` = AI off, never configured).
pub(crate) fn ai_in(extensions: &Extensions<GroupContext>) -> Result<Option<AiMemberState>, Error> {
    match extensions.unknown(AI_MEMBER_EXTENSION_TYPE) {
        None => Ok(None),
        Some(UnknownExtension(data)) => AiMemberState::decode(data).map(Some),
    }
}

/// Whether silent listening is in force: listening is on AND its sender is a member. While the named sender is not a
/// member (it left or was removed), listening is suspended on every member alike, until an admin names a new sender
/// or turns listening off.
pub fn listening_active(state: Option<&AiMemberState>, members: &[Vec<u8>]) -> bool {
    match state {
        Some(AiMemberState {
            listen: true,
            listen_sender: Some(sender),
            ..
        }) => members.contains(sender),
        _ => false,
    }
}

fn steps_by_one(before: u32, after: u32) -> bool {
    before.checked_add(1) == Some(after)
}

/// The rules every receiver applies to a change of the AI state:
/// the extension is never removed; every change steps `version` by exactly one; `disclosure_version` and
/// `listen_version` stay or step by one (none can be pushed to the end of its range); `ai_ref` changes exactly on
/// off→on, to a new value; turning listening on steps `listen_version`; turning the AI off turns listening off (by
/// well-formedness).
pub(crate) fn check_transition(
    before: Option<&AiMemberState>,
    after: Option<&AiMemberState>,
) -> Result<(), Error> {
    let off = AiMemberState::off();
    let (b, a) = match (before, after) {
        (Some(_), None) => return Err(Error::Refused("the AI member extension cannot be removed")),
        (None, None) => return Ok(()),
        (b, Some(a)) => (b.unwrap_or(&off), a),
    };
    if a == b {
        return Ok(());
    }
    a.well_formed()?;
    if !steps_by_one(b.version, a.version) {
        return Err(Error::Refused("an AI change must step its version by one"));
    }
    if !(a.disclosure_version == b.disclosure_version
        || steps_by_one(b.disclosure_version, a.disclosure_version))
        || !(a.listen_version == b.listen_version
            || steps_by_one(b.listen_version, a.listen_version))
    {
        return Err(Error::Refused(
            "AI versions stay or step by one, never decrease",
        ));
    }
    let turning_on = !b.enabled && a.enabled;
    // The new reference is bound to this change's version, so no earlier reference is reusable.
    if turning_on && a.ai_ref.get(..4) != Some(&a.version.to_be_bytes()[..]) {
        return Err(Error::Refused(
            "turning the AI on must set a new reference for this version",
        ));
    }
    if !turning_on && a.ai_ref != b.ai_ref {
        return Err(Error::Refused(
            "the AI reference changes only when the AI is turned on",
        ));
    }
    let listen_on = !b.listen && a.listen;
    if listen_on && !steps_by_one(b.listen_version, a.listen_version) {
        return Err(Error::Refused("turning listening on must step its version"));
    }
    if !listen_on && a.listen_version != b.listen_version {
        return Err(Error::Refused(
            "the listening version changes only when listening is turned on",
        ));
    }
    Ok(())
}

/// A change that names a listening sender (turns listening on, or names another sender) must name a member after the
/// Commit. A sender that later leaves only suspends listening ([`listening_active`]); it never blocks a Commit.
pub(crate) fn check_named_sender(
    before: Option<&AiMemberState>,
    after: Option<&AiMemberState>,
    members_after: &[Vec<u8>],
) -> Result<(), Error> {
    let Some(AiMemberState {
        listen: true,
        listen_sender: Some(sender),
        ..
    }) = after
    else {
        return Ok(());
    };
    let named = match before {
        Some(AiMemberState {
            listen: true,
            listen_sender: Some(old),
            ..
        }) => old != sender,
        _ => true,
    };
    if named && !members_after.contains(sender) {
        return Err(Error::Refused(
            "the named listening sender must be a member",
        ));
    }
    Ok(())
}

/// The AI state carried by a Welcome, checked before the joiner stores the group: it must decode to a well-formed state, and be reachable by honest history: groups are created without the
/// extension and every change costs one Commit stepping `version` by one, so `version` is at most the epoch, and the
/// other versions step at most once per change. Anything else (e.g. versions pushed to `u32::MAX`) could never be
/// changed again.
pub(crate) fn check_welcome_state(
    extensions: &Extensions<GroupContext>,
    epoch: u64,
) -> Result<Option<AiMemberState>, Error> {
    let state = ai_in(extensions)?;
    if let Some(s) = &state {
        if u64::from(s.version) > epoch
            || s.listen_version > s.version
            || s.disclosure_version > s.version
        {
            return Err(Error::Refused(
                "the group's AI state is not reachable by its history",
            ));
        }
    }
    Ok(state)
}

/// Whether a Commit that adds `sender` back may do so: only when that Commit itself names it as the listening sender
///, so a suspended sender cannot resume under the old `listen_version` by a change that alters
/// nothing material.
pub(crate) fn may_re_add_listening_sender(
    before: Option<&AiMemberState>,
    after: Option<&AiMemberState>,
) -> bool {
    match (before, after) {
        (
            Some(AiMemberState {
                listen: true,
                listen_sender: Some(old),
                ..
            }),
            Some(AiMemberState {
                listen: true,
                listen_sender: Some(new),
                ..
            }),
        ) => old != new,
        _ => true,
    }
}
