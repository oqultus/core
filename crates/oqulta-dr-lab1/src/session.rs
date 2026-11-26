//! The one sealed blob a platform store commits per session.
//!
//! Doc 23: *"Commit new state, replay disposition, result and event
//! atomically before releasing plaintext."* **New state means the whole
//! session**, and the core crate's `SessionStore` takes one opaque frozen
//! `state` per session, so there is exactly one record and both halves are
//! inside it.
//!
//! That is a correction to this crate's first shape. The sending side
//! originally produced a record covering only the sending half, which no
//! atomic commit of the whole session could be built from. Both halves now
//! serialise into this record, and each side's commit path writes the *other*
//! half unchanged — so a send commit cannot silently lose a receive's
//! retained keys, and a receive commit cannot roll the sending index back.
//! Tests assert both directions.
//!
//! Layout:
//!
//! ```text
//! version(1) || root_key(32) || send_half(81) || receive_half(74 + skipped)
//! ```
//!
//! The root key lives here rather than in either half because the DH ratchet
//! advances it and both halves read it; putting it in one half would make the
//! other depend on its neighbour's encoding.
//!
//! The record is returned as zeroizing bytes and contains key material. The
//! platform seals it through its key-wrapping boundary before it reaches a
//! disk; this crate never writes it anywhere.

use zeroize::Zeroizing;

use crate::error::{LabError, LabResult};
use crate::keys::RootKey;
use crate::profile::KEY_LEN;
use crate::receive::ReceiveSession;
use crate::send::{SendState, SEND_RECORD_LEN};

/// Version byte of the session record. Bumped on any layout change.
pub const SESSION_RECORD_VERSION: u8 = 0x01;

/// Offset of the sending half inside the record.
const SEND_AT: usize = 1 + KEY_LEN;
/// Offset of the receiving half inside the record.
const RECEIVE_AT: usize = SEND_AT + SEND_RECORD_LEN;

/// Encoding of the whole session state.
pub struct SessionRecord;

impl SessionRecord {
    /// Serialise the root key and both halves.
    #[must_use]
    pub fn serialise(
        root_key: &RootKey,
        send: &SendState,
        receive: &ReceiveSession,
    ) -> Zeroizing<Vec<u8>> {
        Self::serialise_parts(root_key, &send.serialise_for_commit(), &receive.serialise())
    }

    /// Serialise from already-encoded halves.
    ///
    /// Used by the commit paths, which hold one half as bytes it projected and
    /// the other as a state it must write through unchanged.
    #[must_use]
    pub fn serialise_parts(
        root_key: &RootKey,
        send_half: &[u8],
        receive_half: &[u8],
    ) -> Zeroizing<Vec<u8>> {
        let mut out = Vec::with_capacity(RECEIVE_AT + receive_half.len());
        out.push(SESSION_RECORD_VERSION);
        out.extend_from_slice(root_key.expose());
        out.extend_from_slice(send_half);
        out.extend_from_slice(receive_half);
        Zeroizing::new(out)
    }

    /// Parse a record this crate produced and the platform made durable.
    ///
    /// Strict on the version byte, on the sending half's fixed width, and on
    /// trailing bytes: a record with anything left over is refused rather
    /// than partially accepted.
    pub fn restore(bytes: &[u8]) -> LabResult<(RootKey, SendState, ReceiveSession)> {
        if bytes.len() < RECEIVE_AT {
            return Err(LabError::InvalidProviderOutput);
        }
        if bytes[0] != SESSION_RECORD_VERSION {
            return Err(LabError::InvalidProviderOutput);
        }
        let root: [u8; KEY_LEN] = bytes[1..SEND_AT]
            .try_into()
            .map_err(|_| LabError::InvalidProviderOutput)?;
        let send = SendState::restore_from_committed(&bytes[SEND_AT..RECEIVE_AT])?;
        let (receive, consumed) = ReceiveSession::parse(&bytes[RECEIVE_AT..])?;
        if RECEIVE_AT + consumed != bytes.len() {
            return Err(LabError::InvalidProviderOutput);
        }
        Ok((RootKey::new(root), send, receive))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::counter::ChainIndex;
    use crate::keys::ChainKey;
    use crate::send::DurabilityReceipt;
    use crate::skipped::SkippedKeyId;

    fn root() -> RootKey {
        RootKey::new([0x30; KEY_LEN])
    }
    fn send_state() -> SendState {
        SendState::new_chain(
            crate::identity::SessionId::new([0xA5; crate::identity::SESSION_ID_LEN]),
            [0xD5; 32],
            ChainKey::new([0xC5; KEY_LEN]),
        )
    }
    fn receive_state() -> ReceiveSession {
        ReceiveSession::with_chain([0xD6; 32], ChainKey::new([0xC6; KEY_LEN]))
    }

    #[test]
    fn the_record_round_trips_both_halves_and_the_root_key() {
        let bytes = SessionRecord::serialise(&root(), &send_state(), &receive_state());
        let (restored_root, restored_send, restored_receive) =
            SessionRecord::restore(&bytes).unwrap();
        assert_eq!(restored_root, root());
        assert_eq!(restored_send, send_state());
        assert_eq!(restored_receive, receive_state());
        assert_eq!(
            SessionRecord::serialise(&restored_root, &restored_send, &restored_receive).to_vec(),
            bytes.to_vec(),
            "re-serialising produced different bytes"
        );
    }

    #[test]
    fn the_layout_is_version_root_send_receive() {
        let bytes = SessionRecord::serialise(&root(), &send_state(), &receive_state());
        assert_eq!(bytes[0], SESSION_RECORD_VERSION);
        assert_eq!(&bytes[1..33], root().expose());
        assert_eq!(
            &bytes[SEND_AT..RECEIVE_AT],
            send_state().serialise_for_commit().as_slice()
        );
        assert_eq!(&bytes[RECEIVE_AT..], receive_state().serialise().as_slice());
    }

    /// A receive session carrying retained keys, built through the real
    /// receive flow rather than by reaching into private fields.
    fn receive_state_with_retained_keys() -> ReceiveSession {
        use crate::header::Header;
        use crate::receive::{Authenticated, ReceiveReceipt};
        use crate::wire::{encode, Frame};

        let session = receive_state();
        let dh = *session.ratchet_public().expect("a chain is open");
        // A gap of three on the same chain retains indices 0, 1 and 2.
        let header = Header::new(dh, 0, 3);
        let framed = encode(&header, &[0xC1; 16], &[0x7A; 32]).expect("frames");
        let frame: Frame<'_> = crate::wire::decode(&framed).expect("decodes");
        let authenticated =
            Authenticated::unchecked_for_test(session.session(), &frame, &[]).expect("witness");

        let mut tentative = session.accept(authenticated, false).expect("accepted");
        let ids: Vec<SkippedKeyId> = tentative.expected_skipped_ids().to_vec();
        assert_eq!(ids.len(), 3);
        for (offset, id) in ids.iter().enumerate() {
            tentative
                .retain_derived(
                    *id,
                    crate::keys::MessageKey::new(
                        [0x90_u8.wrapping_add(u8::try_from(offset).unwrap_or(0)); KEY_LEN],
                    ),
                )
                .expect("retained");
        }
        tentative
            .freeze(&session, None)
            .expect("the candidate seals once every key is supplied");
        let token = tentative.token();
        let (_plaintext, after) = tentative
            .release(
                session,
                Zeroizing::new(b"body".to_vec()),
                ReceiveReceipt::for_receive(token, crate::identity::Revision::new(1)),
            )
            .expect("released");
        assert_eq!(after.skipped().len(), 3);
        after
    }

    #[test]
    fn a_send_commit_writes_the_receive_half_through_unchanged() {
        // The atomicity property in the direction that was broken before:
        // advancing the sending index must not disturb the receiving half,
        // and in particular must not lose its retained keys.
        let receive = receive_state_with_retained_keys();
        let receive_before = receive.serialise().to_vec();

        let send = send_state();
        let staged = send.stage(ChainKey::new([0xC7; KEY_LEN])).unwrap();
        let record = staged.commit_record(&root(), &receive);

        let (_, restored_send, restored_receive) = SessionRecord::restore(&record).unwrap();
        assert_eq!(
            restored_send.chain_index(),
            ChainIndex::at(1),
            "the sending index did not advance"
        );
        assert_eq!(
            restored_receive.serialise().to_vec(),
            receive_before,
            "a send commit altered the receiving half"
        );
        assert_eq!(
            restored_receive.skipped().len(),
            3,
            "a send commit lost the receiving half's retained keys"
        );
    }

    #[test]
    fn a_receive_commit_writes_the_send_half_through_unchanged() {
        use crate::header::Header;
        use crate::receive::Authenticated;
        use crate::wire::{decode, encode};

        // And the other direction: committing a receive must not roll the
        // sending index back or change its chain key.
        let send = send_state();
        let staged = send.stage(ChainKey::new([0xC9; KEY_LEN])).unwrap();
        let token = staged.token();
        let (_h, advanced_send) = staged
            .release(DurabilityReceipt::for_stage(
                token,
                crate::identity::Revision::new(1),
            ))
            .unwrap();
        let send_before = advanced_send.serialise_for_commit().to_vec();

        let receive = receive_state();
        let dh = *receive.ratchet_public().unwrap();
        let header = Header::new(dh, 0, 0);
        let framed = encode(&header, &[0xC1; 16], &[0x7A; 32]).unwrap();
        let frame = decode(&framed).unwrap();
        let mut tentative = receive
            .accept(
                Authenticated::unchecked_for_test(receive.session(), &frame, &[]).unwrap(),
                false,
            )
            .unwrap();
        tentative.freeze(&receive, None).unwrap();

        let record = tentative.commit_record(&root(), &advanced_send).unwrap();
        let (_, restored_send, restored_receive) = SessionRecord::restore(&record).unwrap();
        assert_eq!(
            restored_send.serialise_for_commit().to_vec(),
            send_before,
            "a receive commit altered the sending half"
        );
        assert_eq!(restored_receive.nr(), ChainIndex::at(1));
    }

    #[test]
    fn a_send_commit_then_release_leaves_a_record_matching_the_new_state() {
        let send = send_state();
        let receive = receive_state();
        let staged = send.stage(ChainKey::new([0xC8; KEY_LEN])).unwrap();
        let token = staged.token();
        let record = staged.commit_record(&root(), &receive).to_vec();
        let (_header, advanced) = staged
            .release(DurabilityReceipt::for_stage(
                token,
                crate::identity::Revision::new(1),
            ))
            .unwrap();
        assert_eq!(
            SessionRecord::serialise(&root(), &advanced, &receive).to_vec(),
            record,
            "what was committed is not what the session became"
        );
    }

    #[test]
    fn restore_refuses_a_foreign_version_every_truncation_and_a_trailing_byte() {
        let good = SessionRecord::serialise(&root(), &send_state(), &receive_state()).to_vec();

        for version in 0..=255u8 {
            if version == SESSION_RECORD_VERSION {
                continue;
            }
            let mut candidate = good.clone();
            candidate[0] = version;
            assert_eq!(
                SessionRecord::restore(&candidate).unwrap_err(),
                LabError::InvalidProviderOutput,
                "version {version:#04x} was accepted"
            );
        }

        for len in 0..good.len() {
            assert_eq!(
                SessionRecord::restore(&good[..len]).unwrap_err(),
                LabError::InvalidProviderOutput,
                "a {len}-byte prefix parsed"
            );
        }

        let mut trailing = good.clone();
        trailing.push(0x00);
        assert_eq!(
            SessionRecord::restore(&trailing).unwrap_err(),
            LabError::InvalidProviderOutput,
            "a trailing byte was ignored"
        );
    }

    #[test]
    fn restore_refuses_a_corrupt_sending_half() {
        let mut bytes = SessionRecord::serialise(&root(), &send_state(), &receive_state()).to_vec();
        // The sending half carries its own version byte; break it.
        bytes[SEND_AT] = 0xFF;
        assert_eq!(
            SessionRecord::restore(&bytes).unwrap_err(),
            LabError::InvalidProviderOutput
        );
    }

    #[test]
    fn the_record_carries_key_material_and_is_zeroizing() {
        let bytes = SessionRecord::serialise(&root(), &send_state(), &receive_state());
        // The root key is in there, which is why the type is Zeroizing.
        assert!(bytes.windows(KEY_LEN).any(|w| w == root().expose()));
        assert_eq!(bytes.len(), RECEIVE_AT + receive_state().serialise().len());
    }
}
