//! The bounded store of retained skipped message keys.
//!
//! Doc 23, Skips row: *"at most 2000 stored skipped keys per session; cap
//! checked before derivation/allocation; reject without mutation rather than
//! silently evict."* Retention row: *"Delete consumed message keys … no
//! timer-based skipped-key purge in this baseline."*
//!
//! ## The lookup key is the unnormalised DH bytes
//!
//! Doc 23: *"Apply RFC 7748 decoding without silently normalizing received
//! public-key bytes: authenticate and use the original bytes consistently for
//! header and skipped-key lookup."*
//!
//! So [`SkippedKeyId`] holds the DH field **exactly as it arrived**. Two curve
//! encodings that denote the same point are two different ids here, because
//! the bytes are what was authenticated and what a later header must match
//! byte for byte. Canonicalising them would make a retained key reachable by a
//! header that was never authenticated under those bytes.
//!
//! ## Why a `Vec` and not a map
//!
//! The ceiling is 2000, so a linear scan is bounded and cheap, and insertion
//! order is deterministic — which matters because the store is serialised into
//! the session's durable record and two runs must produce identical bytes. A
//! hash map would make the record's byte order depend on hashing.
//!
//! Nothing here derives a key. The values are message keys a provider would
//! have produced; this crate stores and deletes them and never looks inside.

use zeroize::Zeroizing;

use crate::error::{LabError, LabResult};
use crate::keys::MessageKey;
use crate::profile::{HEADER_DH_LEN, KEY_LEN, MAX_STORED_SKIPPED};

/// Identifies one retained skipped key: a sending chain, and an index in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SkippedKeyId {
    /// The sender's ratchet public key **exactly as received**. Never
    /// normalised; see the module documentation.
    pub dh: [u8; HEADER_DH_LEN],
    /// The index within that chain.
    pub index: u64,
}

impl SkippedKeyId {
    /// Encoded length of one entry: `dh(32) || index:u64BE(8) || key(32)`.
    pub const ENTRY_LEN: usize = HEADER_DH_LEN + 8 + KEY_LEN;

    /// Build an id from a header's DH field and an index.
    #[must_use]
    pub const fn new(dh: [u8; HEADER_DH_LEN], index: u64) -> Self {
        Self { dh, index }
    }
}

/// Retained skipped message keys for one session, bounded by
/// [`MAX_STORED_SKIPPED`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SkippedKeys {
    entries: Vec<(SkippedKeyId, MessageKey)>,
}

impl SkippedKeys {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many keys are retained.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing is retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// How many more keys may be retained before the ceiling.
    #[must_use]
    pub fn remaining_capacity(&self) -> usize {
        MAX_STORED_SKIPPED - self.entries.len()
    }

    /// Whether a key is retained for `id`.
    #[must_use]
    pub fn contains(&self, id: &SkippedKeyId) -> bool {
        self.entries.iter().any(|(stored, _)| stored == id)
    }

    /// Retain `key` under `id`.
    ///
    /// Refuses with [`LabError::SkipBudgetExceeded`] at the ceiling, **before
    /// anything is stored**, rather than evicting — doc 23 asks for a refusal.
    /// A duplicate id is [`LabError::InvalidProviderOutput`]: deriving the same
    /// `(chain, index)` twice is a logic error upstream, not a retention
    /// decision to make here.
    pub fn insert(&mut self, id: SkippedKeyId, key: MessageKey) -> LabResult<()> {
        if self.contains(&id) {
            return Err(LabError::InvalidProviderOutput);
        }
        if self.entries.len() >= MAX_STORED_SKIPPED {
            return Err(LabError::SkipBudgetExceeded);
        }
        self.entries.push((id, key));
        Ok(())
    }

    /// Consume the key for `id`, deleting it.
    ///
    /// Doc 23's Retention row requires a consumed message key be deleted, so
    /// this takes rather than borrows: there is no way to read a retained key
    /// without removing it.
    pub fn take(&mut self, id: &SkippedKeyId) -> Option<MessageKey> {
        let position = self.entries.iter().position(|(stored, _)| stored == id)?;
        Some(self.entries.remove(position).1)
    }

    /// Ids in retention order, for tests and for the durable record.
    pub fn ids(&self) -> impl Iterator<Item = &SkippedKeyId> {
        self.entries.iter().map(|(id, _)| id)
    }

    /// Erase everything. Doc 23: *"erase closed session state"*.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Encoded length of this store inside a session record.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        4 + self.entries.len() * SkippedKeyId::ENTRY_LEN
    }

    /// Serialise as `count:u32BE || [ dh(32) || index:u64BE || key(32) ]*`,
    /// in retention order.
    #[must_use]
    pub fn serialise(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Vec::with_capacity(self.encoded_len());
        // The ceiling is 2000, so the count always fits.
        let count = u32::try_from(self.entries.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&count.to_be_bytes());
        for (id, key) in &self.entries {
            out.extend_from_slice(&id.dh);
            out.extend_from_slice(&id.index.to_be_bytes());
            out.extend_from_slice(key.expose());
        }
        Zeroizing::new(out)
    }

    /// Serialise the store as it **would** be after consuming `remove` and
    /// retaining `add`, without changing this one.
    ///
    /// This exists so a tentative receive can produce its commit record
    /// before anything is applied: the projected bytes and the bytes the
    /// committed store later serialises to must be identical, and a test
    /// asserts that. Reading the retained key bytes has to happen inside this
    /// module, because [`Self::take`] is the only other way to see them and
    /// it deletes as it reads.
    ///
    /// Refuses with [`LabError::SkipBudgetExceeded`] if the projection would
    /// exceed [`MAX_STORED_SKIPPED`], and with
    /// [`LabError::InvalidProviderOutput`] on a duplicate or on a `remove`
    /// that is not present.
    pub fn serialise_projected(
        &self,
        remove: Option<&SkippedKeyId>,
        add: &[(SkippedKeyId, MessageKey)],
    ) -> LabResult<Zeroizing<Vec<u8>>> {
        if let Some(id) = remove {
            if !self.contains(id) {
                return Err(LabError::InvalidProviderOutput);
            }
        }
        let kept = self.entries.len() - usize::from(remove.is_some());
        let projected = kept
            .checked_add(add.len())
            .ok_or(LabError::SkipBudgetExceeded)?;
        if projected > MAX_STORED_SKIPPED {
            return Err(LabError::SkipBudgetExceeded);
        }

        let mut ids: Vec<&SkippedKeyId> = Vec::with_capacity(projected);
        let mut out = Vec::with_capacity(4 + projected * SkippedKeyId::ENTRY_LEN);
        let count = u32::try_from(projected).unwrap_or(u32::MAX);
        out.extend_from_slice(&count.to_be_bytes());

        let write = |id: &SkippedKeyId, key: &MessageKey, out: &mut Vec<u8>| {
            out.extend_from_slice(&id.dh);
            out.extend_from_slice(&id.index.to_be_bytes());
            out.extend_from_slice(key.expose());
        };
        for (id, key) in &self.entries {
            if Some(id) == remove {
                continue;
            }
            ids.push(id);
            write(id, key, &mut out);
        }
        for (id, key) in add {
            if ids.contains(&id) {
                return Err(LabError::InvalidProviderOutput);
            }
            ids.push(id);
            write(id, key, &mut out);
        }
        Ok(Zeroizing::new(out))
    }

    /// Parse what [`Self::serialise`] wrote, returning the store and how many
    /// bytes it consumed.
    ///
    /// Refuses a count above [`MAX_STORED_SKIPPED`], a truncated body, or a
    /// duplicate id, all with [`LabError::InvalidProviderOutput`]. The count
    /// is checked **before** any entry is read, so an absurd count cannot
    /// drive an allocation.
    pub fn parse(bytes: &[u8]) -> LabResult<(Self, usize)> {
        // Each conversion gets its own closure: a shared one is inferred at
        // its first use and then will not accept another error type.
        let count_bytes: [u8; 4] = bytes
            .get(..4)
            .ok_or(LabError::InvalidProviderOutput)?
            .try_into()
            .map_err(|_| LabError::InvalidProviderOutput)?;
        let count = usize::try_from(u32::from_be_bytes(count_bytes))
            .map_err(|_| LabError::InvalidProviderOutput)?;
        if count > MAX_STORED_SKIPPED {
            return Err(LabError::InvalidProviderOutput);
        }
        let body_len = count
            .checked_mul(SkippedKeyId::ENTRY_LEN)
            .ok_or(LabError::InvalidProviderOutput)?;
        let total = body_len
            .checked_add(4)
            .ok_or(LabError::InvalidProviderOutput)?;
        if bytes.len() < total {
            return Err(LabError::InvalidProviderOutput);
        }

        let mut store = Self::new();
        let slice_err = |_| LabError::InvalidProviderOutput;
        for entry in bytes[4..total].chunks_exact(SkippedKeyId::ENTRY_LEN) {
            let dh: [u8; HEADER_DH_LEN] = entry[..HEADER_DH_LEN].try_into().map_err(slice_err)?;
            let index_bytes: [u8; 8] = entry[HEADER_DH_LEN..HEADER_DH_LEN + 8]
                .try_into()
                .map_err(slice_err)?;
            let key: [u8; KEY_LEN] = entry[HEADER_DH_LEN + 8..].try_into().map_err(slice_err)?;
            store.insert(
                SkippedKeyId::new(dh, u64::from_be_bytes(index_bytes)),
                MessageKey::new(key),
            )?;
        }
        Ok((store, total))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dh(seed: u8) -> [u8; HEADER_DH_LEN] {
        [seed; HEADER_DH_LEN]
    }

    fn key(seed: u8) -> MessageKey {
        MessageKey::new([seed; KEY_LEN])
    }

    #[test]
    fn a_fresh_store_is_empty_and_has_the_full_ceiling_available() {
        let store = SkippedKeys::new();
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        assert_eq!(store.remaining_capacity(), MAX_STORED_SKIPPED);
    }

    #[test]
    fn a_retained_key_is_found_then_consumed_and_deleted() {
        let mut store = SkippedKeys::new();
        let id = SkippedKeyId::new(dh(1), 7);
        store.insert(id, key(0xAA)).unwrap();
        assert!(store.contains(&id));
        assert_eq!(store.len(), 1);

        assert_eq!(store.take(&id), Some(key(0xAA)));
        assert!(!store.contains(&id), "a consumed key was not deleted");
        assert_eq!(store.len(), 0);
        assert_eq!(store.take(&id), None, "a key was consumed twice");
    }

    #[test]
    fn equivalent_curve_encodings_are_distinct_lookup_keys() {
        // Doc 23 forbids normalising received public-key bytes. The X25519
        // high bit of the last byte is ignored by the curve, so these denote
        // the same point — and must remain two ids, because the bytes are
        // what was authenticated.
        let mut low = dh(3);
        low[31] &= 0x7f;
        let mut high = low;
        high[31] |= 0x80;

        let mut store = SkippedKeys::new();
        store.insert(SkippedKeyId::new(low, 1), key(0x11)).unwrap();
        assert!(store.contains(&SkippedKeyId::new(low, 1)));
        assert!(
            !store.contains(&SkippedKeyId::new(high, 1)),
            "a retained key was reachable under a byte string it was not stored under"
        );
        assert_eq!(store.take(&SkippedKeyId::new(high, 1)), None);
        // And both can coexist, which is the point: they are different chains.
        store.insert(SkippedKeyId::new(high, 1), key(0x22)).unwrap();
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn the_index_is_part_of_the_identity() {
        let mut store = SkippedKeys::new();
        store.insert(SkippedKeyId::new(dh(4), 1), key(1)).unwrap();
        assert!(!store.contains(&SkippedKeyId::new(dh(4), 2)));
        store.insert(SkippedKeyId::new(dh(4), 2), key(2)).unwrap();
        assert_eq!(store.len(), 2);
        assert_eq!(store.take(&SkippedKeyId::new(dh(4), 1)), Some(key(1)));
        assert_eq!(store.take(&SkippedKeyId::new(dh(4), 2)), Some(key(2)));
    }

    #[test]
    fn the_ceiling_is_accepted_at_its_limit_and_refused_one_over() {
        // At-boundary ACCEPTANCE: filling to exactly 2000 must work.
        let mut store = SkippedKeys::new();
        for index in 0..MAX_STORED_SKIPPED as u64 {
            store
                .insert(SkippedKeyId::new(dh(9), index), key(1))
                .unwrap_or_else(|e| panic!("insert {index} refused: {e}"));
        }
        assert_eq!(store.len(), MAX_STORED_SKIPPED);
        assert_eq!(store.remaining_capacity(), 0);

        let one_more = SkippedKeyId::new(dh(9), MAX_STORED_SKIPPED as u64);
        assert_eq!(
            store.insert(one_more, key(2)).unwrap_err(),
            LabError::SkipBudgetExceeded
        );
        // Refused without mutation, and without evicting anything.
        assert_eq!(store.len(), MAX_STORED_SKIPPED);
        assert!(!store.contains(&one_more));
        assert!(
            store.contains(&SkippedKeyId::new(dh(9), 0)),
            "the oldest key was evicted"
        );
    }

    #[test]
    fn consuming_one_key_frees_exactly_one_slot() {
        let mut store = SkippedKeys::new();
        for index in 0..MAX_STORED_SKIPPED as u64 {
            store
                .insert(SkippedKeyId::new(dh(9), index), key(1))
                .unwrap();
        }
        assert_eq!(store.take(&SkippedKeyId::new(dh(9), 500)), Some(key(1)));
        assert_eq!(store.remaining_capacity(), 1);
        store
            .insert(SkippedKeyId::new(dh(9), 9999), key(3))
            .expect("one slot was freed");
        assert_eq!(
            store
                .insert(SkippedKeyId::new(dh(9), 10000), key(3))
                .unwrap_err(),
            LabError::SkipBudgetExceeded
        );
    }

    #[test]
    fn a_duplicate_id_is_refused_as_a_logic_error() {
        let mut store = SkippedKeys::new();
        let id = SkippedKeyId::new(dh(5), 3);
        store.insert(id, key(1)).unwrap();
        assert_eq!(
            store.insert(id, key(2)).unwrap_err(),
            LabError::InvalidProviderOutput,
            "the same (chain, index) was derived twice without complaint"
        );
        assert_eq!(store.len(), 1);
        assert_eq!(store.take(&id), Some(key(1)), "the original was replaced");
    }

    #[test]
    fn clearing_erases_closed_session_state() {
        let mut store = SkippedKeys::new();
        for index in 0..10 {
            store
                .insert(SkippedKeyId::new(dh(6), index), key(1))
                .unwrap();
        }
        store.clear();
        assert!(store.is_empty());
        assert_eq!(store.remaining_capacity(), MAX_STORED_SKIPPED);
    }

    #[test]
    fn the_record_round_trips_in_retention_order() {
        let mut store = SkippedKeys::new();
        for (index, seed) in [(5u64, 0x51u8), (2, 0x52), (9, 0x53)] {
            store
                .insert(SkippedKeyId::new(dh(7), index), key(seed))
                .unwrap();
        }
        let bytes = store.serialise();
        assert_eq!(bytes.len(), store.encoded_len());
        assert_eq!(&bytes[..4], &3u32.to_be_bytes());

        let (restored, consumed) = SkippedKeys::parse(&bytes).unwrap();
        assert_eq!(consumed, bytes.len());
        assert_eq!(restored, store);
        assert_eq!(
            restored.ids().map(|i| i.index).collect::<Vec<_>>(),
            vec![5, 2, 9],
            "retention order was not preserved"
        );
        // Deterministic: the same store always serialises identically.
        assert_eq!(restored.serialise().to_vec(), bytes.to_vec());
    }

    #[test]
    fn an_empty_store_round_trips_as_four_bytes() {
        let store = SkippedKeys::new();
        let bytes = store.serialise();
        assert_eq!(bytes.to_vec(), vec![0, 0, 0, 0]);
        let (restored, consumed) = SkippedKeys::parse(&bytes).unwrap();
        assert_eq!(consumed, 4);
        assert!(restored.is_empty());
    }

    #[test]
    fn parse_refuses_an_absurd_count_before_allocating() {
        // A count of 2^32-1 would be 300 GiB of entries. It must be refused on
        // the count, not attempted.
        let mut bytes = u32::MAX.to_be_bytes().to_vec();
        bytes.extend_from_slice(&[0u8; 16]);
        assert_eq!(
            SkippedKeys::parse(&bytes).unwrap_err(),
            LabError::InvalidProviderOutput
        );
        // Exactly at the ceiling is a legitimate count, refused only because
        // the body is absent.
        let mut at_ceiling = u32::try_from(MAX_STORED_SKIPPED)
            .unwrap()
            .to_be_bytes()
            .to_vec();
        at_ceiling.extend_from_slice(&[0u8; 8]);
        assert_eq!(
            SkippedKeys::parse(&at_ceiling).unwrap_err(),
            LabError::InvalidProviderOutput
        );
    }

    #[test]
    fn parse_refuses_a_truncated_body_and_a_short_header() {
        let mut store = SkippedKeys::new();
        store.insert(SkippedKeyId::new(dh(8), 1), key(1)).unwrap();
        let full = store.serialise();
        for len in 0..full.len() {
            assert_eq!(
                SkippedKeys::parse(&full[..len]).unwrap_err(),
                LabError::InvalidProviderOutput,
                "a {len}-byte prefix parsed"
            );
        }
        assert!(SkippedKeys::parse(&full).is_ok());
    }

    #[test]
    fn parse_refuses_a_record_carrying_a_duplicate_id() {
        let mut bytes = 2u32.to_be_bytes().to_vec();
        for _ in 0..2 {
            bytes.extend_from_slice(&dh(1));
            bytes.extend_from_slice(&7u64.to_be_bytes());
            bytes.extend_from_slice(&[0xEE; KEY_LEN]);
        }
        assert_eq!(
            SkippedKeys::parse(&bytes).unwrap_err(),
            LabError::InvalidProviderOutput
        );
    }

    #[test]
    fn parse_reports_how_much_it_consumed_so_a_record_can_continue() {
        let mut store = SkippedKeys::new();
        store.insert(SkippedKeyId::new(dh(2), 4), key(1)).unwrap();
        let mut bytes = store.serialise().to_vec();
        bytes.extend_from_slice(b"trailing session fields");
        let (restored, consumed) = SkippedKeys::parse(&bytes).unwrap();
        assert_eq!(consumed, 4 + SkippedKeyId::ENTRY_LEN);
        assert_eq!(restored.len(), 1);
    }

    #[test]
    fn a_retained_key_never_reaches_debug_output() {
        let mut store = SkippedKeys::new();
        store
            .insert(SkippedKeyId::new(dh(1), 1), key(0xAB))
            .unwrap();
        let rendered = format!("{store:?}");
        assert!(rendered.contains("REDACTED"), "{rendered}");
        assert!(!rendered.contains("171"), "{rendered}");
    }
}
