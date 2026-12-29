//! The on-disk sync state record (S2-C.1).
//!
//! Until S2 the whole [`VaultSyncState`](crate::sync::engine::VaultSyncState)
//! lived in memory only: a restart lost the pending queue, the pull cursor,
//! the "not yet verified" flag and the last verified server head. This
//! record is what the store persists per vault so a restart resumes exactly
//! where the engine stopped.
//!
//! The record holds no plaintext: pending and clock-held ops are stored as
//! their canonical signed CBOR (ciphertext payloads), the cursor and the
//! pinned head are hashes and signed heads. It is written together with the
//! ops and the local head in ONE store transaction
//! ([`LocalStore::commit_sync_point`](crate::storage::LocalStore)).

use crate::cbor::{as_array, as_bool, as_bytes, bytes as cbor_bytes, parse_map, text as cbor_text};
use crate::crypto::aad::{canonical_bytes, canonical_map};
use crate::error::{CoreError, CoreResult};
use crate::oplog::head::VaultHead;
use crate::oplog::op::{OpHash, StoredOp};
use ciborium::value::Value;

/// Everything the sync engine must survive a restart with (S2-C.1, C.5).
#[derive(Debug, Clone, Default)]
pub struct SyncStateRecord {
    /// Locally produced ops not yet acknowledged by the backend.
    pub pending: Vec<StoredOp>,
    /// Ops the backend refused as dated too far in the future (S2-B.5),
    /// together with their dependents.
    pub clock_held: Vec<StoredOp>,
    /// The relay's (lamport, op_hash) position of the last pulled op.
    pub last_pull_cursor: Option<OpHash>,
    /// The "not yet verified" (TOFU) flag — true until a second device or
    /// safety code confirms the tip.
    pub is_tofu: bool,
    /// The last verified SERVER head. Kept strictly separate from the local
    /// head (`LocalStore::get_head` is the local one).
    pub pinned_head: Option<VaultHead>,
    /// S2-C.5: ops were pushed and acknowledged, but no head naming them
    /// has been published yet. A restart must still publish that head even
    /// with an empty queue, or other devices would never see the ops.
    pub head_unpublished: bool,
}

impl SyncStateRecord {
    /// Canonical CBOR. Optional fields are null when absent; unknown keys,
    /// duplicates and wrong types are rejected on parse.
    pub fn to_cbor(&self) -> CoreResult<Vec<u8>> {
        let encode_ops = |ops: &[StoredOp]| -> CoreResult<Value> {
            let mut encoded = Vec::with_capacity(ops.len());
            for op in ops {
                encoded.push(cbor_bytes(&op.to_cbor()?));
            }
            Ok(Value::Array(encoded))
        };
        let entries = vec![
            ("type", cbor_text("sync-state")),
            ("pending", encode_ops(&self.pending)?),
            ("clock_held", encode_ops(&self.clock_held)?),
            (
                "cursor",
                match &self.last_pull_cursor {
                    Some(hash) => cbor_bytes(hash),
                    None => Value::Null,
                },
            ),
            ("tofu", Value::Bool(self.is_tofu)),
            (
                "pinned_head",
                match &self.pinned_head {
                    Some(head) => cbor_bytes(&head.to_cbor()?),
                    None => Value::Null,
                },
            ),
            ("head_unpublished", Value::Bool(self.head_unpublished)),
        ];
        Ok(canonical_bytes(&canonical_map(entries))?)
    }

    /// Parses a record, rejecting anything outside the closed key set.
    pub fn from_cbor(bytes: &[u8]) -> CoreResult<Self> {
        let entries = parse_map(bytes)?;
        let expected = [
            "type",
            "pending",
            "clock_held",
            "cursor",
            "tofu",
            "pinned_head",
            "head_unpublished",
        ];
        if entries.len() != expected.len() {
            return Err(CoreError::MalformedPayload);
        }
        for (key, _) in &entries {
            if !expected.contains(&key.as_str()) {
                return Err(CoreError::MalformedPayload);
            }
        }
        let find = |name: &str| -> CoreResult<&Value> {
            entries
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value)
                .ok_or(CoreError::MalformedPayload)
        };
        if crate::cbor::as_text(find("type")?)? != "sync-state" {
            return Err(CoreError::MalformedPayload);
        }
        let decode_ops = |value: &Value| -> CoreResult<Vec<StoredOp>> {
            let mut ops = Vec::new();
            for entry in as_array(value)? {
                ops.push(StoredOp::from_cbor(as_bytes(entry)?)?);
            }
            Ok(ops)
        };
        let cursor = match find("cursor")? {
            Value::Null => None,
            value => Some(crate::cbor::as_hash32(value)?),
        };
        let pinned_head = match find("pinned_head")? {
            Value::Null => None,
            value => Some(VaultHead::from_cbor(as_bytes(value)?)?),
        };
        Ok(Self {
            pending: decode_ops(find("pending")?)?,
            clock_held: decode_ops(find("clock_held")?)?,
            last_pull_cursor: cursor,
            is_tofu: as_bool(find("tofu")?)?,
            pinned_head,
            head_unpublished: as_bool(find("head_unpublished")?)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::VaultKey;
    use crate::crypto::signing::{SigningKeyPair, Timestamp};
    use crate::oplog::op::{Op, OpKind};

    const VAULT: [u8; 16] = [0x22; 16];
    const ITEM: [u8; 16] = [0x33; 16];
    const DEVICE: [u8; 16] = [0xD1; 16];

    fn at(text: &str) -> Timestamp {
        Timestamp::parse(text).expect("timestamp")
    }

    fn demo_op(device: &SigningKeyPair, vk: &VaultKey, op_id: u8) -> StoredOp {
        let payload =
            Op::seal_payload(vk, &VAULT, &ITEM, OpKind::Create, b"payload").expect("seal");
        Op::new(
            VAULT,
            [op_id; 16],
            vec![],
            1,
            DEVICE,
            at("2026-11-05T10:00:00Z"),
            OpKind::Create,
            Some(ITEM),
            payload,
            crate::crypto::keys::vault_key_id(vk, &VAULT),
        )
        .expect("op")
        .sign(device)
        .expect("sign")
    }

    #[test]
    fn round_trips_every_field() {
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        let op = demo_op(&device, &vk, 1);
        let head = VaultHead::create(
            &device,
            VAULT,
            DEVICE,
            vec![op.hash().expect("hash")],
            1,
            1,
            at("2026-11-05T10:05:00Z"),
        )
        .expect("head");
        let record = SyncStateRecord {
            pending: vec![op.clone()],
            clock_held: vec![demo_op(&device, &vk, 2)],
            last_pull_cursor: Some([7u8; 32]),
            is_tofu: true,
            pinned_head: Some(head.clone()),
            head_unpublished: true,
        };
        let bytes = record.to_cbor().expect("encode");
        let parsed = SyncStateRecord::from_cbor(&bytes).expect("decode");
        assert_eq!(parsed.pending.len(), 1);
        assert_eq!(parsed.clock_held.len(), 1);
        assert_eq!(parsed.last_pull_cursor, Some([7u8; 32]));
        assert!(parsed.is_tofu);
        assert!(parsed.head_unpublished);
        assert_eq!(
            parsed
                .pinned_head
                .as_ref()
                .expect("head")
                .hash()
                .expect("hash"),
            head.hash().expect("hash")
        );
        assert_eq!(
            parsed.pending[0].hash().expect("hash"),
            op.hash().expect("hash")
        );
    }

    #[test]
    fn empty_record_round_trips_and_unknown_keys_are_rejected() {
        let record = SyncStateRecord::default();
        let bytes = record.to_cbor().expect("encode");
        let parsed = SyncStateRecord::from_cbor(&bytes).expect("decode");
        assert!(parsed.pending.is_empty());
        assert!(parsed.last_pull_cursor.is_none());
        assert!(parsed.pinned_head.is_none());
        assert!(!parsed.is_tofu);
        assert!(!parsed.head_unpublished);

        // An unknown key is refused, not ignored.
        let mut entries = match ciborium::de::from_reader::<Value, _>(&bytes[..]).expect("decode") {
            Value::Map(entries) => entries,
            _ => panic!("map"),
        };
        entries.push((cbor_text("extra"), Value::Bool(true)));
        let tampered = canonical_bytes(&Value::Map(entries)).expect("encode");
        assert!(SyncStateRecord::from_cbor(&tampered).is_err());
    }
}
