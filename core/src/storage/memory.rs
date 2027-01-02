//! An in-memory [`LocalStore`] for tests and for hosts without a filesystem.

use crate::account::AccountBundle;
use crate::crypto::aead::Envelope;
use crate::error::{CoreError, CoreResult};
use crate::oplog::head::VaultHead;
use crate::oplog::op::{OpHash, StoredOp};
use crate::storage::{check_schema, LocalStore, META_SCHEMA_VERSION, SCHEMA_VERSION};
use crate::sync::SyncStateRecord;
use std::collections::{BTreeMap, BTreeSet};

/// A store that lives in process memory.
#[derive(Debug, Clone, Default)]
pub struct MemoryStore {
    ops: BTreeMap<([u8; 16], OpHash), StoredOp>,
    heads: BTreeMap<[u8; 16], VaultHead>,
    bundles: BTreeMap<[u8; 16], AccountBundle>,
    vault_keys: BTreeMap<([u8; 16], [u8; 16]), Envelope>,
    meta: BTreeMap<String, Vec<u8>>,
    sync_state: BTreeMap<[u8; 16], SyncStateRecord>,
    accepted: BTreeSet<([u8; 16], OpHash)>,
}

impl MemoryStore {
    /// An empty store with the current schema version recorded.
    pub fn new() -> Self {
        let mut store = Self::default();
        store.meta.insert(
            META_SCHEMA_VERSION.to_string(),
            SCHEMA_VERSION.to_be_bytes().to_vec(),
        );
        store
    }
}

impl LocalStore for MemoryStore {
    fn schema_version(&self) -> CoreResult<u32> {
        let raw = self
            .meta
            .get(META_SCHEMA_VERSION)
            .ok_or(CoreError::UnsupportedSchemaVersion)?;
        if raw.len() != 4 {
            return Err(CoreError::UnsupportedSchemaVersion);
        }
        let mut bytes = [0u8; 4];
        bytes.copy_from_slice(raw);
        let version = u32::from_be_bytes(bytes);
        check_schema(version)?;
        Ok(version)
    }

    fn put_op(&mut self, op: &StoredOp) -> CoreResult<()> {
        let hash = op.hash()?;
        let key = (*op.op().vault_id(), hash);
        // Re-storing the same op is a no-op (trait contract).
        if self.ops.contains_key(&key) {
            return Ok(());
        }
        // S3 B1 (2026-12-30c): the same in-store guard as the SQLite store —
        // every parent must already exist in this vault, otherwise the write
        // is based on replaced history: UnknownParent, nothing written.
        for parent in op.op().parents() {
            if !self.ops.contains_key(&(*op.op().vault_id(), *parent)) {
                return Err(CoreError::UnknownParent);
            }
        }
        self.ops.insert(key, op.clone());
        Ok(())
    }

    fn get_op(&self, vault_id: &[u8; 16], hash: &OpHash) -> CoreResult<Option<StoredOp>> {
        Ok(self.ops.get(&(*vault_id, *hash)).cloned())
    }

    fn list_ops(&self, vault_id: &[u8; 16]) -> CoreResult<Vec<StoredOp>> {
        let mut ops: Vec<StoredOp> = self
            .ops
            .iter()
            .filter(|((id, _), _)| id == vault_id)
            .map(|(_, op)| op.clone())
            .collect();
        ops.sort_by_key(|op| (op.op().lamport(), *op.op().op_id()));
        Ok(ops)
    }

    fn count_ops(&self, vault_id: &[u8; 16]) -> CoreResult<usize> {
        Ok(self.ops.keys().filter(|(id, _)| id == vault_id).count())
    }

    fn put_head(&mut self, head: &VaultHead) -> CoreResult<()> {
        // Re-storing the identical head is a no-op.
        if let Some(existing) = self.heads.get(head.vault_id()) {
            if existing.to_cbor()? == head.to_cbor()? {
                return Ok(());
            }
        }
        // S3 B1: same in-store guard as the SQLite store — a head may only
        // name ops that exist in this vault.
        for tip in head.heads() {
            if !self.ops.contains_key(&(*head.vault_id(), *tip)) {
                return Err(CoreError::UnknownParent);
            }
        }
        self.heads.insert(*head.vault_id(), head.clone());
        Ok(())
    }

    fn get_head(&self, vault_id: &[u8; 16]) -> CoreResult<Option<VaultHead>> {
        Ok(self.heads.get(vault_id).cloned())
    }

    fn put_bundle(&mut self, bundle: &AccountBundle) -> CoreResult<()> {
        self.bundles.insert(*bundle.account_id(), bundle.clone());
        Ok(())
    }

    fn get_bundle(&self, account_id: &[u8; 16]) -> CoreResult<Option<AccountBundle>> {
        Ok(self.bundles.get(account_id).cloned())
    }

    fn list_account_ids(&self) -> CoreResult<Vec<[u8; 16]>> {
        Ok(self.bundles.keys().copied().collect())
    }

    fn put_vault_key(
        &mut self,
        vault_id: &[u8; 16],
        key_id: &[u8; 16],
        envelope: &Envelope,
    ) -> CoreResult<()> {
        let key = (*vault_id, *key_id);
        if let Some(existing) = self.vault_keys.get(&key) {
            if existing.to_cbor()? != envelope.to_cbor()? {
                return Err(CoreError::VaultKeyMismatch);
            }
            return Ok(());
        }
        self.vault_keys.insert(key, envelope.clone());
        Ok(())
    }

    fn get_vault_key(
        &self,
        vault_id: &[u8; 16],
        key_id: &[u8; 16],
    ) -> CoreResult<Option<Envelope>> {
        Ok(self.vault_keys.get(&(*vault_id, *key_id)).cloned())
    }

    fn list_vault_keys(&self, vault_id: &[u8; 16]) -> CoreResult<Vec<([u8; 16], Envelope)>> {
        Ok(self
            .vault_keys
            .iter()
            .filter(|((id, _), _)| id == vault_id)
            .map(|((_, kid), env)| (*kid, env.clone()))
            .collect())
    }

    fn rekey_vault_key(
        &mut self,
        vault_id: &[u8; 16],
        from_key_id: &[u8; 16],
        to_key_id: &[u8; 16],
        envelope: &Envelope,
    ) -> CoreResult<()> {
        self.vault_keys.remove(&(*vault_id, *from_key_id));
        self.put_vault_key(vault_id, to_key_id, envelope)
    }

    fn put_meta(&mut self, key: &str, value: &[u8]) -> CoreResult<()> {
        if key == META_SCHEMA_VERSION {
            return Err(CoreError::StorageFailure);
        }
        self.meta.insert(key.to_string(), value.to_vec());
        Ok(())
    }

    fn get_meta(&self, key: &str) -> CoreResult<Option<Vec<u8>>> {
        Ok(self.meta.get(key).cloned())
    }

    fn delete_meta(&mut self, key: &str) -> CoreResult<()> {
        self.meta.remove(key);
        Ok(())
    }

    fn delete_vault(&mut self, vault_id: &[u8; 16]) -> CoreResult<()> {
        self.ops.retain(|(id, _), _| id != vault_id);
        self.heads.remove(vault_id);
        self.vault_keys.retain(|(id, _), _| id != vault_id);
        self.sync_state.remove(vault_id);
        self.accepted.retain(|(id, _)| id != vault_id);
        Ok(())
    }

    fn put_sync_state(&mut self, vault_id: &[u8; 16], record: &SyncStateRecord) -> CoreResult<()> {
        self.sync_state.insert(*vault_id, record.clone());
        Ok(())
    }

    fn get_sync_state(&self, vault_id: &[u8; 16]) -> CoreResult<Option<SyncStateRecord>> {
        Ok(self.sync_state.get(vault_id).cloned())
    }

    fn mark_op_accepted(&mut self, vault_id: &[u8; 16], hash: &OpHash) -> CoreResult<()> {
        self.accepted.insert((*vault_id, *hash));
        Ok(())
    }

    fn list_accepted_ops(&self, vault_id: &[u8; 16]) -> CoreResult<Vec<OpHash>> {
        Ok(self
            .accepted
            .iter()
            .filter(|(id, _)| id == vault_id)
            .map(|(_, hash)| *hash)
            .collect())
    }

    fn commit_sync_point(
        &mut self,
        vault_id: &[u8; 16],
        ops: &[StoredOp],
        head: Option<&VaultHead>,
        record: Option<&SyncStateRecord>,
        newly_accepted: &[OpHash],
    ) -> CoreResult<()> {
        // In memory there is no crash between writes; apply in the same
        // order the SQLite store uses inside its transaction.
        // S3 (B1): the same compare-and-swap guard as the SQLite store —
        // every parent must exist in the store or in this batch, otherwise
        // the write attaches to replaced history (UnknownParent).
        let batch: std::collections::BTreeSet<OpHash> =
            ops.iter().map(|op| op.hash()).collect::<CoreResult<_>>()?;
        for op in ops {
            for parent in op.op().parents() {
                if batch.contains(parent) {
                    continue;
                }
                if self.get_op(vault_id, parent)?.is_none() {
                    return Err(CoreError::UnknownParent);
                }
            }
        }
        // S3 B1 (2026-12-30c): the head may only name ops in the store or
        // this batch — checked here, before any mutation, so a refusal
        // leaves the store untouched.
        if let Some(head) = head {
            for tip in head.heads() {
                if batch.contains(tip) {
                    continue;
                }
                if self.get_op(vault_id, tip)?.is_none() {
                    return Err(CoreError::UnknownParent);
                }
            }
        }
        for op in ops {
            // Direct insert: the batch guard above is order-independent, so
            // the per-op put_op guard (store-only) must not re-run here.
            let hash = op.hash()?;
            self.ops.insert((*op.op().vault_id(), hash), op.clone());
        }
        if let Some(head) = head {
            self.put_head(head)?;
        }
        if let Some(record) = record {
            self.put_sync_state(vault_id, record)?;
        }
        for hash in newly_accepted {
            self.mark_op_accepted(vault_id, hash)?;
        }
        Ok(())
    }

    fn replace_rebuilt_ops(
        &mut self,
        vault_id: &[u8; 16],
        replaced: &[OpHash],
        ops: &[StoredOp],
        head: Option<&VaultHead>,
        record: Option<&SyncStateRecord>,
    ) -> CoreResult<()> {
        // S2 review 1.2: apply to a clone and swap only on success, so a
        // failure leaves the old state complete (the SQLite store gets the
        // same guarantee from its transaction).
        let mut next = self.clone();
        for hash in replaced {
            next.ops.remove(&(*vault_id, *hash));
            next.accepted.remove(&(*vault_id, *hash));
        }
        for op in ops {
            let hash = op.hash()?;
            next.ops.insert((*vault_id, hash), op.clone());
            next.accepted.insert((*vault_id, hash));
        }
        if let Some(head) = head {
            next.heads.insert(*vault_id, head.clone());
        }
        if let Some(record) = record {
            next.sync_state.insert(*vault_id, record.clone());
        }
        *self = next;
        Ok(())
    }

    fn commit_removal(
        &mut self,
        vault_id: &[u8; 16],
        ops: &[StoredOp],
        head: &VaultHead,
        new_key: (&[u8; 16], &Envelope),
    ) -> CoreResult<()> {
        // Apply to a clone and swap only on success, so a failure leaves
        // the old state complete (the SQLite store gets the same guarantee
        // from its transaction).
        let mut next = self.clone();
        for op in ops {
            let hash = op.hash()?;
            next.ops.insert((*vault_id, hash), op.clone());
            next.accepted.insert((*vault_id, hash));
        }
        next.heads.insert(*vault_id, head.clone());
        next.put_vault_key(vault_id, new_key.0, new_key.1)?;
        *self = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::VaultKey;
    use crate::crypto::signing::{DeviceCertificate, SigningKeyPair, Timestamp};
    use crate::oplog::devices::DeviceRegistry;
    use crate::oplog::op::{Op, OpKind};

    const ACCOUNT: [u8; 16] = [0xA1; 16];
    const VAULT: [u8; 16] = [0x22; 16];
    const ITEM: [u8; 16] = [0x33; 16];
    const DEVICE: [u8; 16] = [0xD1; 16];

    fn at(text: &str) -> Timestamp {
        Timestamp::parse(text).expect("timestamp")
    }

    fn op(signer: &SigningKeyPair, vk: &VaultKey) -> StoredOp {
        let payload =
            Op::seal_payload(vk, &VAULT, &ITEM, OpKind::Create, b"payload").expect("seal");
        Op::new(
            VAULT,
            [1u8; 16],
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
        .sign(signer)
        .expect("sign")
    }

    fn head(signer: &SigningKeyPair, hash: [u8; 32]) -> VaultHead {
        VaultHead::create(
            signer,
            VAULT,
            DEVICE,
            vec![hash],
            1,
            1,
            at("2026-11-05T10:05:00Z"),
        )
        .expect("head")
    }

    #[test]
    fn stores_and_lists_ops_heads_and_keys() {
        let identity = SigningKeyPair::from_seed([1u8; 32]);
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        let mut store = MemoryStore::new();
        assert_eq!(store.schema_version().expect("schema"), SCHEMA_VERSION);

        let stored = op(&device, &vk);
        store.put_op(&stored).expect("put");
        store.put_op(&stored).expect("idempotent");
        assert_eq!(store.count_ops(&VAULT).expect("count"), 1);

        let head = head(&device, stored.hash().expect("hash"));
        store.put_head(&head).expect("head");
        assert_eq!(
            store
                .get_head(&VAULT)
                .expect("get")
                .expect("head")
                .hash()
                .expect("hash"),
            head.hash().expect("hash")
        );

        let envelope = crate::crypto::aead::seal(
            &crate::crypto::aead::AeadKey::from_bytes([7u8; 32]),
            &crate::crypto::aad::Aad::builder(crate::crypto::aad::RecordType::ItemField)
                .vault(VAULT)
                .item(ITEM)
                .field("password")
                .build()
                .expect("aad"),
            b"x",
        )
        .expect("seal");
        let key_id = crate::crypto::keys::vault_key_id(
            &crate::crypto::keys::VaultKey::from_bytes([3u8; 32]),
            &VAULT,
        );
        store.put_vault_key(&VAULT, &key_id, &envelope).expect("vk");
        assert!(store.get_vault_key(&VAULT, &key_id).expect("get").is_some());

        store.delete_vault(&VAULT).expect("delete");
        assert_eq!(store.count_ops(&VAULT).expect("count"), 0);
        assert!(store.get_head(&VAULT).expect("head").is_none());
        let _ = DeviceCertificate::create(
            &identity,
            ACCOUNT,
            DEVICE,
            device.public_bytes(),
            at("2026-11-05T09:00:00Z"),
        )
        .expect("cert");
        let _ = DeviceRegistry::new(ACCOUNT, identity.public_bytes());
    }

    #[test]
    fn the_schema_key_cannot_be_overwritten() {
        let mut store = MemoryStore::new();
        assert!(store.put_meta(META_SCHEMA_VERSION, &[9, 9, 9, 9]).is_err());
        store.put_meta("ui.theme", b"dark").expect("meta");
        assert_eq!(
            store.get_meta("ui.theme").expect("meta").expect("value"),
            b"dark"
        );
    }

    /// B1 (2026-12-30c): the same in-store guard as the SQLite store —
    /// put_op refuses an op whose parents are missing, put_head refuses a
    /// head naming missing ops, and both write nothing.
    #[test]
    fn put_op_and_put_head_refuse_replaced_history() {
        let identity = SigningKeyPair::from_seed([1u8; 32]);
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        let mut store = MemoryStore::new();

        let stored = op(&device, &vk);
        store.put_op(&stored).expect("put");
        let stored_hash = stored.hash().expect("hash");

        // An op whose parent exists nowhere: refused, nothing written.
        let stale = {
            let payload = Op::seal_payload(&vk, &VAULT, &ITEM, OpKind::Update, b"x").expect("seal");
            Op::new(
                VAULT,
                [7u8; 16],
                vec![[0xEE; 32]],
                2,
                DEVICE,
                at("2026-11-05T10:06:00Z"),
                OpKind::Update,
                Some(ITEM),
                payload,
                crate::crypto::keys::vault_key_id(&vk, &VAULT),
            )
            .expect("op")
            .sign(&device)
            .expect("sign")
        };
        let err = store.put_op(&stale).expect_err("stale op must be refused");
        assert_eq!(err, CoreError::UnknownParent);
        assert_eq!(store.count_ops(&VAULT).expect("count"), 1);

        // An op whose parent IS present: accepted; re-store is a no-op.
        let child = {
            let payload = Op::seal_payload(&vk, &VAULT, &ITEM, OpKind::Update, b"y").expect("seal");
            Op::new(
                VAULT,
                [8u8; 16],
                vec![stored_hash],
                2,
                DEVICE,
                at("2026-11-05T10:06:00Z"),
                OpKind::Update,
                Some(ITEM),
                payload,
                crate::crypto::keys::vault_key_id(&vk, &VAULT),
            )
            .expect("op")
            .sign(&device)
            .expect("sign")
        };
        store.put_op(&child).expect("child with present parent");
        store.put_op(&child).expect("idempotent re-store");
        assert_eq!(store.count_ops(&VAULT).expect("count"), 2);

        // A head naming a missing op: refused, nothing written.
        let stale_head = VaultHead::create(
            &device,
            VAULT,
            DEVICE,
            vec![[0xEE; 32]],
            2,
            2,
            at("2026-11-05T10:07:00Z"),
        )
        .expect("head");
        let err = store.put_head(&stale_head).expect_err("stale head refused");
        assert_eq!(err, CoreError::UnknownParent);
        assert!(store.get_head(&VAULT).expect("head").is_none());

        // A head naming present ops: accepted.
        let good_head = head(&device, stored_hash);
        store.put_head(&good_head).expect("good head");
        let _ = identity;
    }
}
