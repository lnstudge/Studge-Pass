//! Local encrypted storage (task item 3, D-0306).
//!
//! The store holds exactly three kinds of record: op ciphertext with its signed
//! header, sealed key envelopes (account bundle, vault keys) and non-secret
//! metadata. There is no plaintext table and no plaintext column, so copying
//! the database of a locked device tells an attacker nothing it could not read
//! from the relay.
//!
//! Two implementations exist: [`MemoryStore`] for tests and the browser-shaped
//! clients, and the SQLite store (native targets) for the CLI and desktop.

pub mod memory;

#[cfg(not(target_arch = "wasm32"))]
pub mod sqlite;

pub use memory::MemoryStore;

#[cfg(not(target_arch = "wasm32"))]
pub use sqlite::SqliteStore;

use crate::account::AccountBundle;
use crate::crypto::aead::Envelope;
use crate::error::CoreResult;
use crate::oplog::head::VaultHead;
use crate::oplog::op::{OpHash, StoredOp};
use crate::sync::SyncStateRecord;

/// The storage schema this build writes.
///
/// v3 (K2): vault keys are stored by vault id AND key id, so every key a
/// vault has ever used is kept and a new key never overwrites an old one.
/// A v3 build migrates a v1 or v2 database on open in one transaction; an
/// older build refuses a v3 database with `UnsupportedSchemaVersion` (no
/// downgrade path).
pub const SCHEMA_VERSION: u32 = 3;

/// Reserved `key_id` for vault-key rows written before schema v3 that have
/// not been re-keyed yet. A pre-v3 row carries no key id — computing one
/// needs the unwrapped key, which the store does not have at open time —
/// so it migrates under this sentinel and is re-keyed at first unlock
/// ([`LocalStore::rekey_vault_key`]). Never a real key id.
pub const LEGACY_VAULT_KEY_ID: [u8; 16] = [0u8; 16];

/// The metadata key that records [`SCHEMA_VERSION`].
pub const META_SCHEMA_VERSION: &str = "schema_version";

/// A local, append-only store of ciphertext.
pub trait LocalStore {
    /// The schema version recorded in the store.
    fn schema_version(&self) -> CoreResult<u32>;

    /// Stores an op by hash. Re-storing the same op is a no-op.
    ///
    /// S3 B1 (2026-12-30c): the compare-and-swap guard lives INSIDE the
    /// store — every parent of the op must already exist in this vault,
    /// checked in the same transaction as the insert. An op prepared from
    /// replaced history (a restore) is refused with
    /// [`CoreError::UnknownParent`] and writes nothing, so no caller can
    /// forget the check. Writers that also advance the head must use
    /// [`LocalStore::commit_sync_point`] so op and head land in ONE
    /// transaction.
    fn put_op(&mut self, op: &StoredOp) -> CoreResult<()>;

    /// Reads an op by hash.
    fn get_op(&self, vault_id: &[u8; 16], hash: &OpHash) -> CoreResult<Option<StoredOp>>;

    /// Every op of a vault, ordered by `(lamport, hash)`.
    fn list_ops(&self, vault_id: &[u8; 16]) -> CoreResult<Vec<StoredOp>>;

    /// Number of stored ops for a vault.
    fn count_ops(&self, vault_id: &[u8; 16]) -> CoreResult<usize>;

    /// Stores the latest verified head for a vault.
    ///
    /// S3 B1: same in-store guard as [`LocalStore::put_op`] — every op the
    /// head names must exist in this vault, checked in the same transaction
    /// as the write; a head prepared from replaced history is refused with
    /// [`CoreError::UnknownParent`] and writes nothing. Re-storing the
    /// identical head is a no-op.
    fn put_head(&mut self, head: &VaultHead) -> CoreResult<()>;

    /// The latest stored head for a vault.
    fn get_head(&self, vault_id: &[u8; 16]) -> CoreResult<Option<VaultHead>>;

    /// Stores the account record (all envelopes).
    fn put_bundle(&mut self, bundle: &AccountBundle) -> CoreResult<()>;

    /// The account record, if present.
    fn get_bundle(&self, account_id: &[u8; 16]) -> CoreResult<Option<AccountBundle>>;

    /// Every account id with a stored record (used e.g. to sweep legacy
    /// keyring entries for all local accounts, not only the unlocked one).
    fn list_account_ids(&self) -> CoreResult<Vec<[u8; 16]>>;

    /// Stores a wrapped vault key under its `key_id` (K2, SPEC §6.1a).
    /// A new key never overwrites an old one: rows are keyed by
    /// (vault_id, key_id). Storing the same envelope again is a no-op; a
    /// DIFFERENT envelope under an existing (vault_id, key_id) is refused
    /// with `CoreError::VaultKeyMismatch`.
    fn put_vault_key(
        &mut self,
        vault_id: &[u8; 16],
        key_id: &[u8; 16],
        envelope: &Envelope,
    ) -> CoreResult<()>;

    /// The wrapped vault key stored under `key_id`, if present.
    fn get_vault_key(&self, vault_id: &[u8; 16], key_id: &[u8; 16])
        -> CoreResult<Option<Envelope>>;

    /// Every wrapped vault key stored for a vault, as (key_id, envelope)
    /// pairs sorted by key_id — including any not-yet-re-keyed legacy row
    /// ([`LEGACY_VAULT_KEY_ID`]).
    fn list_vault_keys(&self, vault_id: &[u8; 16]) -> CoreResult<Vec<([u8; 16], Envelope)>>;

    /// Re-keys a stored vault key in ONE transaction (K2): removes the row
    /// under `from_key_id` (typically [`LEGACY_VAULT_KEY_ID`]) and stores
    /// the same envelope under `to_key_id`. A failure leaves the old row
    /// complete.
    fn rekey_vault_key(
        &mut self,
        vault_id: &[u8; 16],
        from_key_id: &[u8; 16],
        to_key_id: &[u8; 16],
        envelope: &Envelope,
    ) -> CoreResult<()>;

    /// Stores non-secret metadata (schema version, UI preferences).
    fn put_meta(&mut self, key: &str, value: &[u8]) -> CoreResult<()>;

    /// Reads non-secret metadata.
    fn get_meta(&self, key: &str) -> CoreResult<Option<Vec<u8>>>;

    /// Deletes one metadata key (e.g. clearing the HIBP cache on disable).
    fn delete_meta(&mut self, key: &str) -> CoreResult<()>;

    /// Removes every record of one vault (ops, head, wrapped key, sync
    /// state, accepted-op set).
    fn delete_vault(&mut self, vault_id: &[u8; 16]) -> CoreResult<()>;

    /// Stores the per-vault sync state record (S2-C.1).
    fn put_sync_state(&mut self, vault_id: &[u8; 16], record: &SyncStateRecord) -> CoreResult<()>;

    /// The stored sync state record, if any.
    fn get_sync_state(&self, vault_id: &[u8; 16]) -> CoreResult<Option<SyncStateRecord>>;

    /// Records that this device has verified and accepted an op (S2-C.6).
    /// Accepted ops are never re-judged by revocation time on reopen or
    /// re-fetch; their signatures are still checked.
    fn mark_op_accepted(&mut self, vault_id: &[u8; 16], hash: &OpHash) -> CoreResult<()>;

    /// Every op hash this device has accepted for a vault.
    fn list_accepted_ops(&self, vault_id: &[u8; 16]) -> CoreResult<Vec<OpHash>>;

    /// Writes ops, the local head, the sync state record and newly accepted
    /// op hashes in ONE transaction (S2-C.1): a crash between the writes
    /// leaves either all of them or none of them on disk.
    ///
    /// S3 B1: the compare-and-swap guard runs inside that transaction,
    /// before any write — every parent of every op, and every op the head
    /// names, must exist in the store or in this batch, otherwise the whole
    /// write is refused with [`CoreError::UnknownParent`] and nothing is
    /// written.
    ///
    /// `head` is the LOCAL head; the server head lives in `record`.
    fn commit_sync_point(
        &mut self,
        vault_id: &[u8; 16],
        ops: &[StoredOp],
        head: Option<&VaultHead>,
        record: Option<&SyncStateRecord>,
        newly_accepted: &[OpHash],
    ) -> CoreResult<()>;

    /// S2 review 1.2: persists a clock-held rebuild in ONE transaction —
    /// removes the replaced ops and their acceptance marks, writes the new
    /// ops (marked accepted), the local head and the sync state record.
    /// Without this the old ops stay in the ops table and come back after
    /// a restart. A failure leaves the old state complete.
    fn replace_rebuilt_ops(
        &mut self,
        vault_id: &[u8; 16],
        replaced: &[OpHash],
        ops: &[StoredOp],
        head: Option<&VaultHead>,
        record: Option<&SyncStateRecord>,
    ) -> CoreResult<()>;

    /// K3: persists a member removal in ONE transaction — the membership
    /// op and the rotation op, their accepted-op marks, the new local head
    /// and the new vault key row. A failure at any write leaves the old
    /// state complete (fault-injection tested).
    ///
    /// `ops` is `[membership op, rotation op]`; the rotation op must name
    /// the membership op as its only parent (the caller verifies this
    /// before calling). `new_key` is `(key_id, envelope)` of the new
    /// vault key. The member view itself is derived from the membership
    /// op, so writing the ops in this transaction writes the view too.
    fn commit_removal(
        &mut self,
        vault_id: &[u8; 16],
        ops: &[StoredOp],
        head: &VaultHead,
        new_key: (&[u8; 16], &Envelope),
    ) -> CoreResult<()>;
}

/// Rejects a store written by a newer build (no downgrade path).
pub(crate) fn check_schema(version: u32) -> CoreResult<()> {
    if version != SCHEMA_VERSION {
        return Err(crate::error::CoreError::UnsupportedSchemaVersion);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::signing::Timestamp;

    #[test]
    fn the_schema_version_is_closed() {
        check_schema(SCHEMA_VERSION).expect("current");
        assert!(check_schema(SCHEMA_VERSION + 1).is_err());
        assert!(check_schema(0).is_err());
        assert!(!META_SCHEMA_VERSION.is_empty());
        let _ = Timestamp::now().expect("clock");
    }
}
