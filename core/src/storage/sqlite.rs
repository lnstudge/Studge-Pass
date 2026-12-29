//! The SQLite [`LocalStore`] (native targets only).
//!
//! Four tables, all of them ciphertext or metadata: `ops` (canonical op bytes),
//! `heads`, `bundles`, `vault_keys`, plus a `meta` table for the schema
//! version. There is deliberately no table of item fields, titles or URLs
//! (D-0306), and the test at the bottom greps the database file for the demo
//! plaintext to prove it.

use crate::account::AccountBundle;
use crate::crypto::aead::Envelope;
use crate::error::{CoreError, CoreResult};
use crate::oplog::head::VaultHead;
use crate::oplog::op::{OpHash, StoredOp};
use crate::storage::{
    check_schema, LocalStore, LEGACY_VAULT_KEY_ID, META_SCHEMA_VERSION, SCHEMA_VERSION,
};
use crate::sync::SyncStateRecord;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value BLOB NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS ops (
    vault_id BLOB NOT NULL,
    hash     BLOB NOT NULL,
    lamport  INTEGER NOT NULL,
    body     BLOB NOT NULL,
    PRIMARY KEY (vault_id, hash)
) STRICT;
CREATE INDEX IF NOT EXISTS ops_by_vault ON ops (vault_id, lamport);
CREATE TABLE IF NOT EXISTS heads (
    vault_id BLOB PRIMARY KEY,
    body     BLOB NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS bundles (
    account_id BLOB PRIMARY KEY,
    body       BLOB NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS vault_keys (
    vault_id BLOB NOT NULL,
    key_id   BLOB NOT NULL,
    envelope BLOB NOT NULL,
    PRIMARY KEY (vault_id, key_id)
) STRICT;
CREATE TABLE IF NOT EXISTS sync_state (
    vault_id BLOB PRIMARY KEY,
    body     BLOB NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS accepted_ops (
    vault_id BLOB NOT NULL,
    hash     BLOB NOT NULL,
    PRIMARY KEY (vault_id, hash)
) STRICT;
";

/// A SQLite-backed store.
pub struct SqliteStore {
    connection: Connection,
}

impl std::fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SqliteStore(<connection>)")
    }
}

impl SqliteStore {
    /// Opens (or creates) the store at `path`.
    pub fn open(path: &Path) -> CoreResult<Self> {
        let connection = Connection::open(path).map_err(|_| CoreError::StorageFailure)?;
        Self::initialise(connection)
    }

    /// An in-memory SQLite store (tests).
    pub fn open_in_memory() -> CoreResult<Self> {
        let connection = Connection::open_in_memory().map_err(|_| CoreError::StorageFailure)?;
        Self::initialise(connection)
    }

    fn initialise(mut connection: Connection) -> CoreResult<Self> {
        connection
            .execute_batch("PRAGMA secure_delete = ON;")
            .map_err(|_| CoreError::StorageFailure)?;
        // Read the recorded schema version WITHOUT modifying the database
        // first: a store written by a newer build must be refused untouched
        // (no CREATE TABLE may run against it).
        let has_meta: bool = connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'meta'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map_err(|_| CoreError::StorageFailure)?
            > 0;
        let existing: Option<u32> = if has_meta {
            let raw: Option<Vec<u8>> = connection
                .query_row(
                    "SELECT value FROM meta WHERE key = ?1",
                    params![META_SCHEMA_VERSION],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|_| CoreError::StorageFailure)?;
            match raw {
                Some(bytes) => {
                    if bytes.len() != 4 {
                        return Err(CoreError::UnsupportedSchemaVersion);
                    }
                    let mut word = [0u8; 4];
                    word.copy_from_slice(&bytes);
                    Some(u32::from_be_bytes(word))
                }
                None => None,
            }
        } else {
            None
        };
        match existing {
            // A fresh database: create the full current schema.
            None => {
                connection
                    .execute_batch(SCHEMA)
                    .map_err(|_| CoreError::StorageFailure)?;
                let mut store = Self { connection };
                store.put_meta_raw(SCHEMA_VERSION.to_be_bytes().to_vec())?;
                return Ok(store);
            }
            // K2: a v1 or v2 database migrates to v3 in ONE transaction.
            // The old vault_keys rows carry no key id (computing one needs
            // the unwrapped key, which the store does not have at open
            // time), so they move under the legacy sentinel and are
            // re-keyed at first unlock. A failure rolls back everything.
            Some(1) | Some(2) => {
                let transaction = connection
                    .transaction()
                    .map_err(|_| CoreError::StorageFailure)?;
                let has_vault_keys: bool = transaction
                    .query_row(
                        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'vault_keys'",
                        [],
                        |row| row.get::<_, i64>(0),
                    )
                    .map_err(|_| CoreError::StorageFailure)?
                    > 0;
                if has_vault_keys {
                    transaction
                        .execute_batch("ALTER TABLE vault_keys RENAME TO vault_keys_pre_v3;")
                        .map_err(|_| CoreError::StorageFailure)?;
                }
                transaction
                    .execute_batch(SCHEMA)
                    .map_err(|_| CoreError::StorageFailure)?;
                if has_vault_keys {
                    transaction
                        .execute(
                            "INSERT INTO vault_keys (vault_id, key_id, envelope) \
                             SELECT vault_id, ?1, envelope FROM vault_keys_pre_v3",
                            params![LEGACY_VAULT_KEY_ID.to_vec()],
                        )
                        .map_err(|_| CoreError::StorageFailure)?;
                    transaction
                        .execute_batch("DROP TABLE vault_keys_pre_v3;")
                        .map_err(|_| CoreError::StorageFailure)?;
                }
                transaction
                    .execute(
                        "UPDATE meta SET value = ?1 WHERE key = ?2",
                        params![SCHEMA_VERSION.to_be_bytes().to_vec(), META_SCHEMA_VERSION],
                    )
                    .map_err(|_| CoreError::StorageFailure)?;
                transaction
                    .commit()
                    .map_err(|_| CoreError::StorageFailure)?;
            }
            // The current version: SCHEMA is all IF NOT EXISTS, a no-op.
            Some(version) if version == SCHEMA_VERSION => {
                connection
                    .execute_batch(SCHEMA)
                    .map_err(|_| CoreError::StorageFailure)?;
            }
            // Anything else — older than the migration source or newer
            // than this build — is refused clearly, without touching it.
            Some(_) => return Err(CoreError::UnsupportedSchemaVersion),
        }
        let store = Self { connection };
        check_schema(store.schema_version()?)?;
        Ok(store)
    }

    fn put_meta_raw(&mut self, value: Vec<u8>) -> CoreResult<()> {
        self.connection
            .execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
                params![META_SCHEMA_VERSION, value],
            )
            .map_err(|_| CoreError::StorageFailure)?;
        Ok(())
    }
}

// 1.9 (founder): fault injection for the sync-point transactions.
// Test-only — release builds contain neither this counter nor the
// `fault_write_point()` calls, so the hook does not exist in release.
#[cfg(test)]
thread_local! {
    // Countdown of writes before the next one fails; usize::MAX disables
    // the hook. Set to k to make write k+1 fail (0-based countdown).
    static FAIL_WRITE_IN: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
}

// 1.9 fault injection (test-only): called immediately before every write
// inside commit_sync_point and replace_rebuilt_ops. When the countdown
// reaches zero the call fails, so the surrounding transaction rolls back
// and the on-disk state stays completely old.
#[cfg(test)]
fn fault_write_point() -> CoreResult<()> {
    FAIL_WRITE_IN.with(|c| {
        let v = c.get();
        if v == usize::MAX {
            return Ok(());
        }
        if v == 0 {
            return Err(CoreError::StorageFailure);
        }
        c.set(v - 1);
        Ok(())
    })
}

impl LocalStore for SqliteStore {
    fn schema_version(&self) -> CoreResult<u32> {
        let raw: Vec<u8> = self
            .connection
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![META_SCHEMA_VERSION],
                |row| row.get(0),
            )
            .map_err(|_| CoreError::StorageFailure)?;
        if raw.len() != 4 {
            return Err(CoreError::UnsupportedSchemaVersion);
        }
        let mut bytes = [0u8; 4];
        bytes.copy_from_slice(&raw);
        let version = u32::from_be_bytes(bytes);
        check_schema(version)?;
        Ok(version)
    }

    fn put_op(&mut self, op: &StoredOp) -> CoreResult<()> {
        let hash = op.hash()?;
        let body = op.to_cbor()?;
        self.connection
            .execute(
                "INSERT OR REPLACE INTO ops (vault_id, hash, lamport, body) VALUES (?1, ?2, ?3, ?4)",
                params![
                    op.op().vault_id().to_vec(),
                    hash.to_vec(),
                    op.op().lamport() as i64,
                    body
                ],
            )
            .map_err(|_| CoreError::StorageFailure)?;
        Ok(())
    }

    fn get_op(&self, vault_id: &[u8; 16], hash: &OpHash) -> CoreResult<Option<StoredOp>> {
        let body: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT body FROM ops WHERE vault_id = ?1 AND hash = ?2",
                params![vault_id.to_vec(), hash.to_vec()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| CoreError::StorageFailure)?;
        match body {
            Some(bytes) => Ok(Some(StoredOp::from_cbor(&bytes)?)),
            None => Ok(None),
        }
    }

    fn list_ops(&self, vault_id: &[u8; 16]) -> CoreResult<Vec<StoredOp>> {
        let mut statement = self
            .connection
            .prepare("SELECT body FROM ops WHERE vault_id = ?1 ORDER BY lamport, hash")
            .map_err(|_| CoreError::StorageFailure)?;
        let rows = statement
            .query_map(params![vault_id.to_vec()], |row| row.get::<_, Vec<u8>>(0))
            .map_err(|_| CoreError::StorageFailure)?;
        let mut ops = Vec::new();
        for row in rows {
            let bytes = row.map_err(|_| CoreError::StorageFailure)?;
            ops.push(StoredOp::from_cbor(&bytes)?);
        }
        Ok(ops)
    }

    fn count_ops(&self, vault_id: &[u8; 16]) -> CoreResult<usize> {
        let count: i64 = self
            .connection
            .query_row(
                "SELECT COUNT(*) FROM ops WHERE vault_id = ?1",
                params![vault_id.to_vec()],
                |row| row.get(0),
            )
            .map_err(|_| CoreError::StorageFailure)?;
        Ok(count as usize)
    }

    fn put_head(&mut self, head: &VaultHead) -> CoreResult<()> {
        self.connection
            .execute(
                "INSERT OR REPLACE INTO heads (vault_id, body) VALUES (?1, ?2)",
                params![head.vault_id().to_vec(), head.to_cbor()?],
            )
            .map_err(|_| CoreError::StorageFailure)?;
        Ok(())
    }

    fn get_head(&self, vault_id: &[u8; 16]) -> CoreResult<Option<VaultHead>> {
        let body: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT body FROM heads WHERE vault_id = ?1",
                params![vault_id.to_vec()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| CoreError::StorageFailure)?;
        match body {
            Some(bytes) => Ok(Some(VaultHead::from_cbor(&bytes)?)),
            None => Ok(None),
        }
    }

    fn put_bundle(&mut self, bundle: &AccountBundle) -> CoreResult<()> {
        self.connection
            .execute(
                "INSERT OR REPLACE INTO bundles (account_id, body) VALUES (?1, ?2)",
                params![bundle.account_id().to_vec(), bundle.to_cbor()?],
            )
            .map_err(|_| CoreError::StorageFailure)?;
        Ok(())
    }

    fn get_bundle(&self, account_id: &[u8; 16]) -> CoreResult<Option<AccountBundle>> {
        let body: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT body FROM bundles WHERE account_id = ?1",
                params![account_id.to_vec()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| CoreError::StorageFailure)?;
        match body {
            Some(bytes) => Ok(Some(AccountBundle::from_cbor(&bytes)?)),
            None => Ok(None),
        }
    }

    fn list_account_ids(&self) -> CoreResult<Vec<[u8; 16]>> {
        let mut stmt = self
            .connection
            .prepare("SELECT account_id FROM bundles")
            .map_err(|_| CoreError::StorageFailure)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map_err(|_| CoreError::StorageFailure)?;
        let mut ids = Vec::new();
        for row in rows {
            let bytes = row.map_err(|_| CoreError::StorageFailure)?;
            let id: [u8; 16] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| CoreError::StorageFailure)?;
            ids.push(id);
        }
        Ok(ids)
    }

    fn put_vault_key(
        &mut self,
        vault_id: &[u8; 16],
        key_id: &[u8; 16],
        envelope: &Envelope,
    ) -> CoreResult<()> {
        let body = envelope.to_cbor()?;
        let existing: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT envelope FROM vault_keys WHERE vault_id = ?1 AND key_id = ?2",
                params![vault_id.to_vec(), key_id.to_vec()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| CoreError::StorageFailure)?;
        match existing {
            Some(bytes) if bytes == body => Ok(()),
            Some(_) => Err(CoreError::VaultKeyMismatch),
            None => {
                self.connection
                    .execute(
                        "INSERT INTO vault_keys (vault_id, key_id, envelope) VALUES (?1, ?2, ?3)",
                        params![vault_id.to_vec(), key_id.to_vec(), body],
                    )
                    .map_err(|_| CoreError::StorageFailure)?;
                Ok(())
            }
        }
    }

    fn get_vault_key(
        &self,
        vault_id: &[u8; 16],
        key_id: &[u8; 16],
    ) -> CoreResult<Option<Envelope>> {
        let body: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT envelope FROM vault_keys WHERE vault_id = ?1 AND key_id = ?2",
                params![vault_id.to_vec(), key_id.to_vec()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| CoreError::StorageFailure)?;
        match body {
            Some(bytes) => Ok(Some(Envelope::from_cbor(&bytes)?)),
            None => Ok(None),
        }
    }

    fn list_vault_keys(&self, vault_id: &[u8; 16]) -> CoreResult<Vec<([u8; 16], Envelope)>> {
        let mut statement = self
            .connection
            .prepare("SELECT key_id, envelope FROM vault_keys WHERE vault_id = ?1 ORDER BY key_id")
            .map_err(|_| CoreError::StorageFailure)?;
        let rows = statement
            .query_map(params![vault_id.to_vec()], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .map_err(|_| CoreError::StorageFailure)?;
        let mut out = Vec::new();
        for row in rows {
            let (kid, body) = row.map_err(|_| CoreError::StorageFailure)?;
            if kid.len() != 16 {
                return Err(CoreError::StorageFailure);
            }
            let mut key_id = [0u8; 16];
            key_id.copy_from_slice(&kid);
            out.push((key_id, Envelope::from_cbor(&body)?));
        }
        Ok(out)
    }

    fn rekey_vault_key(
        &mut self,
        vault_id: &[u8; 16],
        from_key_id: &[u8; 16],
        to_key_id: &[u8; 16],
        envelope: &Envelope,
    ) -> CoreResult<()> {
        let transaction = self
            .connection
            .transaction()
            .map_err(|_| CoreError::StorageFailure)?;
        transaction
            .execute(
                "DELETE FROM vault_keys WHERE vault_id = ?1 AND key_id = ?2",
                params![vault_id.to_vec(), from_key_id.to_vec()],
            )
            .map_err(|_| CoreError::StorageFailure)?;
        transaction
            .execute(
                "INSERT INTO vault_keys (vault_id, key_id, envelope) VALUES (?1, ?2, ?3)",
                params![vault_id.to_vec(), to_key_id.to_vec(), envelope.to_cbor()?],
            )
            .map_err(|_| CoreError::StorageFailure)?;
        transaction
            .commit()
            .map_err(|_| CoreError::StorageFailure)?;
        Ok(())
    }

    fn put_meta(&mut self, key: &str, value: &[u8]) -> CoreResult<()> {
        if key == META_SCHEMA_VERSION {
            return Err(CoreError::StorageFailure);
        }
        self.connection
            .execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
                params![key, value.to_vec()],
            )
            .map_err(|_| CoreError::StorageFailure)?;
        Ok(())
    }

    fn get_meta(&self, key: &str) -> CoreResult<Option<Vec<u8>>> {
        self.connection
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![key],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(|_| CoreError::StorageFailure)
    }

    fn delete_meta(&mut self, key: &str) -> CoreResult<()> {
        if key == META_SCHEMA_VERSION {
            return Err(CoreError::StorageFailure);
        }
        self.connection
            .execute("DELETE FROM meta WHERE key = ?1", params![key])
            .map_err(|_| CoreError::StorageFailure)?;
        Ok(())
    }

    fn delete_vault(&mut self, vault_id: &[u8; 16]) -> CoreResult<()> {
        for table in ["ops", "heads", "vault_keys", "sync_state", "accepted_ops"] {
            self.connection
                .execute(
                    &format!("DELETE FROM {table} WHERE vault_id = ?1"),
                    params![vault_id.to_vec()],
                )
                .map_err(|_| CoreError::StorageFailure)?;
        }
        Ok(())
    }

    fn put_sync_state(&mut self, vault_id: &[u8; 16], record: &SyncStateRecord) -> CoreResult<()> {
        self.connection
            .execute(
                "INSERT OR REPLACE INTO sync_state (vault_id, body) VALUES (?1, ?2)",
                params![vault_id.to_vec(), record.to_cbor()?],
            )
            .map_err(|_| CoreError::StorageFailure)?;
        Ok(())
    }

    fn get_sync_state(&self, vault_id: &[u8; 16]) -> CoreResult<Option<SyncStateRecord>> {
        let body: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT body FROM sync_state WHERE vault_id = ?1",
                params![vault_id.to_vec()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| CoreError::StorageFailure)?;
        match body {
            Some(bytes) => Ok(Some(SyncStateRecord::from_cbor(&bytes)?)),
            None => Ok(None),
        }
    }

    fn mark_op_accepted(&mut self, vault_id: &[u8; 16], hash: &OpHash) -> CoreResult<()> {
        self.connection
            .execute(
                "INSERT OR IGNORE INTO accepted_ops (vault_id, hash) VALUES (?1, ?2)",
                params![vault_id.to_vec(), hash.to_vec()],
            )
            .map_err(|_| CoreError::StorageFailure)?;
        Ok(())
    }

    fn list_accepted_ops(&self, vault_id: &[u8; 16]) -> CoreResult<Vec<OpHash>> {
        let mut statement = self
            .connection
            .prepare("SELECT hash FROM accepted_ops WHERE vault_id = ?1")
            .map_err(|_| CoreError::StorageFailure)?;
        let rows = statement
            .query_map(params![vault_id.to_vec()], |row| row.get::<_, Vec<u8>>(0))
            .map_err(|_| CoreError::StorageFailure)?;
        let mut hashes = Vec::new();
        for row in rows {
            let bytes = row.map_err(|_| CoreError::StorageFailure)?;
            let hash: OpHash = bytes
                .as_slice()
                .try_into()
                .map_err(|_| CoreError::StorageFailure)?;
            hashes.push(hash);
        }
        Ok(hashes)
    }

    fn commit_sync_point(
        &mut self,
        vault_id: &[u8; 16],
        ops: &[StoredOp],
        head: Option<&VaultHead>,
        record: Option<&SyncStateRecord>,
        newly_accepted: &[OpHash],
    ) -> CoreResult<()> {
        // One transaction: a crash between the writes leaves either all of
        // them or none of them on disk (S2-C.1).
        let transaction = self
            .connection
            .transaction()
            .map_err(|_| CoreError::StorageFailure)?;
        for op in ops {
            let hash = op.hash()?;
            let body = op.to_cbor()?;
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "INSERT OR REPLACE INTO ops (vault_id, hash, lamport, body) VALUES (?1, ?2, ?3, ?4)",
                    params![
                        vault_id.to_vec(),
                        hash.to_vec(),
                        op.op().lamport() as i64,
                        body
                    ],
                )
                .map_err(|_| CoreError::StorageFailure)?;
        }
        if let Some(head) = head {
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "INSERT OR REPLACE INTO heads (vault_id, body) VALUES (?1, ?2)",
                    params![vault_id.to_vec(), head.to_cbor()?],
                )
                .map_err(|_| CoreError::StorageFailure)?;
        }
        if let Some(record) = record {
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "INSERT OR REPLACE INTO sync_state (vault_id, body) VALUES (?1, ?2)",
                    params![vault_id.to_vec(), record.to_cbor()?],
                )
                .map_err(|_| CoreError::StorageFailure)?;
        }
        for hash in newly_accepted {
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "INSERT OR IGNORE INTO accepted_ops (vault_id, hash) VALUES (?1, ?2)",
                    params![vault_id.to_vec(), hash.to_vec()],
                )
                .map_err(|_| CoreError::StorageFailure)?;
        }
        transaction
            .commit()
            .map_err(|_| CoreError::StorageFailure)?;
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
        // S2 review 1.2: one transaction. A failure anywhere rolls back,
        // so the old state (old ops, old marks, old head, old record)
        // stays complete.
        let transaction = self
            .connection
            .transaction()
            .map_err(|_| CoreError::StorageFailure)?;
        for hash in replaced {
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "DELETE FROM ops WHERE vault_id = ?1 AND hash = ?2",
                    params![vault_id.to_vec(), hash.to_vec()],
                )
                .map_err(|_| CoreError::StorageFailure)?;
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "DELETE FROM accepted_ops WHERE vault_id = ?1 AND hash = ?2",
                    params![vault_id.to_vec(), hash.to_vec()],
                )
                .map_err(|_| CoreError::StorageFailure)?;
        }
        for op in ops {
            let hash = op.hash()?;
            let body = op.to_cbor()?;
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "INSERT OR REPLACE INTO ops (vault_id, hash, lamport, body) VALUES (?1, ?2, ?3, ?4)",
                    params![
                        vault_id.to_vec(),
                        hash.to_vec(),
                        op.op().lamport() as i64,
                        body
                    ],
                )
                .map_err(|_| CoreError::StorageFailure)?;
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "INSERT OR IGNORE INTO accepted_ops (vault_id, hash) VALUES (?1, ?2)",
                    params![vault_id.to_vec(), hash.to_vec()],
                )
                .map_err(|_| CoreError::StorageFailure)?;
        }
        if let Some(head) = head {
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "INSERT OR REPLACE INTO heads (vault_id, body) VALUES (?1, ?2)",
                    params![vault_id.to_vec(), head.to_cbor()?],
                )
                .map_err(|_| CoreError::StorageFailure)?;
        }
        if let Some(record) = record {
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "INSERT OR REPLACE INTO sync_state (vault_id, body) VALUES (?1, ?2)",
                    params![vault_id.to_vec(), record.to_cbor()?],
                )
                .map_err(|_| CoreError::StorageFailure)?;
        }
        transaction
            .commit()
            .map_err(|_| CoreError::StorageFailure)?;
        Ok(())
    }

    fn commit_removal(
        &mut self,
        vault_id: &[u8; 16],
        ops: &[StoredOp],
        head: &VaultHead,
        new_key: (&[u8; 16], &Envelope),
    ) -> CoreResult<()> {
        // K3: one transaction — ops + accepted marks + head + new key.
        let transaction = self
            .connection
            .transaction()
            .map_err(|_| CoreError::StorageFailure)?;
        for op in ops {
            let hash = op.hash()?;
            let body = op.to_cbor()?;
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "INSERT OR REPLACE INTO ops (vault_id, hash, lamport, body) VALUES (?1, ?2, ?3, ?4)",
                    params![
                        vault_id.to_vec(),
                        hash.to_vec(),
                        op.op().lamport() as i64,
                        body
                    ],
                )
                .map_err(|_| CoreError::StorageFailure)?;
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "INSERT OR IGNORE INTO accepted_ops (vault_id, hash) VALUES (?1, ?2)",
                    params![vault_id.to_vec(), hash.to_vec()],
                )
                .map_err(|_| CoreError::StorageFailure)?;
        }
        #[cfg(test)]
        fault_write_point()?;
        transaction
            .execute(
                "INSERT OR REPLACE INTO heads (vault_id, body) VALUES (?1, ?2)",
                params![vault_id.to_vec(), head.to_cbor()?],
            )
            .map_err(|_| CoreError::StorageFailure)?;
        #[cfg(test)]
        fault_write_point()?;
        transaction
            .execute(
                "INSERT INTO vault_keys (vault_id, key_id, envelope) VALUES (?1, ?2, ?3)",
                params![vault_id.to_vec(), new_key.0.to_vec(), new_key.1.to_cbor()?],
            )
            .map_err(|_| CoreError::StorageFailure)?;
        transaction
            .commit()
            .map_err(|_| CoreError::StorageFailure)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::VaultKey;
    use crate::crypto::signing::{SigningKeyPair, Timestamp};
    use crate::oplog::op::{Op, OpKind};
    use crate::vault::items::{Item, ItemKind, UrlMatch};
    use std::path::PathBuf;

    const VAULT: [u8; 16] = [0x22; 16];
    const ITEM: [u8; 16] = [0x33; 16];
    const DEVICE: [u8; 16] = [0xD1; 16];

    fn at(text: &str) -> Timestamp {
        Timestamp::parse(text).expect("timestamp")
    }

    fn temp_path(name: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "studge-test-{}-{}-{name}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        path
    }

    fn demo_op(device: &SigningKeyPair, vk: &VaultKey) -> StoredOp {
        let mut item =
            Item::new(ITEM, VAULT, ItemKind::Login, at("2026-11-05T09:00:00Z")).expect("item");
        item.set_field("title", "Demo Bank Login", &at("2026-11-05T09:00:00Z"))
            .expect("title");
        item.set_field(
            "password",
            "hunter2-demo-password",
            &at("2026-11-05T09:00:00Z"),
        )
        .expect("password");
        item.add_url(
            "https://demo-bank.example/login",
            UrlMatch::ExactHost,
            &at("2026-11-05T09:00:00Z"),
        )
        .expect("url");
        let payload = item.to_payload_bytes().expect("payload");
        let sealed = Op::seal_payload(vk, &VAULT, &ITEM, OpKind::Create, &payload).expect("seal");
        Op::new(
            VAULT,
            [1u8; 16],
            vec![],
            1,
            DEVICE,
            at("2026-11-05T10:00:00Z"),
            OpKind::Create,
            Some(ITEM),
            sealed,
            crate::crypto::keys::vault_key_id(vk, &VAULT),
        )
        .expect("op")
        .sign(device)
        .expect("sign")
    }

    #[test]
    fn round_trips_ops_and_heads() {
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        let mut store = SqliteStore::open_in_memory().expect("store");
        assert_eq!(store.schema_version().expect("schema"), SCHEMA_VERSION);

        let op = demo_op(&device, &vk);
        store.put_op(&op).expect("put");
        assert_eq!(store.count_ops(&VAULT).expect("count"), 1);
        let read = store
            .get_op(&VAULT, &op.hash().expect("hash"))
            .expect("get")
            .expect("present");
        assert_eq!(read.hash().expect("hash"), op.hash().expect("hash"));
        assert_eq!(store.list_ops(&VAULT).expect("list").len(), 1);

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
    }

    #[test]
    fn the_database_file_contains_no_plaintext() {
        let path = temp_path("leak");
        {
            let device = SigningKeyPair::from_seed([2u8; 32]);
            let vk = VaultKey::from_bytes([3u8; 32]);
            let mut store = SqliteStore::open(&path).expect("open");
            let op = demo_op(&device, &vk);
            store.put_op(&op).expect("put");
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
            store.put_head(&head).expect("head");
        }
        let bytes = std::fs::read(&path).expect("read db");
        let _ = std::fs::remove_file(&path);
        let haystack = String::from_utf8_lossy(&bytes);
        for needle in [
            "Demo Bank Login",
            "hunter2-demo-password",
            "demo-bank.example",
            "password",
        ] {
            assert!(
                !haystack.contains(needle),
                "the database file leaked {needle:?}"
            );
        }
    }

    #[test]
    fn a_future_schema_is_rejected() {
        let path = temp_path("schema");
        {
            let store = SqliteStore::open(&path).expect("open");
            drop(store);
        }
        // Rewrite the recorded version to one NEWER than this build: an
        // older app must refuse a newer database clearly (no downgrade).
        {
            let connection = Connection::open(&path).expect("reopen");
            connection
                .execute(
                    "UPDATE meta SET value = ?1 WHERE key = ?2",
                    params![
                        (SCHEMA_VERSION + 1).to_be_bytes().to_vec(),
                        META_SCHEMA_VERSION
                    ],
                )
                .expect("update");
        }
        let result = SqliteStore::open(&path);
        let _ = std::fs::remove_file(&path);
        assert!(matches!(result, Err(CoreError::UnsupportedSchemaVersion)));
    }

    #[test]
    fn a_v1_database_is_migrated_and_keeps_its_data() {
        // S2-C.1: build a v1-shaped database by hand (the v1 tables plus a
        // v1 schema stamp), then open it with this build: the sync_state
        // and accepted_ops tables appear, the stamp becomes v2, and the
        // existing ops and heads are still there.
        let path = temp_path("migrate");
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        let op = demo_op(&device, &vk);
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
        {
            let connection = Connection::open(&path).expect("create");
            connection
                .execute_batch(
                    "CREATE TABLE meta (key TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT;
                     CREATE TABLE ops (vault_id BLOB NOT NULL, hash BLOB NOT NULL, lamport INTEGER NOT NULL, body BLOB NOT NULL, PRIMARY KEY (vault_id, hash)) STRICT;
                     CREATE TABLE heads (vault_id BLOB PRIMARY KEY, body BLOB NOT NULL) STRICT;
                     CREATE TABLE bundles (account_id BLOB PRIMARY KEY, body BLOB NOT NULL) STRICT;
                     CREATE TABLE vault_keys (vault_id BLOB PRIMARY KEY, envelope BLOB NOT NULL) STRICT;",
                )
                .expect("v1 schema");
            connection
                .execute(
                    "INSERT INTO meta (key, value) VALUES (?1, ?2)",
                    params![META_SCHEMA_VERSION, 1u32.to_be_bytes().to_vec()],
                )
                .expect("stamp");
            connection
                .execute(
                    "INSERT INTO ops (vault_id, hash, lamport, body) VALUES (?1, ?2, ?3, ?4)",
                    params![
                        VAULT.to_vec(),
                        op.hash().expect("hash").to_vec(),
                        1i64,
                        op.to_cbor().expect("cbor")
                    ],
                )
                .expect("op");
            connection
                .execute(
                    "INSERT INTO heads (vault_id, body) VALUES (?1, ?2)",
                    params![VAULT.to_vec(), head.to_cbor().expect("cbor")],
                )
                .expect("head");
        }
        {
            let mut store = SqliteStore::open(&path).expect("migrated open");
            assert_eq!(store.schema_version().expect("schema"), SCHEMA_VERSION);
            assert_eq!(store.count_ops(&VAULT).expect("count"), 1);
            assert!(store.get_head(&VAULT).expect("head").is_some());
            // The new tables exist and are usable.
            assert!(store.get_sync_state(&VAULT).expect("sync").is_none());
            store
                .mark_op_accepted(&VAULT, &op.hash().expect("hash"))
                .expect("mark");
            assert_eq!(store.list_accepted_ops(&VAULT).expect("list").len(), 1);
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn sync_state_and_acceptance_survive_reopen() {
        // S2-C.1/C.6: the record and the accepted-op set are on disk, not
        // in memory — a reopen reads back exactly what was written.
        let path = temp_path("syncstate");
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        let op = demo_op(&device, &vk);
        let hash = op.hash().expect("hash");
        let record = SyncStateRecord {
            pending: vec![op.clone()],
            clock_held: vec![],
            last_pull_cursor: Some([9u8; 32]),
            is_tofu: true,
            pinned_head: None,
            head_unpublished: true,
        };
        {
            let mut store = SqliteStore::open(&path).expect("open");
            store
                .commit_sync_point(
                    &VAULT,
                    std::slice::from_ref(&op),
                    None,
                    Some(&record),
                    &[hash],
                )
                .expect("commit");
        }
        {
            let store = SqliteStore::open(&path).expect("reopen");
            let loaded = store
                .get_sync_state(&VAULT)
                .expect("sync")
                .expect("present");
            assert_eq!(loaded.pending.len(), 1);
            assert_eq!(loaded.last_pull_cursor, Some([9u8; 32]));
            assert!(loaded.is_tofu);
            assert!(loaded.head_unpublished);
            assert_eq!(store.count_ops(&VAULT).expect("count"), 1);
            assert_eq!(
                store.list_accepted_ops(&VAULT).expect("accepted"),
                vec![hash]
            );
            // delete_vault removes the new records too.
            let mut store = store;
            store.delete_vault(&VAULT).expect("delete");
            assert!(store.get_sync_state(&VAULT).expect("sync").is_none());
            assert!(store
                .list_accepted_ops(&VAULT)
                .expect("accepted")
                .is_empty());
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn deleting_a_vault_keeps_other_vaults() {
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        let mut store = SqliteStore::open_in_memory().expect("store");
        let op = demo_op(&device, &vk);
        store.put_op(&op).expect("put");
        store.delete_vault(&[0x99; 16]).expect("noop");
        assert_eq!(store.count_ops(&VAULT).expect("count"), 1);
        store.delete_vault(&VAULT).expect("delete");
        assert_eq!(store.count_ops(&VAULT).expect("count"), 0);
    }

    /// 1.9 (founder): fault injection at every write of the two sync-point
    /// transactions. After each induced failure the database is reopened
    /// and must be completely old; with the hook disabled the same call
    /// must leave it completely new. The hook is cfg(test)-only and does
    /// not exist in release builds.
    #[test]
    fn fault_injection_at_every_write_leaves_state_completely_old_or_new() {
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        let old_op = demo_op(&device, &vk);
        let old_hash = old_op.hash().expect("hash");
        let old_head = VaultHead::create(
            &device,
            VAULT,
            DEVICE,
            vec![old_hash],
            1,
            1,
            at("2026-11-05T10:05:00Z"),
        )
        .expect("head");
        // A second, distinct op (different op id, child of the first).
        let new_op = {
            let mut item =
                Item::new(ITEM, VAULT, ItemKind::Login, at("2026-11-05T09:00:00Z")).expect("item");
            item.set_field("title", "Demo Two", &at("2026-11-05T09:00:00Z"))
                .expect("title");
            let payload = item.to_payload_bytes().expect("payload");
            let sealed =
                Op::seal_payload(&vk, &VAULT, &ITEM, OpKind::Update, &payload).expect("seal");
            Op::new(
                VAULT,
                [2u8; 16],
                vec![old_hash],
                2,
                DEVICE,
                at("2026-11-05T10:10:00Z"),
                OpKind::Update,
                Some(ITEM),
                sealed,
                crate::crypto::keys::vault_key_id(&vk, &VAULT),
            )
            .expect("op")
            .sign(&device)
            .expect("sign")
        };
        let new_hash = new_op.hash().expect("hash");
        let new_head = VaultHead::create(
            &device,
            VAULT,
            DEVICE,
            vec![new_hash],
            2,
            2,
            at("2026-11-05T10:15:00Z"),
        )
        .expect("head");
        let record = SyncStateRecord {
            pending: vec![new_op.clone()],
            clock_held: vec![],
            last_pull_cursor: Some([9u8; 32]),
            is_tofu: false,
            pinned_head: None,
            head_unpublished: true,
        };
        let old_head_hash = old_head.hash().expect("hash");
        let new_head_hash = new_head.hash().expect("hash");

        let establish_old = |path: &std::path::Path| {
            let mut store = SqliteStore::open(path).expect("open");
            store.put_op(&old_op).expect("put old");
            store.put_head(&old_head).expect("put old head");
            store.mark_op_accepted(&VAULT, &old_hash).expect("mark old");
        };
        let assert_old = |store: &SqliteStore| {
            assert_eq!(store.count_ops(&VAULT).expect("count"), 1, "old ops kept");
            assert!(
                store.get_op(&VAULT, &old_hash).expect("get").is_some(),
                "old op present"
            );
            assert!(
                store.get_op(&VAULT, &new_hash).expect("get").is_none(),
                "new op absent"
            );
            assert_eq!(
                store
                    .get_head(&VAULT)
                    .expect("head")
                    .expect("head")
                    .hash()
                    .expect("hash"),
                old_head_hash,
                "old head kept"
            );
            assert!(
                store.get_sync_state(&VAULT).expect("sync").is_none(),
                "no sync record"
            );
            assert_eq!(
                store.list_accepted_ops(&VAULT).expect("accepted"),
                vec![old_hash],
                "old marks kept"
            );
        };

        // Phase 1: commit_sync_point — writes = 1 op + 1 head + 1 record +
        // 1 acceptance mark = 4.
        let path_a = temp_path("faultA");
        establish_old(&path_a);
        for fail_at in 1..=4usize {
            let mut store = SqliteStore::open(&path_a).expect("open");
            FAIL_WRITE_IN.with(|c| c.set(fail_at - 1));
            let r = store.commit_sync_point(
                &VAULT,
                std::slice::from_ref(&new_op),
                Some(&new_head),
                Some(&record),
                &[new_hash],
            );
            FAIL_WRITE_IN.with(|c| c.set(usize::MAX));
            assert!(r.is_err(), "commit_sync_point write {fail_at} must fail");
            drop(store);
            let store = SqliteStore::open(&path_a).expect("reopen");
            assert_old(&store);
        }
        {
            let mut store = SqliteStore::open(&path_a).expect("open");
            store
                .commit_sync_point(
                    &VAULT,
                    std::slice::from_ref(&new_op),
                    Some(&new_head),
                    Some(&record),
                    &[new_hash],
                )
                .expect("commit with hook disabled");
        }
        {
            let store = SqliteStore::open(&path_a).expect("reopen");
            assert_eq!(
                store.count_ops(&VAULT).expect("count"),
                2,
                "both ops present"
            );
            assert!(store.get_op(&VAULT, &new_hash).expect("get").is_some());
            assert_eq!(
                store
                    .get_head(&VAULT)
                    .expect("head")
                    .expect("head")
                    .hash()
                    .expect("hash"),
                new_head_hash,
                "new head published"
            );
            assert!(
                store.get_sync_state(&VAULT).expect("sync").is_some(),
                "sync record written"
            );
            let mut accepted = store.list_accepted_ops(&VAULT).expect("accepted");
            accepted.sort();
            let mut expected = vec![old_hash, new_hash];
            expected.sort();
            assert_eq!(accepted, expected, "both marks present");
        }
        let _ = std::fs::remove_file(&path_a);

        // Phase 2: replace_rebuilt_ops — writes = 2 deletes (op + mark) +
        // 2 inserts (op + mark) + 1 head + 1 record = 6.
        let path_b = temp_path("faultB");
        establish_old(&path_b);
        for fail_at in 1..=6usize {
            let mut store = SqliteStore::open(&path_b).expect("open");
            FAIL_WRITE_IN.with(|c| c.set(fail_at - 1));
            let r = store.replace_rebuilt_ops(
                &VAULT,
                &[old_hash],
                std::slice::from_ref(&new_op),
                Some(&new_head),
                Some(&record),
            );
            FAIL_WRITE_IN.with(|c| c.set(usize::MAX));
            assert!(r.is_err(), "replace_rebuilt_ops write {fail_at} must fail");
            drop(store);
            let store = SqliteStore::open(&path_b).expect("reopen");
            assert_old(&store);
        }
        {
            let mut store = SqliteStore::open(&path_b).expect("open");
            store
                .replace_rebuilt_ops(
                    &VAULT,
                    &[old_hash],
                    std::slice::from_ref(&new_op),
                    Some(&new_head),
                    Some(&record),
                )
                .expect("replace with hook disabled");
        }
        {
            let store = SqliteStore::open(&path_b).expect("reopen");
            assert_eq!(
                store.count_ops(&VAULT).expect("count"),
                1,
                "only the new op"
            );
            assert!(
                store.get_op(&VAULT, &old_hash).expect("get").is_none(),
                "old op removed"
            );
            assert!(store.get_op(&VAULT, &new_hash).expect("get").is_some());
            assert_eq!(
                store
                    .get_head(&VAULT)
                    .expect("head")
                    .expect("head")
                    .hash()
                    .expect("hash"),
                new_head_hash,
                "new head published"
            );
            assert!(store.get_sync_state(&VAULT).expect("sync").is_some());
            assert_eq!(
                store.list_accepted_ops(&VAULT).expect("accepted"),
                vec![new_hash],
                "old mark removed, new mark present"
            );
        }
        let _ = std::fs::remove_file(&path_b);
    }

    /// K3: fault injection at every write of commit_removal (two ops +
    /// their accepted marks + head + new key row = 6 writes). After each
    /// induced failure the database is reopened and must be completely
    /// old; with the hook disabled the same call must leave it completely
    /// new. The hook is cfg(test)-only and does not exist in release.
    #[test]
    fn commit_removal_fault_injection_leaves_state_old_or_new() {
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        let new_vk = VaultKey::from_bytes([9u8; 32]);
        let ak = crate::crypto::keys::AccountKey::from_bytes([5u8; 32]);
        let kid = crate::crypto::keys::vault_key_id(&vk, &VAULT);
        let new_kid = crate::crypto::keys::vault_key_id(&new_vk, &VAULT);
        let env_old = crate::crypto::keys::wrap_vault_key(&ak, &VAULT, &vk).expect("wrap old");
        let env_new = crate::crypto::keys::wrap_vault_key(&ak, &VAULT, &new_vk).expect("wrap new");

        let old_op = demo_op(&device, &vk);
        let old_hash = old_op.hash().expect("hash");
        let old_head = VaultHead::create(
            &device,
            VAULT,
            DEVICE,
            vec![old_hash],
            1,
            1,
            at("2026-11-05T10:05:00Z"),
        )
        .expect("head");
        let old_head_hash = old_head.hash().expect("hash");

        // Two chained ops standing in for the membership + rotation ops
        // (the store does not parse payloads; the parenting rule itself is
        // verified in the client tests).
        let op_a = {
            let mut item =
                Item::new(ITEM, VAULT, ItemKind::Login, at("2026-11-05T09:00:00Z")).expect("item");
            item.set_field("title", "Demo A", &at("2026-11-05T09:00:00Z"))
                .expect("title");
            let payload = item.to_payload_bytes().expect("payload");
            let sealed =
                Op::seal_payload(&vk, &VAULT, &ITEM, OpKind::Update, &payload).expect("seal");
            Op::new(
                VAULT,
                [2u8; 16],
                vec![old_hash],
                2,
                DEVICE,
                at("2026-11-05T10:10:00Z"),
                OpKind::Update,
                Some(ITEM),
                sealed,
                crate::crypto::keys::vault_key_id(&vk, &VAULT),
            )
            .expect("op")
            .sign(&device)
            .expect("sign")
        };
        let hash_a = op_a.hash().expect("hash");
        let op_b = {
            let mut item =
                Item::new(ITEM, VAULT, ItemKind::Login, at("2026-11-05T09:00:00Z")).expect("item");
            item.set_field("title", "Demo B", &at("2026-11-05T09:00:00Z"))
                .expect("title");
            let payload = item.to_payload_bytes().expect("payload");
            let sealed =
                Op::seal_payload(&vk, &VAULT, &ITEM, OpKind::Update, &payload).expect("seal");
            Op::new(
                VAULT,
                [3u8; 16],
                vec![hash_a],
                3,
                DEVICE,
                at("2026-11-05T10:11:00Z"),
                OpKind::Update,
                Some(ITEM),
                sealed,
                crate::crypto::keys::vault_key_id(&vk, &VAULT),
            )
            .expect("op")
            .sign(&device)
            .expect("sign")
        };
        let hash_b = op_b.hash().expect("hash");
        let new_head = VaultHead::create(
            &device,
            VAULT,
            DEVICE,
            vec![hash_b],
            3,
            3,
            at("2026-11-05T10:12:00Z"),
        )
        .expect("head");
        let new_head_hash = new_head.hash().expect("hash");

        let path = temp_path("faultRemoval");
        let establish_old = |path: &std::path::Path| {
            let mut store = SqliteStore::open(path).expect("open");
            store.put_op(&old_op).expect("put old op");
            store.put_head(&old_head).expect("put old head");
            store.mark_op_accepted(&VAULT, &old_hash).expect("mark old");
            store
                .put_vault_key(&VAULT, &kid, &env_old)
                .expect("put old key");
        };
        let assert_old = |store: &SqliteStore| {
            assert_eq!(store.count_ops(&VAULT).expect("count"), 1, "old op only");
            assert_eq!(
                store
                    .get_head(&VAULT)
                    .expect("head")
                    .expect("head")
                    .hash()
                    .expect("hash"),
                old_head_hash,
                "old head kept"
            );
            assert_eq!(
                store.list_accepted_ops(&VAULT).expect("accepted"),
                vec![old_hash],
                "old marks kept"
            );
            let rows = store.list_vault_keys(&VAULT).expect("keys");
            assert_eq!(rows.len(), 1, "old key row only");
            assert_eq!(rows[0].0, kid, "old key id kept");
        };

        establish_old(&path);
        for fail_at in 1..=6usize {
            let mut store = SqliteStore::open(&path).expect("open");
            FAIL_WRITE_IN.with(|c| c.set(fail_at - 1));
            let r = store.commit_removal(
                &VAULT,
                &[op_a.clone(), op_b.clone()],
                &new_head,
                (&new_kid, &env_new),
            );
            FAIL_WRITE_IN.with(|c| c.set(usize::MAX));
            assert!(r.is_err(), "commit_removal write {fail_at} must fail");
            drop(store);
            let store = SqliteStore::open(&path).expect("reopen");
            assert_old(&store);
        }
        {
            let mut store = SqliteStore::open(&path).expect("open");
            store
                .commit_removal(
                    &VAULT,
                    &[op_a.clone(), op_b.clone()],
                    &new_head,
                    (&new_kid, &env_new),
                )
                .expect("commit with hook disabled");
        }
        {
            let store = SqliteStore::open(&path).expect("reopen");
            assert_eq!(
                store.count_ops(&VAULT).expect("count"),
                3,
                "all ops present"
            );
            assert_eq!(
                store
                    .get_head(&VAULT)
                    .expect("head")
                    .expect("head")
                    .hash()
                    .expect("hash"),
                new_head_hash,
                "new head published"
            );
            let mut accepted = store.list_accepted_ops(&VAULT).expect("accepted");
            accepted.sort();
            let mut expected = vec![old_hash, hash_a, hash_b];
            expected.sort();
            assert_eq!(accepted, expected, "all marks present");
            let rows = store.list_vault_keys(&VAULT).expect("keys");
            assert_eq!(rows.len(), 2, "old and new key rows kept");
            assert!(
                rows.iter().any(|(id, _)| *id == new_kid),
                "new key row present"
            );
        }
        let _ = std::fs::remove_file(&path);
    }
}
