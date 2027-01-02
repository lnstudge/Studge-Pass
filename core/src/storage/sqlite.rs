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
use rusqlite::backup::{Backup, StepResult};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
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

/// Maps a rusqlite error to a CoreError, preserving the two transient
/// conditions callers must be able to tell apart from real damage: a busy
/// database (another connection or process holds the vault lock — the S3
/// restore keeps writers out that way, B1) and a full disk (B9). Every
/// other failure stays `StorageFailure`, exactly as before.
fn map_storage_err(error: rusqlite::Error) -> CoreError {
    match &error {
        rusqlite::Error::SqliteFailure(inner, _) => match inner.code {
            rusqlite::ErrorCode::DatabaseBusy => CoreError::StorageBusy,
            rusqlite::ErrorCode::DiskFull => CoreError::StorageFull,
            _ => CoreError::StorageFailure,
        },
        _ => CoreError::StorageFailure,
    }
}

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
        let connection = Connection::open(path).map_err(map_storage_err)?;
        Self::initialise(connection)
    }

    /// B3 (2027-01-01b): open an EXISTING vault file only — this open never
    /// creates one. A missing file is [`CoreError::VaultFileMissing`] (the
    /// open uses no CREATE flag, so even a file deleted between the check
    /// and the open cannot be recreated). Only init may create the vault
    /// file; every other opener must use this so a deleted vault can never
    /// silently turn into a new empty database.
    pub fn open_existing(path: &Path) -> CoreResult<Self> {
        let connection = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
                | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        )
        .map_err(|e| match &e {
            rusqlite::Error::SqliteFailure(inner, _)
                if inner.code == rusqlite::ErrorCode::CannotOpen =>
            {
                // B2 (2027-01-02): CannotOpen covers both a missing file and
                // a present-but-unopenable one (permissions, a read-only
                // file opened read-write, a directory in its place). Say
                // missing only when the file is really not there.
                if path.exists() {
                    CoreError::VaultFileUnreadable
                } else {
                    CoreError::VaultFileMissing
                }
            }
            _ => map_storage_err(e),
        })?;
        Self::initialise(connection)
    }

    /// B1 (2027-01-02): probe whether another connection holds a WRITE lock
    /// on the file, without opening a store. No `initialise` runs, so the
    /// probe cannot create a schema, migrate an older one or trigger journal
    /// recovery, and BEGIN IMMEDIATE + ROLLBACK writes nothing — the file
    /// stays byte-identical (proven by test). Used by the no-openable-vault
    /// restore before it replaces the live file: a busy file means another
    /// process is using it and the restore must refuse, never rename over it.
    pub fn probe_write_lock(path: &Path) -> CoreResult<()> {
        let connection = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
                | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        )
        .map_err(|e| match &e {
            rusqlite::Error::SqliteFailure(inner, _)
                if inner.code == rusqlite::ErrorCode::CannotOpen =>
            {
                if path.exists() {
                    CoreError::VaultFileUnreadable
                } else {
                    CoreError::VaultFileMissing
                }
            }
            _ => map_storage_err(e),
        })?;
        // Same wait bound as `lock_exclusive`: a transient lock (another
        // process mid-write) clears instead of causing a spurious refusal.
        connection
            .busy_timeout(std::time::Duration::from_millis(5000))
            .map_err(map_storage_err)?;
        // BEGIN IMMEDIATE takes the RESERVED lock: it fails with SQLITE_BUSY
        // when another connection holds a write lock, and writes nothing
        // itself; ROLLBACK releases an acquired lock without a trace.
        let result = connection.execute_batch("BEGIN IMMEDIATE; ROLLBACK;");
        let _ = connection.close();
        result.map_err(map_storage_err)
    }

    /// An in-memory SQLite store (tests).
    pub fn open_in_memory() -> CoreResult<Self> {
        let connection = Connection::open_in_memory().map_err(map_storage_err)?;
        Self::initialise(connection)
    }

    fn initialise(mut connection: Connection) -> CoreResult<Self> {
        connection
            .execute_batch("PRAGMA secure_delete = ON;")
            .map_err(map_storage_err)?;
        // Read the recorded schema version WITHOUT modifying the database
        // first: a store written by a newer build must be refused untouched
        // (no CREATE TABLE may run against it).
        let has_meta: bool = connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'meta'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map_err(map_storage_err)?
            > 0;
        let existing: Option<u32> = if has_meta {
            let raw: Option<Vec<u8>> = connection
                .query_row(
                    "SELECT value FROM meta WHERE key = ?1",
                    params![META_SCHEMA_VERSION],
                    |row| row.get(0),
                )
                .optional()
                .map_err(map_storage_err)?;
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
                connection.execute_batch(SCHEMA).map_err(map_storage_err)?;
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
                let transaction = connection.transaction().map_err(map_storage_err)?;
                let has_vault_keys: bool = transaction
                    .query_row(
                        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'vault_keys'",
                        [],
                        |row| row.get::<_, i64>(0),
                    )
                    .map_err(map_storage_err)?
                    > 0;
                if has_vault_keys {
                    transaction
                        .execute_batch("ALTER TABLE vault_keys RENAME TO vault_keys_pre_v3;")
                        .map_err(map_storage_err)?;
                }
                transaction.execute_batch(SCHEMA).map_err(map_storage_err)?;
                if has_vault_keys {
                    transaction
                        .execute(
                            "INSERT INTO vault_keys (vault_id, key_id, envelope) \
                             SELECT vault_id, ?1, envelope FROM vault_keys_pre_v3",
                            params![LEGACY_VAULT_KEY_ID.to_vec()],
                        )
                        .map_err(map_storage_err)?;
                    transaction
                        .execute_batch("DROP TABLE vault_keys_pre_v3;")
                        .map_err(map_storage_err)?;
                }
                transaction
                    .execute(
                        "UPDATE meta SET value = ?1 WHERE key = ?2",
                        params![SCHEMA_VERSION.to_be_bytes().to_vec(), META_SCHEMA_VERSION],
                    )
                    .map_err(map_storage_err)?;
                transaction.commit().map_err(map_storage_err)?;
            }
            // The current version: SCHEMA is all IF NOT EXISTS, a no-op.
            Some(version) if version == SCHEMA_VERSION => {
                connection.execute_batch(SCHEMA).map_err(map_storage_err)?;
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
            .map_err(map_storage_err)?;
        Ok(())
    }

    /// Opens an existing store READ-ONLY (S3, B2): no schema creation, no
    /// migration, no write of any kind. A file whose recorded schema version
    /// is not exactly [`SCHEMA_VERSION`] is refused with
    /// `UnsupportedSchemaVersion` — a read-only open can never migrate, and
    /// a verification must never modify the file it checks.
    pub fn open_read_only(path: &Path) -> CoreResult<Self> {
        let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(map_storage_err)?;
        let store = Self { connection };
        store.schema_version()?;
        Ok(store)
    }

    /// SQLite's own integrity check (S3, B2): every row of
    /// `PRAGMA integrity_check` must be the single word `ok`.
    pub fn integrity_check(&self) -> CoreResult<()> {
        let mut statement = self
            .connection
            .prepare("PRAGMA integrity_check")
            .map_err(map_storage_err)?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(map_storage_err)?;
        for row in rows {
            let result = row.map_err(map_storage_err)?;
            if result != "ok" {
                return Err(CoreError::StorageFailure);
            }
        }
        Ok(())
    }

    /// Every vault id present in any vault-scoped table (S3): used to refuse
    /// a backup file that belongs to a different vault.
    pub fn vault_ids_present(&self) -> CoreResult<Vec<[u8; 16]>> {
        let mut ids: Vec<[u8; 16]> = Vec::new();
        for table in ["ops", "heads", "vault_keys", "sync_state", "accepted_ops"] {
            let mut statement = self
                .connection
                .prepare(&format!("SELECT DISTINCT vault_id FROM {table}"))
                .map_err(map_storage_err)?;
            let rows = statement
                .query_map([], |row| row.get::<_, Vec<u8>>(0))
                .map_err(map_storage_err)?;
            for row in rows {
                let bytes = row.map_err(map_storage_err)?;
                let id: [u8; 16] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CoreError::StorageFailure)?;
                ids.push(id);
            }
        }
        ids.sort();
        ids.dedup();
        Ok(ids)
    }

    /// S3 (B1/B2): copies this store into an already-open destination
    /// connection with SQLite's online backup API — never a copy of an open
    /// file. Shared by [`snapshot_to`] (a backup file) and the desktop
    /// restore (overwriting the live database while its own lock is held).
    ///
    /// The destination's previous content is replaced atomically: SQLite
    /// runs the destination writes inside one transaction, so a step that
    /// fails leaves the destination UNCHANGED (verified by test) — a failed
    /// overwrite never corrupts the target, and a crash mid-copy is rolled
    /// back by the journal on the next open.
    ///
    /// `on_step` runs between backup steps — a progress hook; tests use it
    /// to write through a second connection mid-backup. A source modified
    /// mid-backup is re-copied by SQLite itself, so the result is always one
    /// consistent point-in-time state. A source that stays busy or makes no
    /// progress past the bounded budgets fails: a partial copy is never
    /// reported as a complete backup.
    pub fn backup_into(
        &self,
        destination: &mut Connection,
        mut on_step: impl FnMut(),
    ) -> CoreResult<()> {
        let backup = Backup::new(&self.connection, destination).map_err(map_storage_err)?;
        const MAX_BUSY_RETRIES: u32 = 100;
        const MAX_STALLED_STEPS: u32 = 1000;
        let mut busy_retries: u32 = 0;
        let mut stalled_steps: u32 = 0;
        let mut last_remaining: i32 = -1;
        loop {
            match backup.step(64) {
                Ok(StepResult::Done) => break,
                Ok(StepResult::More) => {
                    let remaining = backup.progress().remaining;
                    if last_remaining >= 0 && remaining >= last_remaining {
                        stalled_steps += 1;
                        if stalled_steps > MAX_STALLED_STEPS {
                            return Err(CoreError::StorageFailure);
                        }
                    } else {
                        stalled_steps = 0;
                    }
                    last_remaining = remaining;
                    on_step();
                }
                Ok(StepResult::Busy | StepResult::Locked) => {
                    busy_retries += 1;
                    if busy_retries > MAX_BUSY_RETRIES {
                        return Err(CoreError::StorageBusy);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                // StepResult is non-exhaustive: any future variant fails
                // closed rather than being silently ignored.
                Ok(_) => return Err(CoreError::StorageFailure),
                Err(error) => return Err(map_storage_err(error)),
            }
        }
        drop(backup);
        Ok(())
    }

    /// S3 (B1): writes a consistent snapshot of this store to `target` with
    /// SQLite's own online backup API — never a copy of an open file.
    ///
    /// `target` must be missing or an empty file the caller pre-created (so
    /// it can carry the vault's restricted permissions from the first byte);
    /// a target that already holds data is refused, so an older backup is
    /// never overwritten. The destination connection is closed before this
    /// returns, so the caller can flush and rename the file (Windows refuses
    /// to rename an open file).
    pub fn snapshot_to(&self, target: &Path, on_step: impl FnMut()) -> CoreResult<()> {
        if let Ok(meta) = std::fs::metadata(target) {
            if meta.len() != 0 {
                return Err(CoreError::StorageFailure);
            }
        }
        let mut destination = Connection::open(target).map_err(map_storage_err)?;
        self.backup_into(&mut destination, on_step)?;
        drop(destination);
        Ok(())
    }

    /// The raw connection, for the S3 backup/restore operations that must
    /// run SQLite pragmas (locking mode, page limits) on this store.
    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    /// The raw connection, mutably, for [`backup_into`] destinations.
    pub fn connection_mut(&mut self) -> &mut Connection {
        &mut self.connection
    }

    /// S3 (B1/B2): takes SQLite's own EXCLUSIVE file lock on this store and
    /// holds it until [`unlock_exclusive`] — across transaction boundaries,
    /// so no other connection (in this process or in another process such
    /// as the CLI) can read or write the database in between. The desktop
    /// restore uses this to keep every writer out for the whole critical
    /// window (kept-copy snapshot → overwrite → verification) instead of
    /// renaming files: a file lock follows the inode, so a rename swap
    /// cannot hold a lock over the name `studge.db`, and Windows refuses to
    /// rename an open file at all.
    ///
    /// A busy timeout is set first, so a writer that is mid-transaction when
    /// the lock is requested is waited out briefly; a lock that stays busy
    /// past the timeout fails with `StorageBusy` and nothing has been
    /// modified.
    pub fn lock_exclusive(&mut self) -> CoreResult<()> {
        self.connection
            .busy_timeout(std::time::Duration::from_millis(5000))
            .map_err(map_storage_err)?;
        self.connection
            .execute_batch("PRAGMA locking_mode = EXCLUSIVE")
            .map_err(map_storage_err)?;
        // A read takes only a SHARED lock even in EXCLUSIVE mode; the
        // exclusive hold is acquired by the first WRITE and kept until the
        // mode is changed back (verified by test: a second connection gets
        // SQLITE_BUSY on reads and writes while the hold is active). The
        // probe writes and undoes itself inside one transaction, so no
        // trace is left but the lock.
        self.connection
            .execute_batch(
                "BEGIN IMMEDIATE;
                 CREATE TABLE _studge_lock_probe (x INTEGER);
                 DROP TABLE _studge_lock_probe;
                 COMMIT;",
            )
            .map_err(map_storage_err)?;
        Ok(())
    }

    /// S3 (B1/B2): releases the hold taken by [`lock_exclusive`]. The mode
    /// change takes effect at the next transaction, so a read is run to
    /// make the release immediate (verified by test: a second connection
    /// can write again right after this returns).
    pub fn unlock_exclusive(&mut self) -> CoreResult<()> {
        self.connection
            .execute_batch("PRAGMA locking_mode = NORMAL")
            .map_err(map_storage_err)?;
        self.connection
            .query_row("SELECT COUNT(*) FROM sqlite_master", [], |_| Ok(()))
            .map_err(map_storage_err)?;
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
            .map_err(map_storage_err)?;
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
        // S3 B1 (2026-12-30c): the compare-and-swap guard lives INSIDE the
        // store, in the same transaction as the insert, so no caller — present
        // or future — can write an op based on replaced history (a restore).
        // Every parent must already exist in this vault; a violation writes
        // nothing and returns UnknownParent. Re-storing the same op stays a
        // no-op (trait contract), checked before the parent guard.
        let transaction = self.connection.transaction().map_err(map_storage_err)?;
        let existing: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT body FROM ops WHERE vault_id = ?1 AND hash = ?2",
                params![op.op().vault_id().to_vec(), hash.to_vec()],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_storage_err)?;
        if existing.is_some() {
            return Ok(());
        }
        for parent in op.op().parents() {
            let exists: bool = transaction
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM ops WHERE vault_id = ?1 AND hash = ?2)",
                    params![op.op().vault_id().to_vec(), parent.to_vec()],
                    |row| row.get(0),
                )
                .map_err(map_storage_err)?;
            if !exists {
                return Err(CoreError::UnknownParent);
            }
        }
        transaction
            .execute(
                "INSERT OR REPLACE INTO ops (vault_id, hash, lamport, body) VALUES (?1, ?2, ?3, ?4)",
                params![
                    op.op().vault_id().to_vec(),
                    hash.to_vec(),
                    op.op().lamport() as i64,
                    body
                ],
            )
            .map_err(map_storage_err)?;
        transaction.commit().map_err(map_storage_err)?;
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
            .map_err(map_storage_err)?;
        match body {
            Some(bytes) => Ok(Some(StoredOp::from_cbor(&bytes)?)),
            None => Ok(None),
        }
    }

    fn list_ops(&self, vault_id: &[u8; 16]) -> CoreResult<Vec<StoredOp>> {
        let mut statement = self
            .connection
            .prepare("SELECT body FROM ops WHERE vault_id = ?1 ORDER BY lamport, hash")
            .map_err(map_storage_err)?;
        let rows = statement
            .query_map(params![vault_id.to_vec()], |row| row.get::<_, Vec<u8>>(0))
            .map_err(map_storage_err)?;
        let mut ops = Vec::new();
        for row in rows {
            let bytes = row.map_err(map_storage_err)?;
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
            .map_err(map_storage_err)?;
        Ok(count as usize)
    }

    fn put_head(&mut self, head: &VaultHead) -> CoreResult<()> {
        let body = head.to_cbor()?;
        // S3 B1: same in-store guard for heads — a head may only name ops
        // that exist in this vault, checked in the same transaction as the
        // write. A head prepared from replaced history is refused with
        // UnknownParent and writes nothing. Re-storing the identical head
        // stays a no-op.
        let transaction = self.connection.transaction().map_err(map_storage_err)?;
        let existing: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT body FROM heads WHERE vault_id = ?1",
                params![head.vault_id().to_vec()],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_storage_err)?;
        if existing.as_deref() == Some(body.as_slice()) {
            return Ok(());
        }
        for tip in head.heads() {
            let exists: bool = transaction
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM ops WHERE vault_id = ?1 AND hash = ?2)",
                    params![head.vault_id().to_vec(), tip.to_vec()],
                    |row| row.get(0),
                )
                .map_err(map_storage_err)?;
            if !exists {
                return Err(CoreError::UnknownParent);
            }
        }
        transaction
            .execute(
                "INSERT OR REPLACE INTO heads (vault_id, body) VALUES (?1, ?2)",
                params![head.vault_id().to_vec(), body],
            )
            .map_err(map_storage_err)?;
        transaction.commit().map_err(map_storage_err)?;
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
            .map_err(map_storage_err)?;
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
            .map_err(map_storage_err)?;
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
            .map_err(map_storage_err)?;
        match body {
            Some(bytes) => Ok(Some(AccountBundle::from_cbor(&bytes)?)),
            None => Ok(None),
        }
    }

    fn list_account_ids(&self) -> CoreResult<Vec<[u8; 16]>> {
        let mut stmt = self
            .connection
            .prepare("SELECT account_id FROM bundles")
            .map_err(map_storage_err)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map_err(map_storage_err)?;
        let mut ids = Vec::new();
        for row in rows {
            let bytes = row.map_err(map_storage_err)?;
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
            .map_err(map_storage_err)?;
        match existing {
            Some(bytes) if bytes == body => Ok(()),
            Some(_) => Err(CoreError::VaultKeyMismatch),
            None => {
                self.connection
                    .execute(
                        "INSERT INTO vault_keys (vault_id, key_id, envelope) VALUES (?1, ?2, ?3)",
                        params![vault_id.to_vec(), key_id.to_vec(), body],
                    )
                    .map_err(map_storage_err)?;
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
            .map_err(map_storage_err)?;
        match body {
            Some(bytes) => Ok(Some(Envelope::from_cbor(&bytes)?)),
            None => Ok(None),
        }
    }

    fn list_vault_keys(&self, vault_id: &[u8; 16]) -> CoreResult<Vec<([u8; 16], Envelope)>> {
        let mut statement = self
            .connection
            .prepare("SELECT key_id, envelope FROM vault_keys WHERE vault_id = ?1 ORDER BY key_id")
            .map_err(map_storage_err)?;
        let rows = statement
            .query_map(params![vault_id.to_vec()], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .map_err(map_storage_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (kid, body) = row.map_err(map_storage_err)?;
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
        let transaction = self.connection.transaction().map_err(map_storage_err)?;
        transaction
            .execute(
                "DELETE FROM vault_keys WHERE vault_id = ?1 AND key_id = ?2",
                params![vault_id.to_vec(), from_key_id.to_vec()],
            )
            .map_err(map_storage_err)?;
        transaction
            .execute(
                "INSERT INTO vault_keys (vault_id, key_id, envelope) VALUES (?1, ?2, ?3)",
                params![vault_id.to_vec(), to_key_id.to_vec(), envelope.to_cbor()?],
            )
            .map_err(map_storage_err)?;
        transaction.commit().map_err(map_storage_err)?;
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
            .map_err(map_storage_err)?;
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
            .map_err(map_storage_err)
    }

    fn delete_meta(&mut self, key: &str) -> CoreResult<()> {
        if key == META_SCHEMA_VERSION {
            return Err(CoreError::StorageFailure);
        }
        self.connection
            .execute("DELETE FROM meta WHERE key = ?1", params![key])
            .map_err(map_storage_err)?;
        Ok(())
    }

    fn delete_vault(&mut self, vault_id: &[u8; 16]) -> CoreResult<()> {
        for table in ["ops", "heads", "vault_keys", "sync_state", "accepted_ops"] {
            self.connection
                .execute(
                    &format!("DELETE FROM {table} WHERE vault_id = ?1"),
                    params![vault_id.to_vec()],
                )
                .map_err(map_storage_err)?;
        }
        Ok(())
    }

    fn put_sync_state(&mut self, vault_id: &[u8; 16], record: &SyncStateRecord) -> CoreResult<()> {
        self.connection
            .execute(
                "INSERT OR REPLACE INTO sync_state (vault_id, body) VALUES (?1, ?2)",
                params![vault_id.to_vec(), record.to_cbor()?],
            )
            .map_err(map_storage_err)?;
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
            .map_err(map_storage_err)?;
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
            .map_err(map_storage_err)?;
        Ok(())
    }

    fn list_accepted_ops(&self, vault_id: &[u8; 16]) -> CoreResult<Vec<OpHash>> {
        let mut statement = self
            .connection
            .prepare("SELECT hash FROM accepted_ops WHERE vault_id = ?1")
            .map_err(map_storage_err)?;
        let rows = statement
            .query_map(params![vault_id.to_vec()], |row| row.get::<_, Vec<u8>>(0))
            .map_err(map_storage_err)?;
        let mut hashes = Vec::new();
        for row in rows {
            let bytes = row.map_err(map_storage_err)?;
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
        let transaction = self.connection.transaction().map_err(map_storage_err)?;
        // S3 (B1): compare-and-swap guard, evaluated before any write inside
        // the same transaction. Every parent of every committed op must
        // already exist in the store or in this batch — otherwise the writer
        // built its op on history that has since been replaced (a restore, or
        // another writer) and would report success on a write that attaches
        // to nothing. The check is order-independent (a batch may be
        // hash-ordered), so batch members count as present. A violation rolls
        // the transaction back and returns UnknownParent.
        let batch: std::collections::BTreeSet<OpHash> =
            ops.iter().map(|op| op.hash()).collect::<CoreResult<_>>()?;
        for op in ops {
            for parent in op.op().parents() {
                if batch.contains(parent) {
                    continue;
                }
                let exists: bool = transaction
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM ops WHERE vault_id = ?1 AND hash = ?2)",
                        params![vault_id.to_vec(), parent.to_vec()],
                        |row| row.get(0),
                    )
                    .map_err(map_storage_err)?;
                if !exists {
                    return Err(CoreError::UnknownParent);
                }
            }
        }
        // S3 B1 (2026-12-30c): the head may only name ops in the store or
        // this batch — a head prepared from replaced history is refused the
        // same way, before any write.
        if let Some(head) = head {
            for tip in head.heads() {
                if batch.contains(tip) {
                    continue;
                }
                let exists: bool = transaction
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM ops WHERE vault_id = ?1 AND hash = ?2)",
                        params![vault_id.to_vec(), tip.to_vec()],
                        |row| row.get(0),
                    )
                    .map_err(map_storage_err)?;
                if !exists {
                    return Err(CoreError::UnknownParent);
                }
            }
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
                .map_err(map_storage_err)?;
        }
        if let Some(head) = head {
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "INSERT OR REPLACE INTO heads (vault_id, body) VALUES (?1, ?2)",
                    params![vault_id.to_vec(), head.to_cbor()?],
                )
                .map_err(map_storage_err)?;
        }
        if let Some(record) = record {
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "INSERT OR REPLACE INTO sync_state (vault_id, body) VALUES (?1, ?2)",
                    params![vault_id.to_vec(), record.to_cbor()?],
                )
                .map_err(map_storage_err)?;
        }
        for hash in newly_accepted {
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "INSERT OR IGNORE INTO accepted_ops (vault_id, hash) VALUES (?1, ?2)",
                    params![vault_id.to_vec(), hash.to_vec()],
                )
                .map_err(map_storage_err)?;
        }
        transaction.commit().map_err(map_storage_err)?;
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
        let transaction = self.connection.transaction().map_err(map_storage_err)?;
        for hash in replaced {
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "DELETE FROM ops WHERE vault_id = ?1 AND hash = ?2",
                    params![vault_id.to_vec(), hash.to_vec()],
                )
                .map_err(map_storage_err)?;
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "DELETE FROM accepted_ops WHERE vault_id = ?1 AND hash = ?2",
                    params![vault_id.to_vec(), hash.to_vec()],
                )
                .map_err(map_storage_err)?;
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
                .map_err(map_storage_err)?;
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "INSERT OR IGNORE INTO accepted_ops (vault_id, hash) VALUES (?1, ?2)",
                    params![vault_id.to_vec(), hash.to_vec()],
                )
                .map_err(map_storage_err)?;
        }
        if let Some(head) = head {
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "INSERT OR REPLACE INTO heads (vault_id, body) VALUES (?1, ?2)",
                    params![vault_id.to_vec(), head.to_cbor()?],
                )
                .map_err(map_storage_err)?;
        }
        if let Some(record) = record {
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "INSERT OR REPLACE INTO sync_state (vault_id, body) VALUES (?1, ?2)",
                    params![vault_id.to_vec(), record.to_cbor()?],
                )
                .map_err(map_storage_err)?;
        }
        transaction.commit().map_err(map_storage_err)?;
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
        let transaction = self.connection.transaction().map_err(map_storage_err)?;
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
                .map_err(map_storage_err)?;
            #[cfg(test)]
            fault_write_point()?;
            transaction
                .execute(
                    "INSERT OR IGNORE INTO accepted_ops (vault_id, hash) VALUES (?1, ?2)",
                    params![vault_id.to_vec(), hash.to_vec()],
                )
                .map_err(map_storage_err)?;
        }
        #[cfg(test)]
        fault_write_point()?;
        transaction
            .execute(
                "INSERT OR REPLACE INTO heads (vault_id, body) VALUES (?1, ?2)",
                params![vault_id.to_vec(), head.to_cbor()?],
            )
            .map_err(map_storage_err)?;
        #[cfg(test)]
        fault_write_point()?;
        transaction
            .execute(
                "INSERT INTO vault_keys (vault_id, key_id, envelope) VALUES (?1, ?2, ?3)",
                params![vault_id.to_vec(), new_key.0.to_vec(), new_key.1.to_cbor()?],
            )
            .map_err(map_storage_err)?;
        transaction.commit().map_err(map_storage_err)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// B3 (2027-01-01b): an open that never creates. A missing vault file
    /// is a clear error and the file is NOT created — only init may create.
    #[test]
    fn open_existing_refuses_a_missing_file_and_never_creates_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("missing.db");
        match SqliteStore::open_existing(&path) {
            Err(CoreError::VaultFileMissing) => {}
            Err(other) => panic!("expected VaultFileMissing, got {other:?}"),
            Ok(_) => panic!("a missing file must not open"),
        }
        assert!(!path.exists(), "the open must never create the file");
    }

    /// B2 (2027-01-02): a file that is THERE but cannot be opened must not
    /// be reported as missing. The founder's case is a vault file without
    /// READ permission, so the trigger is mode 0o000: even a read-only
    /// open fails. A merely read-only 0o444 file is NOT this case —
    /// SQLite's unix VFS falls back from O_RDWR to O_RDONLY on EACCES and
    /// opens it read-only (observed on the ubuntu CI runner, where the
    /// first version of this test used set_readonly(true) and saw Ok(());
    /// that fallback is recorded as a follow-up risk for the restore
    /// judgment, which reads a 0o444 live vault fine and only fails at
    /// the first write). Unix-only: on Windows the read-only ATTRIBUTE
    /// does not block this open in practice (verified empirically on the
    /// dev machine), so the directory test below is the
    /// platform-independent present-but-unopenable case; real ACL denials
    /// still surface as CannotOpen.
    #[cfg(unix)]
    #[test]
    fn open_existing_reports_unreadable_not_missing_without_read_permission() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("ro.db");
        {
            let _created = SqliteStore::open(&path).expect("create a valid db");
        }
        let orig_perms = std::fs::metadata(&path).expect("meta").permissions();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000))
            .expect("no permission bits");
        let result = SqliteStore::open_existing(&path);
        // Restore the ORIGINAL permissions captured above so the tempdir
        // cleanup can remove the file.
        std::fs::set_permissions(&path, orig_perms).expect("restore");
        match result {
            Err(CoreError::VaultFileUnreadable) => {}
            Err(other) => panic!("expected VaultFileUnreadable, got {other:?}"),
            Ok(_) => panic!("a file with no permission bits must not open"),
        }
    }

    /// B2 (2027-01-02): a directory in the file's place is present but
    /// unopenable — its own error, never "missing".
    #[test]
    fn open_existing_reports_unreadable_for_a_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        match SqliteStore::open_existing(dir.path()) {
            Err(CoreError::VaultFileUnreadable) => {}
            Err(other) => panic!("expected VaultFileUnreadable, got {other:?}"),
            Ok(_) => panic!("a directory must not open"),
        }
    }

    /// B1 (2027-01-02): the write-lock probe detects a held write lock and
    /// writes NOTHING — the file stays byte-identical, so judging a live
    /// vault cannot modify it (no schema creation, no migration, no journal
    /// recovery: no initialise runs at all).
    #[test]
    fn probe_write_lock_detects_a_held_lock_and_leaves_the_file_byte_identical() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("t.db");
        let before = {
            let _created = SqliteStore::open(&path).expect("create a valid db");
            std::fs::read(&path).expect("read")
        };
        // No holder: the probe passes and the file is untouched.
        SqliteStore::probe_write_lock(&path).expect("probe passes with no holder");
        assert_eq!(
            std::fs::read(&path).expect("read"),
            before,
            "the probe must not modify the file"
        );
        // A holder with an exclusive lock: the probe refuses with StorageBusy.
        let holder = rusqlite::Connection::open(&path).expect("holder open");
        holder
            .execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE;")
            .expect("hold the lock");
        match SqliteStore::probe_write_lock(&path) {
            Err(CoreError::StorageBusy) => {}
            Err(other) => panic!("expected StorageBusy, got {other:?}"),
            Ok(()) => panic!("a held write lock must refuse"),
        }
        drop(holder);
        assert_eq!(
            std::fs::read(&path).expect("read"),
            before,
            "the refused probe must not modify the file either"
        );
    }

    /// B1 (2027-01-02): the probe reports a missing file as missing.
    #[test]
    fn probe_write_lock_reports_a_missing_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        match SqliteStore::probe_write_lock(&dir.path().join("gone.db")) {
            Err(CoreError::VaultFileMissing) => {}
            Err(other) => panic!("expected VaultFileMissing, got {other:?}"),
            Ok(()) => panic!("a missing file must not probe successfully"),
        }
    }

    /// B1 (2027-01-02): on a CORRUPT file the probe fails with something
    /// that is NOT StorageBusy — BEGIN IMMEDIATE reads the header, and a
    /// garbage header is not evidence of another writer. The no-openable-
    /// vault restore relies on exactly this: only SQLITE_BUSY refuses.
    #[test]
    fn probe_write_lock_on_a_corrupt_file_is_not_a_busy_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("garbage.db");
        std::fs::write(&path, b"this is not a sqlite database at all").expect("write");
        match SqliteStore::probe_write_lock(&path) {
            Err(CoreError::StorageBusy) => {
                panic!("a corrupt file must not read as another writer's lock")
            }
            Err(_) => {} // any non-busy error: the file is corrupt, not busy
            Ok(()) => panic!("a corrupt file must not probe successfully"),
        }
    }

    /// B3: an existing file opens normally through the never-create open.
    #[test]
    fn open_existing_opens_an_existing_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.db");
        {
            let _created = SqliteStore::open(&path).expect("create via init-style open");
        }
        let store = SqliteStore::open_existing(&path).expect("existing file opens");
        drop(store);
        assert!(path.exists());
    }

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

    /// S3 (B1/B2): a snapshot reopens read-only, passes the integrity check
    /// and carries exactly the ops and heads of the source.
    #[test]
    fn snapshot_reopens_read_only_with_identical_content() {
        let path = temp_path("snap-src");
        let target = temp_path("snap-dst");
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
            let mut store = SqliteStore::open(&path).expect("open");
            store.put_op(&op).expect("put");
            store.put_head(&head).expect("head");
            store.snapshot_to(&target, || {}).expect("snapshot");
        }
        {
            let snapshot = SqliteStore::open_read_only(&target).expect("read-only open");
            snapshot.integrity_check().expect("integrity");
            assert_eq!(snapshot.schema_version().expect("schema"), SCHEMA_VERSION);
            assert_eq!(snapshot.count_ops(&VAULT).expect("count"), 1);
            assert_eq!(
                snapshot
                    .get_head(&VAULT)
                    .expect("head")
                    .expect("head")
                    .hash()
                    .expect("hash"),
                head.hash().expect("hash")
            );
            assert_eq!(snapshot.vault_ids_present().expect("vaults"), vec![VAULT]);
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&target);
    }

    /// S3 (B1): a snapshot target that already holds data is refused — an
    /// older backup is never overwritten, and the existing content is
    /// untouched.
    #[test]
    fn snapshot_refuses_a_target_that_already_holds_data() {
        let path = temp_path("snap-src2");
        let target = temp_path("snap-dst2");
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        {
            let mut store = SqliteStore::open(&path).expect("open");
            store.put_op(&demo_op(&device, &vk)).expect("put");
            let mut other = SqliteStore::open(&target).expect("other");
            other.put_op(&demo_op(&device, &vk)).expect("put other");
            assert!(store.snapshot_to(&target, || {}).is_err());
            assert_eq!(other.count_ops(&VAULT).expect("count"), 1);
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&target);
    }

    /// S3 (B6): a write through a second connection between backup steps.
    /// SQLite re-copies a source that changed mid-backup, so the snapshot is
    /// one consistent state that includes the write — never a torn mix.
    #[test]
    fn snapshot_includes_a_write_made_between_steps() {
        let path = temp_path("snap-src3");
        let target = temp_path("snap-dst3");
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        let first = demo_op(&device, &vk);
        let second = {
            let payload =
                Op::seal_payload(&vk, &VAULT, &ITEM, OpKind::Update, b"second").expect("seal");
            Op::new(
                VAULT,
                [2u8; 16],
                vec![first.hash().expect("hash")],
                2,
                DEVICE,
                at("2026-11-05T10:01:00Z"),
                OpKind::Update,
                Some(ITEM),
                payload,
                crate::crypto::keys::vault_key_id(&vk, &VAULT),
            )
            .expect("op")
            .sign(&device)
            .expect("sign")
        };
        {
            let mut store = SqliteStore::open(&path).expect("open");
            store.put_op(&first).expect("put");
            // Pad past one 64-page step so the backup takes several steps
            // and the hook actually runs between them.
            let pad = vec![0xAB; 300_000];
            store.put_meta("pad", &pad).expect("pad");
            let mut writer = SqliteStore::open(&path).expect("writer");
            let mut written = false;
            store
                .snapshot_to(&target, || {
                    if !written {
                        written = true;
                        writer.put_op(&second).expect("mid-backup write");
                    }
                })
                .expect("snapshot");
            assert!(written, "the hook ran between steps");
        }
        let snapshot = SqliteStore::open_read_only(&target).expect("read-only open");
        snapshot.integrity_check().expect("integrity");
        assert_eq!(snapshot.count_ops(&VAULT).expect("count"), 2);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&target);
    }

    /// S3 (B2): a read-only open refuses a newer schema and a file that is
    /// not a store at all — without modifying either.
    #[test]
    fn open_read_only_refuses_a_newer_schema_and_a_foreign_file() {
        let path = temp_path("ro-schema");
        {
            let store = SqliteStore::open(&path).expect("open");
            drop(store);
            let connection = Connection::open(&path).expect("reopen");
            connection
                .execute(
                    "UPDATE meta SET value = ?1 WHERE key = ?2",
                    params![
                        (SCHEMA_VERSION + 1).to_be_bytes().to_vec(),
                        META_SCHEMA_VERSION
                    ],
                )
                .expect("bump");
        }
        assert!(SqliteStore::open_read_only(&path).is_err());
        // The refused open did not modify the file.
        {
            let connection = Connection::open(&path).expect("reopen");
            let raw: Vec<u8> = connection
                .query_row(
                    "SELECT value FROM meta WHERE key = ?1",
                    params![META_SCHEMA_VERSION],
                    |row| row.get(0),
                )
                .expect("read");
            assert_eq!(raw, (SCHEMA_VERSION + 1).to_be_bytes().to_vec());
        }
        let foreign = temp_path("ro-foreign");
        std::fs::write(&foreign, b"this is not a sqlite database at all").expect("write");
        assert!(SqliteStore::open_read_only(&foreign).is_err());
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&foreign);
    }

    /// S3 (B2/B6): a structurally damaged file never verifies — the open
    /// fails or the integrity check does. Content byte-flips inside a cell
    /// are NOT structural damage and SQLite keeps no checksums; those are
    /// caught cryptographically (signatures, AEAD) at the desktop layer —
    /// see the desktop restore tests.
    #[test]
    fn corrupted_or_truncated_files_never_verify() {
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        for (name, corrupt) in [("corrupt", true), ("truncated", false)] {
            let path = temp_path(name);
            {
                let mut store = SqliteStore::open(&path).expect("open");
                store.put_op(&demo_op(&device, &vk)).expect("put");
                // Pad so the damage lands beyond the schema page.
                let pad = vec![0xAB; 300_000];
                store.put_meta("pad", &pad).expect("pad");
            }
            let len = std::fs::metadata(&path).expect("meta").len() as usize;
            if corrupt {
                // Structural damage in the database header: the file format
                // version bytes (offsets 18/19) must be 1 or 2.
                let mut bytes = std::fs::read(&path).expect("read");
                bytes[18] = 0xFF;
                bytes[19] = 0xFF;
                std::fs::write(&path, &bytes).expect("write back");
            } else {
                let file = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .expect("open for truncate");
                file.set_len((len / 2) as u64).expect("truncate");
            }
            if let Ok(store) = SqliteStore::open_read_only(&path) {
                assert!(
                    store.integrity_check().is_err(),
                    "{name}: damage must fail the integrity check"
                );
            }
            // Damage that prevents opening at all is also detected (Err).
            let _ = std::fs::remove_file(&path);
        }
    }

    /// S3 (B3): every vault id in any vault-scoped table is reported, so a
    /// backup file that belongs to a different vault can be refused.
    #[test]
    fn vault_ids_present_covers_every_vault_scoped_table() {
        let mut store = SqliteStore::open_in_memory().expect("store");
        assert!(store.vault_ids_present().expect("vaults").is_empty());
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        store.put_op(&demo_op(&device, &vk)).expect("put");
        let other_vault = [0x77; 16];
        let other_op = {
            let payload =
                Op::seal_payload(&vk, &other_vault, &ITEM, OpKind::Create, b"x").expect("seal");
            Op::new(
                other_vault,
                [3u8; 16],
                vec![],
                1,
                DEVICE,
                at("2026-11-05T10:00:00Z"),
                OpKind::Create,
                Some(ITEM),
                payload,
                crate::crypto::keys::vault_key_id(&vk, &other_vault),
            )
            .expect("op")
            .sign(&device)
            .expect("sign")
        };
        store.put_op(&other_op).expect("put other");
        assert_eq!(
            store.vault_ids_present().expect("vaults"),
            vec![VAULT, other_vault]
        );
    }

    /// S3 (B6): a write error at the target (here: a directory that does
    /// not exist) fails the snapshot cleanly and leaves the source
    /// untouched — a partial copy is never reported as a backup.
    #[test]
    fn snapshot_to_an_unwritable_target_fails_cleanly() {
        let path = temp_path("snap-src4");
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        let mut store = SqliteStore::open(&path).expect("open");
        store.put_op(&demo_op(&device, &vk)).expect("put");
        let bad_target = std::env::temp_dir()
            .join("studge-no-such-directory-s3")
            .join("out.db");
        assert!(store.snapshot_to(&bad_target, || {}).is_err());
        assert_eq!(store.count_ops(&VAULT).expect("count"), 1);
        let _ = std::fs::remove_file(&path);
    }

    /// S3 (B3) platform fact the restore swap relies on: `std::fs::rename`
    /// replaces an existing target file on this platform, so a verified
    /// working copy can take the vault's place in one step. If a platform
    /// ever refuses the replace, this test fails and the restore must fall
    /// back to rename-aside-then-rename-in.
    #[test]
    fn rename_replaces_an_existing_file_on_this_platform() {
        let dir = std::env::temp_dir();
        let a = dir.join(format!("studge-rename-a-{}", std::process::id()));
        let b = dir.join(format!("studge-rename-b-{}", std::process::id()));
        std::fs::write(&a, b"old").expect("write a");
        std::fs::write(&b, b"new").expect("write b");
        std::fs::rename(&b, &a).expect("rename replaces an existing target");
        assert_eq!(std::fs::read(&a).expect("read a"), b"new");
        let _ = std::fs::remove_file(&a);
    }

    /// S3 (B1/B2): `lock_exclusive` keeps every other connection out —
    /// reads and writes both fail with SQLITE_BUSY — until
    /// `unlock_exclusive` releases the hold, and the lock probe leaves no
    /// table behind. This is the primitive the desktop restore uses to
    /// keep writers out for its whole critical window.
    #[test]
    fn lock_exclusive_keeps_other_connections_out_until_released() {
        let path = temp_path("lock-excl");
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        {
            let mut store = SqliteStore::open(&path).expect("open");
            store.put_op(&demo_op(&device, &vk)).expect("put");
            store.lock_exclusive().expect("lock");

            let other = Connection::open(&path).expect("second connection");
            let read = other.query_row("SELECT COUNT(*) FROM ops", [], |r| r.get::<_, i64>(0));
            assert_eq!(
                read.expect_err("reads are locked out").sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy)
            );
            let write = other.execute("INSERT INTO meta (key, value) VALUES ('k', x'00')", []);
            let write_err = write.expect_err("writes are locked out");
            assert_eq!(
                write_err.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy)
            );
            // The busy condition maps to its own CoreError, not to damage.
            assert_eq!(map_storage_err(write_err), CoreError::StorageBusy);

            // The probe left no trace but the lock.
            let probe_tables: i64 = store
                .connection()
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE name = '_studge_lock_probe'",
                    [],
                    |r| r.get(0),
                )
                .expect("probe check");
            assert_eq!(probe_tables, 0);

            store.unlock_exclusive().expect("unlock");
            other
                .execute("INSERT INTO meta (key, value) VALUES ('k', x'00')", [])
                .expect("writes work again after the release");
        }
        let _ = std::fs::remove_file(&path);
    }

    /// S3 (B1/B2): `backup_into` replaces the destination's content
    /// atomically — the restore's overwrite of the live database.
    #[test]
    fn backup_into_replaces_the_destination_content() {
        let src_path = temp_path("bi-src");
        let dst_path = temp_path("bi-dst");
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        let other_device = SigningKeyPair::from_seed([9u8; 32]);
        {
            let mut src = SqliteStore::open(&src_path).expect("src");
            let src_op = demo_op(&device, &vk);
            let src_hash = src_op.hash().expect("hash");
            src.put_op(&src_op).expect("put src");
            let mut dst = SqliteStore::open(&dst_path).expect("dst");
            dst.put_op(&demo_op(&other_device, &vk)).expect("put dst");
            assert_eq!(dst.count_ops(&VAULT).expect("before"), 1);

            src.backup_into(dst.connection_mut(), || {})
                .expect("overwrite");

            // The destination now holds exactly the source's content.
            assert_eq!(dst.count_ops(&VAULT).expect("after"), 1);
            let stored = dst
                .get_op(&VAULT, &src_hash)
                .expect("get")
                .expect("present");
            assert_eq!(stored.hash().expect("hash"), src_hash);
            // …and the destination connection is still usable.
            dst.put_meta("after", b"ok").expect("still writable");
        }
        let _ = std::fs::remove_file(&src_path);
        let _ = std::fs::remove_file(&dst_path);
    }

    /// S3 (B9): a destination that cannot grow (simulated full disk via
    /// `PRAGMA max_page_count` on the writing connection) fails the copy
    /// with `StorageFull` and is left UNCHANGED — the restore's overwrite
    /// can fail without corrupting the present vault. Raising the limit and
    /// retrying then succeeds.
    #[test]
    fn a_failed_backup_into_leaves_the_destination_unchanged() {
        let src_path = temp_path("bf-src");
        let dst_path = temp_path("bf-dst");
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        {
            let mut src = SqliteStore::open(&src_path).expect("src");
            // Pad the source well past one page so the copy must grow the
            // destination. The ops form one chain (each parents the last)
            // so every Lamport rule holds.
            let mut parents: Vec<OpHash> = vec![];
            for i in 0..50u8 {
                let payload =
                    Op::seal_payload(&vk, &VAULT, &ITEM, OpKind::Update, &[i; 4096]).expect("seal");
                let op = Op::new(
                    VAULT,
                    [100u8.wrapping_add(i); 16],
                    parents.clone(),
                    (i as u64) + 1,
                    DEVICE,
                    at("2026-11-05T10:05:00Z"),
                    OpKind::Update,
                    Some(ITEM),
                    payload,
                    crate::crypto::keys::vault_key_id(&vk, &VAULT),
                )
                .expect("op")
                .sign(&device)
                .expect("sign");
                parents = vec![op.hash().expect("hash")];
                src.put_op(&op).expect("put");
            }
            let src_pages: i64 = src
                .connection()
                .query_row("PRAGMA page_count", [], |r| r.get(0))
                .expect("pages");

            let mut dst = SqliteStore::open(&dst_path).expect("dst");
            dst.put_op(&demo_op(&device, &vk)).expect("put dst");
            let dst_pages_before: i64 = dst
                .connection()
                .query_row("PRAGMA page_count", [], |r| r.get(0))
                .expect("pages");
            let ops_before = dst.count_ops(&VAULT).expect("count");
            // Simulate the full disk on the writing connection.
            dst.connection()
                .execute_batch(&format!("PRAGMA max_page_count = {dst_pages_before}"))
                .expect("limit");

            let err = src
                .backup_into(dst.connection_mut(), || {})
                .expect_err("the copy must fail when the destination cannot grow");
            assert_eq!(err, CoreError::StorageFull);

            // The destination is untouched: same pages, same ops.
            assert_eq!(
                dst.connection()
                    .query_row("PRAGMA page_count", [], |r| r.get::<_, i64>(0))
                    .expect("pages"),
                dst_pages_before
            );
            assert_eq!(dst.count_ops(&VAULT).expect("count"), ops_before);

            // Freeing space (raising the limit) lets the retry succeed.
            dst.connection()
                .execute_batch(&format!("PRAGMA max_page_count = {src_pages}"))
                .expect("raise");
            src.backup_into(dst.connection_mut(), || {})
                .expect("retry succeeds");
            assert!(dst.count_ops(&VAULT).expect("count") > ops_before);
        }
        let _ = std::fs::remove_file(&src_path);
        let _ = std::fs::remove_file(&dst_path);
    }

    /// S3 (B1): the compare-and-swap guard — a commit whose op parents are
    /// not in the store (a writer that read history a restore has since
    /// replaced) is refused with UnknownParent and writes nothing. A batch
    /// may be hash-ordered: a child committed before its parent still passes
    /// when both are in the batch.
    #[test]
    fn commit_refuses_an_op_whose_parents_are_missing() {
        let path = temp_path("cas-guard");
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        let make = |op_id: u8, parents: Vec<OpHash>, lamport: u64, body: &[u8]| {
            let payload = Op::seal_payload(&vk, &VAULT, &ITEM, OpKind::Update, body).expect("seal");
            Op::new(
                VAULT,
                [op_id; 16],
                parents,
                lamport,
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
        {
            let mut store = SqliteStore::open(&path).expect("open");
            let first = demo_op(&device, &vk);
            store.put_op(&first).expect("put first");

            // (a) An op built on history that is not in the store.
            let stale = make(7, vec![[0xEE; 32]], 2, b"stale");
            let stale_hash = stale.hash().expect("hash");
            let head = VaultHead::create(
                &device,
                VAULT,
                DEVICE,
                vec![stale_hash],
                2,
                2,
                at("2026-11-05T10:07:00Z"),
            )
            .expect("head");
            let err = store
                .commit_sync_point(&VAULT, &[stale], Some(&head), None, &[])
                .expect_err("stale parents must be refused");
            assert_eq!(err, CoreError::UnknownParent);
            // Nothing was written: no new op, no head.
            assert_eq!(store.count_ops(&VAULT).expect("count"), 1);
            assert!(store.get_head(&VAULT).expect("head").is_none());

            // (b) A hash-ordered batch (child before parent) still passes
            // when both ops are in the batch.
            let parent = make(5, vec![], 1, b"parent");
            let parent_hash = parent.hash().expect("hash");
            let child = make(6, vec![parent_hash], 2, b"child");
            store
                .commit_sync_point(&VAULT, &[child, parent], None, None, &[])
                .expect("hash-ordered batch commits");
            assert_eq!(store.count_ops(&VAULT).expect("count"), 3);
        }
        let _ = std::fs::remove_file(&path);
    }

    /// B1 (2026-12-30c): the guard lives INSIDE the store, so no caller can
    /// write an op based on replaced history — put_op itself refuses an op
    /// whose parents are missing, in the same transaction as the insert.
    #[test]
    fn put_op_refuses_an_op_whose_parents_are_missing() {
        let path = temp_path("put-op-guard");
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        let make = |op_id: u8, parents: Vec<OpHash>, lamport: u64| {
            let payload = Op::seal_payload(&vk, &VAULT, &ITEM, OpKind::Update, b"x").expect("seal");
            Op::new(
                VAULT,
                [op_id; 16],
                parents,
                lamport,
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
        let mut store = SqliteStore::open(&path).expect("open");
        let first = demo_op(&device, &vk);
        store.put_op(&first).expect("put first");

        // An op whose parent exists nowhere: refused, nothing written.
        let stale = make(7, vec![[0xEE; 32]], 2);
        let err = store.put_op(&stale).expect_err("stale op must be refused");
        assert_eq!(err, CoreError::UnknownParent);
        assert_eq!(store.count_ops(&VAULT).expect("count"), 1);

        // An op whose parent IS present: accepted.
        let first_hash = first.hash().expect("hash");
        let child = make(8, vec![first_hash], 2);
        store.put_op(&child).expect("child with present parent");
        assert_eq!(store.count_ops(&VAULT).expect("count"), 2);

        // Re-storing the same op is still a no-op (trait contract), even
        // though its parent has since been removed from the store.
        store
            .connection()
            .execute(
                "DELETE FROM ops WHERE hash = ?1",
                params![first_hash.to_vec()],
            )
            .expect("delete parent");
        store.put_op(&child).expect("idempotent re-store");
        assert_eq!(store.count_ops(&VAULT).expect("count"), 1);
        let _ = std::fs::remove_file(&path);
    }

    /// B1: put_head itself refuses a head that names ops missing from the
    /// vault — a head written from replaced history writes nothing.
    #[test]
    fn put_head_refuses_a_head_naming_missing_ops() {
        let path = temp_path("put-head-guard");
        let device = SigningKeyPair::from_seed([2u8; 32]);
        let vk = VaultKey::from_bytes([3u8; 32]);
        let mut store = SqliteStore::open(&path).expect("open");
        let first = demo_op(&device, &vk);
        store.put_op(&first).expect("put first");
        let first_hash = first.hash().expect("hash");

        // A head naming an op that exists: accepted.
        let good = VaultHead::create(
            &device,
            VAULT,
            DEVICE,
            vec![first_hash],
            1,
            1,
            at("2026-11-05T10:07:00Z"),
        )
        .expect("head");
        store.put_head(&good).expect("good head");

        // A head naming an op that is NOT in the store: refused, and the
        // previous head is untouched.
        let stale = VaultHead::create(
            &device,
            VAULT,
            DEVICE,
            vec![[0xEE; 32]],
            2,
            2,
            at("2026-11-05T10:08:00Z"),
        )
        .expect("head");
        let err = store
            .put_head(&stale)
            .expect_err("stale head must be refused");
        assert_eq!(err, CoreError::UnknownParent);
        let stored = store.get_head(&VAULT).expect("get").expect("head");
        assert_eq!(stored.hash().expect("hash"), good.hash().expect("hash"));

        // commit_sync_point refuses a stale head too, writing nothing.
        let child_payload =
            Op::seal_payload(&vk, &VAULT, &ITEM, OpKind::Update, b"y").expect("seal");
        let child = Op::new(
            VAULT,
            [9u8; 16],
            vec![first_hash],
            2,
            DEVICE,
            at("2026-11-05T10:06:00Z"),
            OpKind::Update,
            Some(ITEM),
            child_payload,
            crate::crypto::keys::vault_key_id(&vk, &VAULT),
        )
        .expect("op")
        .sign(&device)
        .expect("sign");
        let stale_head = VaultHead::create(
            &device,
            VAULT,
            DEVICE,
            vec![[0xEE; 32]],
            3,
            3,
            at("2026-11-05T10:09:00Z"),
        )
        .expect("head");
        let err = store
            .commit_sync_point(&VAULT, &[child], Some(&stale_head), None, &[])
            .expect_err("stale head must be refused");
        assert_eq!(err, CoreError::UnknownParent);
        assert_eq!(store.count_ops(&VAULT).expect("count"), 1, "no op written");
        let _ = std::fs::remove_file(&path);
    }
}
