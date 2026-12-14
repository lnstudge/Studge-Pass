//! The relay's storage layer: rusqlite (bundled SQLite), SPEC §7.9.
//!
//! Every column holds public metadata or ciphertext. Ops are stored **exactly
//! as received** and never updated; the only destructive path is deleting a
//! whole account, which cascades.
//!
//! A `vault_id` is owned by exactly one account (SPEC §7.4, R-0601). Every op
//! query is scoped to `(account_id, vault_id)` and the `vaults` table carries a
//! global unique index on `vault_id`, so two accounts can never share a stream.
//!
//! All rusqlite calls are synchronous and dispatched via
//! `tokio::task::spawn_blocking` so the async runtime is never blocked.

use crate::error::ApiError;
use rusqlite::{Connection, OptionalExtension};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// A stored account.
#[derive(Debug, Clone)]
pub struct AccountRow {
    /// The raw account record (JSON bytes, as received).
    pub record: Vec<u8>,
    /// Its `If-Match` version.
    pub record_version: i64,
    /// The OPAQUE password file.
    pub password_file: Vec<u8>,
    /// Tombstone time, when the account is being deleted.
    pub deleted_at: Option<String>,
}

/// A device row.
#[derive(Debug, Clone)]
pub struct DeviceRow {
    /// The device id.
    pub device_id: Vec<u8>,
    /// Its Ed25519 public key.
    pub public_key: Vec<u8>,
    /// Its certificate bytes.
    pub certificate: Vec<u8>,
    /// When it was certified.
    pub created_at: String,
    /// When it was revoked.
    pub revoked_at: Option<String>,
}

/// A vault row.
#[derive(Debug, Clone)]
pub struct VaultRow {
    /// The signed head bytes, if any.
    pub head: Option<Vec<u8>>,
    /// Its hash, the compare-and-swap token.
    pub head_hash: Option<Vec<u8>>,
    /// Number of stored ops.
    pub op_count: i64,
    /// Highest Lamport clock seen.
    pub lamport_max: i64,
    /// Bytes of op bodies.
    pub storage_bytes: i64,
}

/// One stored op.
#[derive(Debug, Clone, Default)]
pub struct OpRow {
    /// The op hash.
    pub op_hash: Vec<u8>,
    /// The op id.
    pub op_id: Vec<u8>,
    /// The Lamport clock.
    pub lamport: i64,
    /// The raw op bytes.
    pub body: Vec<u8>,
    /// The size of `body`.
    pub size: i64,
    /// The device that signed the op.
    pub device_id: Vec<u8>,
    /// The op kind, as its wire name.
    pub kind: String,
    /// The item the op touches, when its kind names one.
    pub item_id: Option<Vec<u8>>,
}

/// The database handle — cheaply `Clone`able.
#[derive(Debug, Clone)]
pub struct RelayStore {
    conn: Arc<Mutex<Connection>>,
}

// ──────────────────────────────────────────────────── migration SQL ──────────

/// Each entry is one migration. Applied in order once, tracked via
/// `schema_version`. The index in the slice is the migration number (0-based).
const MIGRATIONS: &[&str] = &[
    // 0001 — initial schema
    "-- Studge Pass relay schema (SPEC §7.9).
-- Every byte stored here is public metadata or ciphertext (§3.2).

CREATE TABLE IF NOT EXISTS accounts (
    account_id    BLOB PRIMARY KEY,
    record        BLOB NOT NULL,
    record_version INTEGER NOT NULL,
    password_file BLOB NOT NULL,
    created_at    TEXT NOT NULL,
    deleted_at    TEXT
);

CREATE TABLE IF NOT EXISTS devices (
    account_id  BLOB NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    device_id   BLOB NOT NULL,
    public_key  BLOB NOT NULL,
    certificate BLOB NOT NULL,
    created_at  TEXT NOT NULL,
    revoked_at  TEXT,
    PRIMARY KEY (account_id, device_id)
);

CREATE TABLE IF NOT EXISTS vaults (
    account_id    BLOB NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    vault_id      BLOB NOT NULL,
    head          BLOB,
    head_hash     BLOB,
    op_count      INTEGER NOT NULL DEFAULT 0,
    lamport_max   INTEGER NOT NULL DEFAULT 0,
    storage_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (account_id, vault_id)
);

CREATE TABLE IF NOT EXISTS ops (
    op_hash    BLOB PRIMARY KEY,
    vault_id   BLOB NOT NULL,
    op_id      BLOB NOT NULL,
    lamport    INTEGER NOT NULL,
    kind       TEXT NOT NULL,
    item_id    BLOB,
    device_id  BLOB NOT NULL,
    created_at TEXT NOT NULL,
    body       BLOB NOT NULL,
    size       INTEGER NOT NULL,
    UNIQUE (vault_id, op_id)
);

CREATE INDEX IF NOT EXISTS ops_vault_order ON ops (vault_id, lamport, op_hash);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash BLOB PRIMARY KEY,
    account_id BLOB NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    device_id  BLOB NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS sessions_device ON sessions (account_id, device_id);

CREATE TABLE IF NOT EXISTS audit (
    counter_key  TEXT PRIMARY KEY,
    count        INTEGER NOT NULL,
    window_start TEXT NOT NULL
);",
    // 0002 — login states
    "CREATE TABLE IF NOT EXISTS login_states (
    account_id BLOB NOT NULL,
    device_id  BLOB NOT NULL,
    state      BLOB NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (account_id, device_id)
);",
    // 0003 — vault ids are globally owned and ops carry their account (R-0601).
    //
    // Before this migration `ops` was keyed by `vault_id` alone, so an account
    // could push one op to another account's vault id and from then on read —
    // and inject into — that whole op stream. The table is rebuilt with
    // `account_id` in the primary key and in the unique constraint, and with a
    // foreign key to `vaults` that cascades: deleting an account now really
    // deletes its op ciphertext (R-0607). `vaults.vault_id` becomes globally
    // unique, so ownership cannot be split again.
    "CREATE TABLE ops_v3 (
    account_id BLOB NOT NULL,
    vault_id   BLOB NOT NULL,
    op_hash    BLOB NOT NULL,
    op_id      BLOB NOT NULL,
    lamport    INTEGER NOT NULL,
    kind       TEXT NOT NULL,
    item_id    BLOB,
    device_id  BLOB NOT NULL,
    created_at TEXT NOT NULL,
    body       BLOB NOT NULL,
    size       INTEGER NOT NULL,
    PRIMARY KEY (account_id, op_hash),
    UNIQUE (account_id, vault_id, op_id),
    FOREIGN KEY (account_id, vault_id) REFERENCES vaults (account_id, vault_id)
        ON DELETE CASCADE
);

INSERT INTO ops_v3 (account_id, vault_id, op_hash, op_id, lamport, kind, item_id,
                    device_id, created_at, body, size)
SELECT v.account_id, o.vault_id, o.op_hash, o.op_id, o.lamport, o.kind, o.item_id,
       o.device_id, o.created_at, o.body, o.size
FROM ops o
JOIN vaults v ON v.vault_id = o.vault_id;

DROP TABLE ops;
ALTER TABLE ops_v3 RENAME TO ops;

CREATE INDEX IF NOT EXISTS ops_account_vault_order
    ON ops (account_id, vault_id, lamport, op_hash);

CREATE UNIQUE INDEX IF NOT EXISTS vaults_vault_id_global ON vaults (vault_id);",
    // 0004 — Phase 11: vault member access table, key-transparency log, invites
    // (D-1104, D-1105, D-1107). Same text as migrations/0004_sharing_kt_invites.sql.
    r#"-- vault_members is ACCESS CONTROL ONLY (D-1104, R-0601): it decides
-- which accounts may push/pull ops for a vault, never membership truth.
CREATE TABLE vault_members (
    account_id        BLOB NOT NULL,
    vault_id          BLOB NOT NULL,
    member_account_id BLOB NOT NULL,
    role              TEXT NOT NULL CHECK (role IN ('editor', 'viewer')),
    added_at          TEXT NOT NULL,
    PRIMARY KEY (account_id, vault_id, member_account_id),
    FOREIGN KEY (account_id, vault_id) REFERENCES vaults (account_id, vault_id)
        ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS vault_members_by_member
    ON vault_members (member_account_id, vault_id);

-- kt_log / kt_sth are append-only at the SQL level (D-1105): the triggers
-- abort any UPDATE or DELETE; there is also no code path for them.
CREATE TABLE kt_log (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id BLOB NOT NULL,
    entry      BLOB NOT NULL,
    sig        BLOB NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TRIGGER kt_log_no_update BEFORE UPDATE ON kt_log
BEGIN SELECT RAISE(ABORT, 'kt_log is append-only'); END;
CREATE TRIGGER kt_log_no_delete BEFORE DELETE ON kt_log
BEGIN SELECT RAISE(ABORT, 'kt_log is append-only'); END;

CREATE TABLE kt_sth (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    tree_size  INTEGER NOT NULL,
    sth        BLOB NOT NULL,
    sig        BLOB NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TRIGGER kt_sth_no_update BEFORE UPDATE ON kt_sth
BEGIN SELECT RAISE(ABORT, 'kt_sth is append-only'); END;
CREATE TRIGGER kt_sth_no_delete BEFORE DELETE ON kt_sth
BEGIN SELECT RAISE(ABORT, 'kt_sth is append-only'); END;

-- invites store the signed invite and acceptance records ONLY (D-1107):
-- the one-time code is never sent here and nothing derived from it is kept.
CREATE TABLE invites (
    invite_id        BLOB PRIMARY KEY,
    owner_account_id BLOB NOT NULL,
    invite           BLOB NOT NULL,
    invite_sig       BLOB NOT NULL,
    expires_at       TEXT NOT NULL,
    consumed         INTEGER NOT NULL DEFAULT 0,
    created_at       TEXT NOT NULL
);
CREATE TABLE invite_acceptances (
    invite_id  BLOB NOT NULL REFERENCES invites (invite_id),
    attempt    INTEGER NOT NULL,
    acceptance BLOB NOT NULL,
    account_id BLOB NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (invite_id, attempt)
);"#,
    // 0005 — Phase 12: recovery and emergency access (SPEC §10). Same text as
    // migrations/0005_recovery_emergency.sql.
    r##"-- The owner-signed recovery policy (SPEC §10.6). One row per account; the
-- epoch column makes rollback visible at the SQL level.
CREATE TABLE recovery_policy (
    account_id BLOB PRIMARY KEY,
    policy     BLOB NOT NULL,   -- canonical CBOR of the policy (no sig)
    sig        BLOB NOT NULL,   -- 64-byte Ed25519 by the owner identity key
    epoch      INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

-- The k_rec envelope: the AK sealed under HKDF(S, "studge/v1/recovery-ak").
CREATE TABLE recovery_envelope (
    account_id BLOB PRIMARY KEY,
    envelope   BLOB NOT NULL,
    epoch      INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

-- One sealed share per guardian (SPEC §10.2). Deleted on guardian change.
CREATE TABLE recovery_shares (
    account_id         BLOB NOT NULL,
    share_index        INTEGER NOT NULL CHECK (share_index BETWEEN 1 AND 3),
    guardian_account_id BLOB NOT NULL,
    sealed             BLOB NOT NULL,
    epoch              INTEGER NOT NULL,
    PRIMARY KEY (account_id, share_index),
    FOREIGN KEY (account_id) REFERENCES accounts (account_id) ON DELETE CASCADE
);

-- Recovery requests. Creation is unauthenticated by necessity (the new device
-- has no session), so the route rate-limits hard and answers identically for
-- unknown accounts (R-1209). At most one active request per account.
CREATE TABLE recovery_requests (
    request_id       BLOB PRIMARY KEY,
    account_id       BLOB NOT NULL,
    request          BLOB NOT NULL,  -- canonical CBOR of the request
    recovery_epoch   INTEGER NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('open','approved','completed','cancelled','expired')),
    window_seconds   INTEGER NOT NULL,
    window_started_at TEXT,           -- set when the 2nd approval lands
    created_at       TEXT NOT NULL,
    expires_at       TEXT NOT NULL,
    completed_at     TEXT,
    cancelled_at     TEXT,
    FOREIGN KEY (account_id) REFERENCES accounts (account_id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX recovery_one_active_per_account
    ON recovery_requests (account_id) WHERE status IN ('open','approved');

-- Guardian approvals: one per guardian per request; the sealed share is
-- re-sealed to the request public key (SPEC §10.8). Released to the requester
-- only after the cancellation window ends.
CREATE TABLE recovery_approvals (
    request_id          BLOB NOT NULL REFERENCES recovery_requests (request_id),
    guardian_account_id BLOB NOT NULL,
    share_index         INTEGER NOT NULL,
    approval            BLOB NOT NULL,  -- canonical CBOR of the approval
    created_at          TEXT NOT NULL,
    PRIMARY KEY (request_id, guardian_account_id)
);

-- Signed cancellations (SPEC §10.3); the relay honours them.
CREATE TABLE recovery_cancellations (
    request_id   BLOB PRIMARY KEY REFERENCES recovery_requests (request_id),
    cancellation BLOB NOT NULL,
    created_at   TEXT NOT NULL
);

-- Emergency grants (SPEC §10.4): vault-scoped pre-wrapped VKs, owner-signed.
CREATE TABLE emergency_grants (
    grant_id     BLOB PRIMARY KEY,
    account_id   BLOB NOT NULL,
    contact_id   BLOB NOT NULL,
    vault_id     BLOB NOT NULL,
    grant        BLOB NOT NULL,   -- full signed grant CBOR (sealed VK inside)
    wait_seconds INTEGER NOT NULL,
    created_at   TEXT NOT NULL,
    FOREIGN KEY (account_id) REFERENCES accounts (account_id) ON DELETE CASCADE
);
CREATE INDEX emergency_grants_by_contact ON emergency_grants (contact_id);

-- Emergency access requests: the contact asks; the owner may reject before
-- release_at; afterwards the relay releases the grant's sealed key and grants
-- read-only vault access (the emergency_vault_access table, like
-- vault_members but a separate table so the role CHECK in 0004 is untouched).
CREATE TABLE emergency_requests (
    request_id BLOB PRIMARY KEY,
    grant_id   BLOB NOT NULL REFERENCES emergency_grants (grant_id),
    contact_id BLOB NOT NULL,
    status     TEXT NOT NULL CHECK (status IN ('open','rejected','released')),
    release_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    decided_at TEXT
);
CREATE UNIQUE INDEX emergency_one_open_per_grant
    ON emergency_requests (grant_id) WHERE status = 'open';

-- Read-only access granted to a contact after an emergency release. Access
-- control only; clients still verify everything they read (D-1104 pattern).
CREATE TABLE emergency_vault_access (
    account_id        BLOB NOT NULL,  -- the vault owner's account
    vault_id          BLOB NOT NULL,
    contact_account_id BLOB NOT NULL,
    granted_at        TEXT NOT NULL,
    PRIMARY KEY (account_id, vault_id, contact_account_id),
    FOREIGN KEY (account_id, vault_id) REFERENCES vaults (account_id, vault_id)
        ON DELETE CASCADE
);"##,
];

/// Why opening or upgrading the database failed.
#[derive(Debug)]
enum MigrateError {
    /// SQLite refused a statement.
    Db(rusqlite::Error),
    /// A migration refused to run on this data. Refusing beats guessing.
    Refused(&'static str),
}

impl std::fmt::Display for MigrateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Db(error) => write!(f, "{error}"),
            Self::Refused(reason) => f.write_str(reason),
        }
    }
}

impl From<rusqlite::Error> for MigrateError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Db(error)
    }
}

/// Opens a connection, sets pragmas and applies pending migrations.
fn open_connection(path: Option<&Path>) -> Result<Connection, MigrateError> {
    let conn = match path {
        Some(p) => Connection::open(p)?,
        None => Connection::open_in_memory()?,
    };
    // WAL journal mode: readers don't block writers, writers don't block readers.
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )?;
    run_migrations(&conn)?;
    Ok(conn)
}

/// Applies any migration whose number is higher than the current schema version.
fn run_migrations(conn: &Connection) -> Result<(), MigrateError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_version (
             version INTEGER NOT NULL
         );",
    )?;
    let current: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);

    for (i, sql) in MIGRATIONS.iter().enumerate() {
        let version = i as i64 + 1;
        if version > current {
            // 0003 rebuilds `ops` and makes `vault_id` globally unique; it must
            // not run on a database where one vault id already has two owners.
            if version == 3 {
                check_global_vault_ownership(conn)?;
            }
            // The migration and its version row commit together, so an
            // interrupted upgrade leaves the previous version intact instead
            // of a half-rebuilt table.
            let batch = format!(
                "BEGIN;\n{sql}\nINSERT INTO schema_version (version) VALUES ({version});\nCOMMIT;"
            );
            if let Err(error) = conn.execute_batch(&batch) {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(MigrateError::Db(error));
            }
        }
    }
    Ok(())
}

/// Refuses to upgrade a database where one `vault_id` already has two owners.
///
/// That state is either a 2^-128 collision or R-0601 having been exercised.
/// Picking an owner would silently hand one account's ops to another, so the
/// relay refuses to start and leaves the database untouched.
fn check_global_vault_ownership(conn: &Connection) -> Result<(), MigrateError> {
    let duplicates: i64 = conn.query_row(
        "SELECT COUNT(*) FROM (
             SELECT vault_id FROM vaults GROUP BY vault_id HAVING COUNT(*) > 1
         )",
        [],
        |row| row.get(0),
    )?;
    if duplicates == 0 {
        Ok(())
    } else {
        Err(MigrateError::Refused(
            "migration 0003 refused: a vault id is owned by more than one account (R-0601)",
        ))
    }
}

/// Converts a database error into the relay's generic `ApiError::Unavailable`.
fn db_err(e: rusqlite::Error) -> ApiError {
    tracing::error!(error = %e, "database error");
    ApiError::Unavailable
}

/// Converts an open/migrate failure into the generic error, logging the reason.
fn open_err(e: MigrateError) -> ApiError {
    tracing::error!(error = %e, "database could not be opened");
    ApiError::Unavailable
}

impl RelayStore {
    /// Opens (or creates) the database at `path`, applies pragmas and migrations.
    pub async fn open(path: &Path) -> Result<Self, ApiError> {
        let path = path.to_path_buf();
        let conn = tokio::task::spawn_blocking(move || open_connection(Some(&path)))
            .await
            .map_err(|_| ApiError::Unavailable)?
            .map_err(open_err)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// An in-memory database for tests.
    pub async fn open_in_memory() -> Result<Self, ApiError> {
        let conn = tokio::task::spawn_blocking(|| open_connection(None))
            .await
            .map_err(|_| ApiError::Unavailable)?
            .map_err(open_err)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Acquires the lock and runs `f` on the connection inside `spawn_blocking`.
    async fn with_conn<F, T>(&self, f: F) -> Result<T, ApiError>
    where
        F: FnOnce(&Connection) -> Result<T, rusqlite::Error> + Send + 'static,
        T: Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let guard = conn
                .lock()
                .map_err(|_| rusqlite::Error::ExecuteReturnedResults)?;
            f(&guard)
        })
        .await
        .map_err(|_| ApiError::Unavailable)?
        .map_err(db_err)
    }

    // ------------------------------------------------------------- accounts

    /// Creates an account; `false` when the id already exists.
    pub async fn create_account(
        &self,
        account_id: &[u8],
        record: &[u8],
        password_file: &[u8],
        created_at: &str,
    ) -> Result<bool, ApiError> {
        let account_id = account_id.to_vec();
        let record = record.to_vec();
        let password_file = password_file.to_vec();
        let created_at = created_at.to_string();
        self.with_conn(move |conn| {
            let n = conn.execute(
                "INSERT OR IGNORE INTO accounts
                     (account_id, record, record_version, password_file, created_at)
                 VALUES (?1, ?2, 1, ?3, ?4)",
                rusqlite::params![account_id, record, password_file, created_at],
            )?;
            Ok(n == 1)
        })
        .await
    }

    /// Reads an account, including tombstoned ones.
    pub async fn account(&self, account_id: &[u8]) -> Result<Option<AccountRow>, ApiError> {
        let account_id = account_id.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT record, record_version, password_file, deleted_at
                 FROM accounts WHERE account_id = ?1",
            )?;
            let mut rows = stmt.query([&account_id as &dyn rusqlite::ToSql])?;
            if let Some(row) = rows.next()? {
                Ok(Some(AccountRow {
                    record: row.get(0)?,
                    record_version: row.get(1)?,
                    password_file: row.get(2)?,
                    deleted_at: row.get(3)?,
                }))
            } else {
                Ok(None)
            }
        })
        .await
    }

    /// Replaces the account record when `expected_version` still holds.
    pub async fn replace_account_record(
        &self,
        account_id: &[u8],
        record: &[u8],
        expected_version: i64,
    ) -> Result<bool, ApiError> {
        let account_id = account_id.to_vec();
        let record = record.to_vec();
        self.with_conn(move |conn| {
            let n = conn.execute(
                "UPDATE accounts SET record = ?1, record_version = record_version + 1
                 WHERE account_id = ?2 AND record_version = ?3 AND deleted_at IS NULL",
                rusqlite::params![record, account_id, expected_version],
            )?;
            Ok(n == 1)
        })
        .await
    }

    /// Tombstones an account and drops every session at once.
    pub async fn tombstone_account(&self, account_id: &[u8], at: &str) -> Result<(), ApiError> {
        let account_id = account_id.to_vec();
        let at = at.to_string();
        self.with_conn(move |conn| {
            let tx = conn.unchecked_transaction()?;
            tx.execute(
                "UPDATE accounts SET deleted_at = ?1
                 WHERE account_id = ?2 AND deleted_at IS NULL",
                rusqlite::params![at, account_id],
            )?;
            tx.execute(
                "DELETE FROM sessions WHERE account_id = ?1",
                [&account_id as &dyn rusqlite::ToSql],
            )?;
            tx.commit()
        })
        .await
    }

    /// Deletes tombstoned accounts whose tombstone is older than `before`.
    pub async fn purge_tombstones_before(&self, before: &str) -> Result<u64, ApiError> {
        let before = before.to_string();
        self.with_conn(move |conn| {
            let n = conn.execute(
                "DELETE FROM accounts WHERE deleted_at IS NOT NULL AND deleted_at < ?1",
                [&before],
            )?;
            Ok(n as u64)
        })
        .await
    }

    // -------------------------------------------------------------- devices

    /// Adds a certified device (idempotent for the same bytes).
    pub async fn add_device(
        &self,
        account_id: &[u8],
        device_id: &[u8],
        public_key: &[u8],
        certificate: &[u8],
        created_at: &str,
    ) -> Result<bool, ApiError> {
        let account_id = account_id.to_vec();
        let device_id = device_id.to_vec();
        let public_key = public_key.to_vec();
        let certificate = certificate.to_vec();
        let created_at = created_at.to_string();
        self.with_conn(move |conn| {
            let n = conn.execute(
                "INSERT OR IGNORE INTO devices
                     (account_id, device_id, public_key, certificate, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![account_id, device_id, public_key, certificate, created_at],
            )?;
            Ok(n == 1)
        })
        .await
    }

    /// Number of devices enrolled for an account (revoked or not).
    pub async fn device_count(&self, account_id: &[u8]) -> Result<i64, ApiError> {
        let account_id = account_id.to_vec();
        self.with_conn(move |conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM devices WHERE account_id = ?1",
                [&account_id as &dyn rusqlite::ToSql],
                |row| row.get::<_, i64>(0),
            )
        })
        .await
    }

    /// Alias for [`device_count`].
    pub async fn count_devices(&self, account_id: &[u8]) -> Result<i64, ApiError> {
        self.device_count(account_id).await
    }

    /// Marks a device revoked and deletes its sessions in one transaction.
    pub async fn revoke_device(
        &self,
        account_id: &[u8],
        device_id: &[u8],
        revoked_at: &str,
    ) -> Result<bool, ApiError> {
        let account_id = account_id.to_vec();
        let device_id = device_id.to_vec();
        let revoked_at = revoked_at.to_string();
        self.with_conn(move |conn| {
            let tx = conn.unchecked_transaction()?;
            let n = tx.execute(
                "UPDATE devices SET revoked_at = ?1
                 WHERE account_id = ?2 AND device_id = ?3 AND revoked_at IS NULL",
                rusqlite::params![revoked_at, account_id, device_id],
            )?;
            tx.execute(
                "DELETE FROM sessions WHERE account_id = ?1 AND device_id = ?2",
                rusqlite::params![account_id, device_id],
            )?;
            tx.commit()?;
            Ok(n == 1)
        })
        .await
    }

    /// Reads one device.
    pub async fn device(
        &self,
        account_id: &[u8],
        device_id: &[u8],
    ) -> Result<Option<DeviceRow>, ApiError> {
        let account_id = account_id.to_vec();
        let device_id = device_id.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT device_id, public_key, certificate, created_at, revoked_at
                 FROM devices WHERE account_id = ?1 AND device_id = ?2",
            )?;
            let mut rows = stmt.query(rusqlite::params![account_id, device_id])?;
            if let Some(row) = rows.next()? {
                Ok(Some(DeviceRow {
                    device_id: row.get(0)?,
                    public_key: row.get(1)?,
                    certificate: row.get(2)?,
                    created_at: row.get(3)?,
                    revoked_at: row.get(4)?,
                }))
            } else {
                Ok(None)
            }
        })
        .await
    }

    // -------------------------------------------------------------- sessions

    /// Stores a session, replacing the previous one for the same device.
    pub async fn create_session(
        &self,
        token_hash: &[u8],
        account_id: &[u8],
        device_id: &[u8],
        created_at: &str,
        expires_at: &str,
    ) -> Result<(), ApiError> {
        let token_hash = token_hash.to_vec();
        let account_id = account_id.to_vec();
        let device_id = device_id.to_vec();
        let created_at = created_at.to_string();
        let expires_at = expires_at.to_string();
        self.with_conn(move |conn| {
            let tx = conn.unchecked_transaction()?;
            tx.execute(
                "DELETE FROM sessions WHERE account_id = ?1 AND device_id = ?2",
                rusqlite::params![account_id, device_id],
            )?;
            tx.execute(
                "INSERT INTO sessions (token_hash, account_id, device_id, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![token_hash, account_id, device_id, created_at, expires_at],
            )?;
            tx.commit()
        })
        .await
    }

    /// Reads a session by token hash.
    pub async fn session(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<(Vec<u8>, Vec<u8>, String)>, ApiError> {
        let token_hash = token_hash.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT account_id, device_id, expires_at
                 FROM sessions WHERE token_hash = ?1",
            )?;
            let mut rows = stmt.query([&token_hash as &dyn rusqlite::ToSql])?;
            if let Some(row) = rows.next()? {
                Ok(Some((row.get(0)?, row.get(1)?, row.get(2)?)))
            } else {
                Ok(None)
            }
        })
        .await
    }

    /// Deletes one session by token hash.
    pub async fn delete_session(&self, token_hash: &[u8]) -> Result<(), ApiError> {
        let token_hash = token_hash.to_vec();
        self.with_conn(move |conn| {
            conn.execute(
                "DELETE FROM sessions WHERE token_hash = ?1",
                [&token_hash as &dyn rusqlite::ToSql],
            )?;
            Ok(())
        })
        .await
    }

    /// Deletes expired sessions (the sweeper in `main`).
    pub async fn delete_expired_sessions(&self, now: &str) -> Result<u64, ApiError> {
        let now = now.to_string();
        self.with_conn(move |conn| {
            let n = conn.execute("DELETE FROM sessions WHERE expires_at <= ?1", [&now])?;
            Ok(n as u64)
        })
        .await
    }

    // ----------------------------------------------------------------- vaults

    /// The account that owns `vault_id`, if the vault exists at all.
    ///
    /// Vault ids are globally owned (SPEC §7.4, R-0601): the caller uses this
    /// to tell "new vault" from "someone else's vault" before creating rows.
    pub async fn vault_owner(&self, vault_id: &[u8]) -> Result<Option<Vec<u8>>, ApiError> {
        let vault_id = vault_id.to_vec();
        self.with_conn(move |conn| {
            let mut stmt =
                conn.prepare_cached("SELECT account_id FROM vaults WHERE vault_id = ?1")?;
            let mut rows = stmt.query([&vault_id as &dyn rusqlite::ToSql])?;
            match rows.next()? {
                Some(row) => Ok(Some(row.get(0)?)),
                None => Ok(None),
            }
        })
        .await
    }

    /// Claims `vault_id` for `account_id`, creating the row on the first push.
    ///
    /// Returns `false` when the id already belongs to a different account. The
    /// check and the insert are one database call, so a racing push from
    /// another account cannot slip between them, and nothing is written on the
    /// `false` path. The caller answers the same `404` it uses for a missing
    /// vault (SPEC §7.8).
    pub async fn claim_vault(&self, account_id: &[u8], vault_id: &[u8]) -> Result<bool, ApiError> {
        let account_id = account_id.to_vec();
        let vault_id = vault_id.to_vec();
        self.with_conn(move |conn| {
            // `vaults.vault_id` is globally unique (migration 0003), so the
            // insert is a no-op when anyone owns the id.
            conn.execute(
                "INSERT OR IGNORE INTO vaults (account_id, vault_id) VALUES (?1, ?2)",
                rusqlite::params![account_id, vault_id],
            )?;
            let owner: Vec<u8> = conn.query_row(
                "SELECT account_id FROM vaults WHERE vault_id = ?1",
                [&vault_id as &dyn rusqlite::ToSql],
                |row| row.get(0),
            )?;
            Ok(owner == account_id)
        })
        .await
    }

    /// Reads a vault that belongs to `account_id`.
    pub async fn vault(
        &self,
        account_id: &[u8],
        vault_id: &[u8],
    ) -> Result<Option<VaultRow>, ApiError> {
        let account_id = account_id.to_vec();
        let vault_id = vault_id.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT head, head_hash, op_count, lamport_max, storage_bytes
                 FROM vaults WHERE account_id = ?1 AND vault_id = ?2",
            )?;
            let mut rows = stmt.query(rusqlite::params![account_id, vault_id])?;
            if let Some(row) = rows.next()? {
                Ok(Some(VaultRow {
                    head: row.get(0)?,
                    head_hash: row.get(1)?,
                    op_count: row.get(2)?,
                    lamport_max: row.get(3)?,
                    storage_bytes: row.get(4)?,
                }))
            } else {
                Ok(None)
            }
        })
        .await
    }

    /// Total vault bytes for an account (the quota counter).
    pub async fn account_storage_bytes(&self, account_id: &[u8]) -> Result<i64, ApiError> {
        let account_id = account_id.to_vec();
        self.with_conn(move |conn| {
            conn.query_row(
                "SELECT COALESCE(SUM(storage_bytes), 0) FROM vaults WHERE account_id = ?1",
                [&account_id as &dyn rusqlite::ToSql],
                |row| row.get::<_, i64>(0),
            )
        })
        .await
    }

    /// Number of vaults an account has.
    pub async fn vault_count(&self, account_id: &[u8]) -> Result<i64, ApiError> {
        let account_id = account_id.to_vec();
        self.with_conn(move |conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM vaults WHERE account_id = ?1",
                [&account_id as &dyn rusqlite::ToSql],
                |row| row.get::<_, i64>(0),
            )
        })
        .await
    }

    /// Inserts ops for one vault. Returns the number actually stored.
    ///
    /// `INSERT OR IGNORE` gives idempotency: the same bytes for the same
    /// `(account_id, vault_id, op_id)` are accepted silently; the caller checks
    /// for a *different* hash under an existing `op_id` before calling this.
    pub async fn insert_ops(
        &self,
        account_id: &[u8],
        vault_id: &[u8],
        ops: &[OpRow],
        kind_max_lamport: i64,
        now: &str,
    ) -> Result<usize, ApiError> {
        let account_id = account_id.to_vec();
        let vault_id = vault_id.to_vec();
        let ops = ops.to_vec();
        let now = now.to_string();
        self.with_conn(move |conn| {
            let tx = conn.unchecked_transaction()?;
            let mut inserted = 0usize;
            let mut bytes = 0i64;
            for op in &ops {
                let n = tx.execute(
                    "INSERT OR IGNORE INTO ops
                         (account_id, vault_id, op_hash, op_id, lamport, kind, item_id,
                          device_id, created_at, body, size)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    rusqlite::params![
                        account_id,
                        vault_id,
                        op.op_hash,
                        op.op_id,
                        op.lamport,
                        op.kind,
                        op.item_id,
                        op.device_id,
                        now,
                        op.body,
                        op.size
                    ],
                )?;
                if n == 1 {
                    inserted += 1;
                    bytes += op.size;
                }
            }
            tx.execute(
                "UPDATE vaults
                 SET op_count     = op_count + ?1,
                     lamport_max  = MAX(lamport_max, ?2),
                     storage_bytes = storage_bytes + ?3
                 WHERE account_id = ?4 AND vault_id = ?5",
                rusqlite::params![
                    inserted as i64,
                    kind_max_lamport,
                    bytes,
                    account_id,
                    vault_id
                ],
            )?;
            tx.commit()?;
            Ok(inserted)
        })
        .await
    }

    /// The stored op hash for an `(account_id, vault_id, op_id)`, if any.
    pub async fn op_hash_for_id(
        &self,
        account_id: &[u8],
        vault_id: &[u8],
        op_id: &[u8],
    ) -> Result<Option<Vec<u8>>, ApiError> {
        let account_id = account_id.to_vec();
        let vault_id = vault_id.to_vec();
        let op_id = op_id.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT op_hash FROM ops
                 WHERE account_id = ?1 AND vault_id = ?2 AND op_id = ?3",
            )?;
            let mut rows = stmt.query(rusqlite::params![account_id, vault_id, op_id])?;
            if let Some(row) = rows.next()? {
                Ok(Some(row.get(0)?))
            } else {
                Ok(None)
            }
        })
        .await
    }

    /// Ops of an account's vault after a cursor, in `(lamport, op_hash)` order.
    pub async fn ops_after(
        &self,
        account_id: &[u8],
        vault_id: &[u8],
        cursor: Option<(i64, Vec<u8>)>,
        limit: i64,
    ) -> Result<Vec<OpRow>, ApiError> {
        let account_id = account_id.to_vec();
        let vault_id = vault_id.to_vec();
        self.with_conn(move |conn| {
            let rows: Vec<OpRow> = match cursor {
                None => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT op_hash, op_id, lamport, body, size, device_id, kind, item_id
                         FROM ops WHERE account_id = ?1 AND vault_id = ?2
                         ORDER BY lamport, op_hash LIMIT ?3",
                    )?;
                    let mut rows = stmt.query(rusqlite::params![account_id, vault_id, limit])?;
                    let mut out = Vec::new();
                    while let Some(row) = rows.next()? {
                        out.push(OpRow {
                            op_hash: row.get(0)?,
                            op_id: row.get(1)?,
                            lamport: row.get(2)?,
                            body: row.get(3)?,
                            size: row.get(4)?,
                            device_id: row.get(5)?,
                            kind: row.get(6)?,
                            item_id: row.get(7)?,
                        });
                    }
                    out
                }
                Some((lamport, hash)) => {
                    let mut stmt = conn.prepare_cached(
                        "SELECT op_hash, op_id, lamport, body, size, device_id, kind, item_id
                         FROM ops WHERE account_id = ?1 AND vault_id = ?2
                           AND (lamport > ?3 OR (lamport = ?3 AND op_hash > ?4))
                         ORDER BY lamport, op_hash LIMIT ?5",
                    )?;
                    let mut rows = stmt.query(rusqlite::params![
                        account_id, vault_id, lamport, hash, limit
                    ])?;
                    let mut out = Vec::new();
                    while let Some(row) = rows.next()? {
                        out.push(OpRow {
                            op_hash: row.get(0)?,
                            op_id: row.get(1)?,
                            lamport: row.get(2)?,
                            body: row.get(3)?,
                            size: row.get(4)?,
                            device_id: row.get(5)?,
                            kind: row.get(6)?,
                            item_id: row.get(7)?,
                        });
                    }
                    out
                }
            };
            Ok(rows)
        })
        .await
    }

    /// The `(lamport, op_hash)` of one op, for cursor resolution.
    pub async fn op_position(
        &self,
        account_id: &[u8],
        vault_id: &[u8],
        op_hash: &[u8],
    ) -> Result<Option<(i64, Vec<u8>)>, ApiError> {
        let account_id = account_id.to_vec();
        let vault_id = vault_id.to_vec();
        let op_hash = op_hash.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT lamport, op_hash FROM ops
                 WHERE account_id = ?1 AND vault_id = ?2 AND op_hash = ?3",
            )?;
            let mut rows = stmt.query(rusqlite::params![account_id, vault_id, op_hash])?;
            if let Some(row) = rows.next()? {
                Ok(Some((row.get(0)?, row.get(1)?)))
            } else {
                Ok(None)
            }
        })
        .await
    }

    /// Compare-and-swap the head: `expected` is the hash being replaced, or
    /// `None` for the first head (`If-Match: *`).
    pub async fn compare_and_swap_head(
        &self,
        account_id: &[u8],
        vault_id: &[u8],
        expected: Option<&[u8]>,
        head: &[u8],
        head_hash: &[u8],
    ) -> Result<bool, ApiError> {
        let account_id = account_id.to_vec();
        let vault_id = vault_id.to_vec();
        let head = head.to_vec();
        let head_hash = head_hash.to_vec();
        let expected = expected.map(|e| e.to_vec());
        self.with_conn(move |conn| {
            let n = match expected {
                None => conn.execute(
                    "UPDATE vaults SET head = ?1, head_hash = ?2
                     WHERE account_id = ?3 AND vault_id = ?4 AND head_hash IS NULL",
                    rusqlite::params![head, head_hash, account_id, vault_id],
                )?,
                Some(exp) => conn.execute(
                    "UPDATE vaults SET head = ?1, head_hash = ?2
                     WHERE account_id = ?3 AND vault_id = ?4 AND head_hash = ?5",
                    rusqlite::params![head, head_hash, account_id, vault_id, exp],
                )?,
            };
            Ok(n == 1)
        })
        .await
    }

    // ---------------------------------------------------------------- login states

    /// Stores the relay's ServerLogin state between the two login messages.
    pub async fn put_login_state(
        &self,
        account_id: &[u8],
        device_id: &[u8],
        state_bytes: &[u8],
        created_at: &str,
    ) -> Result<(), ApiError> {
        let account_id = account_id.to_vec();
        let device_id = device_id.to_vec();
        let state_bytes = state_bytes.to_vec();
        let created_at = created_at.to_string();
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT OR REPLACE INTO login_states
                     (account_id, device_id, state, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![account_id, device_id, state_bytes, created_at],
            )?;
            Ok(())
        })
        .await
    }

    /// Takes (reads and deletes) the login state for one login exchange. A
    /// state can be used exactly once: a replayed finalization finds nothing.
    ///
    /// A state older than `not_before` (RFC 3339, the TTL cutoff) is expired:
    /// it is deleted and reported as absent, so a half-finished login cannot
    /// be finished days later even if the sweeper has not run yet.
    pub async fn take_login_state(
        &self,
        account_id: &[u8],
        device_id: &[u8],
        not_before: &str,
    ) -> Result<Option<Vec<u8>>, ApiError> {
        let account_id = account_id.to_vec();
        let device_id = device_id.to_vec();
        let not_before = not_before.to_string();
        self.with_conn(move |conn| {
            // Read first, then delete (rusqlite doesn't support RETURNING on DELETE).
            let row: Option<(Vec<u8>, String)> = {
                let mut stmt = conn.prepare_cached(
                    "SELECT state, created_at FROM login_states
                     WHERE account_id = ?1 AND device_id = ?2",
                )?;
                let mut rows = stmt.query(rusqlite::params![account_id, device_id])?;
                rows.next()?
                    .map(|row| -> Result<(Vec<u8>, String), rusqlite::Error> {
                        Ok((row.get(0)?, row.get(1)?))
                    })
                    .transpose()?
            };
            let state = match &row {
                // Expired half-finished attempts are removed, never honoured.
                Some((_, created_at)) if created_at.as_str() <= not_before.as_str() => None,
                Some((state, _)) => Some(state.clone()),
                None => None,
            };
            if row.is_some() {
                conn.execute(
                    "DELETE FROM login_states WHERE account_id = ?1 AND device_id = ?2",
                    rusqlite::params![account_id, device_id],
                )?;
            }
            Ok(state)
        })
        .await
    }

    /// Deletes half-finished login states created at or before `before`
    /// (the sweeper in `main` calls this with now − TTL).
    pub async fn purge_login_states_before(&self, before: &str) -> Result<u64, ApiError> {
        let before = before.to_string();
        self.with_conn(move |conn| {
            let n = conn.execute("DELETE FROM login_states WHERE created_at <= ?1", [&before])?;
            Ok(n as u64)
        })
        .await
    }

    // ---------------------------------------------------------------- counters

    /// Increments a fixed-window counter and returns its new value.
    pub async fn bump_counter(
        &self,
        counter_key: &str,
        window_start: &str,
        limit: i64,
    ) -> Result<i64, ApiError> {
        let counter_key = counter_key.to_string();
        let window_start = window_start.to_string();
        let _ = limit;
        self.with_conn(move |conn| {
            let tx = conn.unchecked_transaction()?;
            tx.execute(
                "INSERT INTO audit (counter_key, count, window_start) VALUES (?1, 1, ?2)
                 ON CONFLICT(counter_key) DO UPDATE SET count = count + 1",
                rusqlite::params![counter_key, window_start],
            )?;
            let count: i64 = tx.query_row(
                "SELECT count FROM audit WHERE counter_key = ?1",
                [&counter_key],
                |row| row.get(0),
            )?;
            tx.commit()?;
            Ok(count)
        })
        .await
    }

    // --------------------------------------------------------------- audit housekeeping

    /// Deletes audit buckets whose `window_start` is strictly before `before`.
    ///
    /// Old buckets are never useful again (their window has closed) and the
    /// audit table must not grow without bound, so callers sweep periodically.
    pub async fn purge_expired_counters(&self, before: &str) -> Result<u64, ApiError> {
        let before = before.to_string();
        self.with_conn(move |conn| {
            let n = conn.execute("DELETE FROM audit WHERE window_start < ?1", [&before])?;
            Ok(n as u64)
        })
        .await
    }

    /// Alias for [`purge_expired_counters`].
    pub async fn delete_expired_counters(&self, before: &str) -> Result<u64, ApiError> {
        self.purge_expired_counters(before).await
    }

    /// Alias for [`purge_expired_counters`].
    pub async fn expire_counters(&self, before: &str) -> Result<u64, ApiError> {
        self.purge_expired_counters(before).await
    }

    /// Alias for [`purge_expired_counters`].
    pub async fn purge_audit_before(&self, before: &str) -> Result<u64, ApiError> {
        self.purge_expired_counters(before).await
    }

    /// Caps the audit table at `cap` rows — but only by deleting buckets whose
    /// window has already closed (`window_start < cutoff`).
    ///
    /// A bucket still inside its window is an *active* limit: deleting it would
    /// reset that user's count, which is exactly what a flooder wants. So when
    /// the table is over the cap and nothing has expired, the cap deletes
    /// nothing and the table is allowed to exceed `cap` until windows close
    /// (R-0603). Growth is bounded separately by [`cap_identity_counters`].
    pub async fn cap_audit_table(&self, cap: i64, cutoff: &str) -> Result<u64, ApiError> {
        let cutoff = cutoff.to_string();
        self.with_conn(move |conn| {
            let count: i64 = conn.query_row("SELECT COUNT(*) FROM audit", [], |row| row.get(0))?;
            if count <= cap {
                return Ok(0);
            }
            let excess = count - cap;
            let n = conn.execute(
                "DELETE FROM audit WHERE counter_key IN (
                     SELECT counter_key FROM audit
                     WHERE window_start < ?2
                     ORDER BY window_start ASC, counter_key ASC LIMIT ?1
                 )",
                rusqlite::params![excess, cutoff],
            )? as i64;
            if n < excess {
                tracing::warn!(
                    kept = excess - n,
                    "audit table over cap but remaining rows are active limits; keeping them"
                );
            }
            Ok(n as u64)
        })
        .await
    }

    /// Caps the number of buckets one identity holds under `key_prefix`
    /// (`"<operation>:<identity_hash>:"`) at `max`.
    ///
    /// The prefix is matched as an exact range on the primary key
    /// (`counter_key >= prefix AND counter_key < upper`, where `upper` is the
    /// prefix with its last byte incremented), so SQLite serves it from the
    /// index instead of scanning — and so `login:eve2:…` / `login:evf:…` can
    /// never match a `login:eve:` prefix (R-0603).
    ///
    /// Expired buckets (`window_start < cutoff`) go first; if the identity is
    /// still over `max`, its own oldest buckets are dropped. Only this
    /// identity's rows are ever touched, so one client can never reset another
    /// user's limits.
    pub async fn cap_identity_counters(
        &self,
        key_prefix: &str,
        max: i64,
        cutoff: &str,
    ) -> Result<u64, ApiError> {
        let key_prefix = key_prefix.to_string();
        // Exclusive upper bound for the prefix range: same bytes with the
        // last one incremented (':' -> ';'). Prefixes are ASCII, so this is
        // always valid UTF-8 and sorts strictly after every key with the prefix.
        let mut upper_bytes = key_prefix.clone().into_bytes();
        if let Some(last) = upper_bytes.last_mut() {
            *last += 1;
        }
        // Prefixes are built internally from an operation name and a hex
        // hash, so this is always ASCII; on the impossible fallback the range
        // matches nothing and no rows are ever dropped.
        let upper = String::from_utf8(upper_bytes).unwrap_or_else(|_| key_prefix.clone());
        let cutoff = cutoff.to_string();
        self.with_conn(move |conn| {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM audit
                 WHERE counter_key >= ?1 AND counter_key < ?2",
                rusqlite::params![key_prefix, upper],
                |row| row.get(0),
            )?;
            if count <= max {
                return Ok(0);
            }
            let excess = count - max;
            // Expired buckets first.
            let mut n = conn.execute(
                "DELETE FROM audit WHERE counter_key IN (
                     SELECT counter_key FROM audit
                     WHERE counter_key >= ?2 AND counter_key < ?3 AND window_start < ?4
                     ORDER BY window_start ASC, counter_key ASC LIMIT ?1
                 )",
                rusqlite::params![excess, key_prefix, upper, cutoff],
            )? as i64;
            if n < excess {
                // Still over the per-identity cap: drop this identity's own
                // oldest active buckets. Other identities are untouched.
                n += conn.execute(
                    "DELETE FROM audit WHERE counter_key IN (
                         SELECT counter_key FROM audit
                         WHERE counter_key >= ?2 AND counter_key < ?3
                         ORDER BY window_start ASC, counter_key ASC LIMIT ?1
                     )",
                    rusqlite::params![excess - n, key_prefix, upper],
                )? as i64;
            }
            Ok(n as u64)
        })
        .await
    }

    /// Number of rows in the `audit` table. Test helper: integration tests use
    /// it to prove a flood cannot grow the table.
    pub async fn audit_row_count(&self) -> Result<i64, ApiError> {
        self.with_conn(|conn| conn.query_row("SELECT COUNT(*) FROM audit", [], |row| row.get(0)))
            .await
    }

    // ------------------------------------------------- Phase 11: sharing/KT

    /// Whether `account_id` may touch `vault_id`: the owner, or a row in
    /// `vault_members` (access control only, D-1104). Unknown vaults answer
    /// `false` so callers can keep the same 404 as "not found".
    pub async fn vault_access(&self, account_id: &[u8], vault_id: &[u8]) -> Result<bool, ApiError> {
        let account_id = account_id.to_vec();
        let vault_id = vault_id.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare("SELECT account_id FROM vaults WHERE vault_id = ?1")?;
            let mut rows = stmt.query([&vault_id as &dyn rusqlite::ToSql])?;
            let owner: Option<Vec<u8>> = match rows.next()? {
                Some(row) => Some(row.get(0)?),
                None => None,
            };
            match owner {
                None => Ok(false),
                Some(owner) if owner == account_id => Ok(true),
                Some(owner) => {
                    let n: i64 = conn.query_row(
                        "SELECT COUNT(*) FROM vault_members
                         WHERE account_id = ?1 AND vault_id = ?2 AND member_account_id = ?3",
                        rusqlite::params![owner.clone(), vault_id.clone(), account_id.clone()],
                        |row| row.get(0),
                    )?;
                    if n > 0 {
                        return Ok(true);
                    }
                    // Emergency read-only access (Phase 12, SPEC §10.4): granted
                    // only by the release path in 0005.
                    let m: i64 = conn.query_row(
                        "SELECT COUNT(*) FROM emergency_vault_access
                         WHERE account_id = ?1 AND vault_id = ?2 AND contact_account_id = ?3",
                        rusqlite::params![owner, vault_id, account_id],
                        |row| row.get(0),
                    )?;
                    Ok(m > 0)
                }
            }
        })
        .await
    }

    /// Replaces the member list of `vault_id` from an owner-signed list
    /// (D-1104). Called only after the route verified the owner signature.
    pub async fn set_vault_members(
        &self,
        owner: &[u8],
        vault_id: &[u8],
        members: &[(Vec<u8>, String)],
        now: &str,
    ) -> Result<(), ApiError> {
        let owner = owner.to_vec();
        let vault_id = vault_id.to_vec();
        let members = members.to_vec();
        let now = now.to_string();
        self.with_conn(move |conn| {
            conn.execute("BEGIN IMMEDIATE", [])?;
            let result = (|| {
                conn.execute(
                    "DELETE FROM vault_members WHERE account_id = ?1 AND vault_id = ?2",
                    rusqlite::params![&owner, &vault_id],
                )?;
                for (member, role) in &members {
                    conn.execute(
                        "INSERT INTO vault_members (account_id, vault_id, member_account_id, role, added_at)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        rusqlite::params![&owner, &vault_id, member, role, &now],
                    )?;
                }
                Ok(())
            })();
            if result.is_ok() {
                conn.execute("COMMIT", [])?;
            } else {
                let _ = conn.execute("ROLLBACK", []);
            }
            result
        })
        .await
    }

    /// Appends a KT entry (already signature-verified by the route against the
    /// account record's identity key) and returns the new tree size. The
    /// kt_log table is append-only (trigger-enforced, D-1105).
    pub async fn append_kt_entry(
        &self,
        account_id: &[u8],
        entry: &[u8],
        sig: &[u8],
        now: &str,
    ) -> Result<i64, ApiError> {
        let account_id = account_id.to_vec();
        let entry = entry.to_vec();
        let sig = sig.to_vec();
        let now = now.to_string();
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO kt_log (account_id, entry, sig, created_at) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![account_id, entry, sig, now],
            )?;
            let size: i64 = conn.query_row("SELECT COUNT(*) FROM kt_log", [], |row| row.get(0))?;
            Ok(size)
        })
        .await
    }

    /// All KT leaves in order (entry CBOR bytes), for proof computation.
    pub async fn kt_leaves(&self) -> Result<Vec<Vec<u8>>, ApiError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT entry FROM kt_log ORDER BY seq")?;
            let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    /// The latest entry (entry, sig, seq) for an account, if any.
    pub async fn kt_latest_for_account(
        &self,
        account_id: &[u8],
    ) -> Result<Option<(Vec<u8>, Vec<u8>, i64)>, ApiError> {
        let account_id = account_id.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT entry, sig, seq FROM kt_log WHERE account_id = ?1 ORDER BY seq DESC LIMIT 1",
            )?;
            let mut rows = stmt.query([&account_id as &dyn rusqlite::ToSql])?;
            match rows.next()? {
                Some(row) => Ok(Some((row.get(0)?, row.get(1)?, row.get(2)?))),
                None => Ok(None),
            }
        })
        .await
    }

    /// Appends a signed tree head; returns its seq.
    pub async fn append_kt_sth(
        &self,
        tree_size: i64,
        sth: &[u8],
        sig: &[u8],
        now: &str,
    ) -> Result<i64, ApiError> {
        let sth = sth.to_vec();
        let sig = sig.to_vec();
        let now = now.to_string();
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO kt_sth (tree_size, sth, sig, created_at) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![tree_size, sth, sig, now],
            )?;
            Ok(conn.last_insert_rowid())
        })
        .await
    }

    /// The latest STH row (seq, tree_size, sth, sig).
    pub async fn kt_latest_sth(&self) -> Result<Option<(i64, i64, Vec<u8>, Vec<u8>)>, ApiError> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare("SELECT seq, tree_size, sth, sig FROM kt_sth ORDER BY seq DESC LIMIT 1")?;
            let mut rows = stmt.query([])?;
            match rows.next()? {
                Some(row) => Ok(Some((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))),
                None => Ok(None),
            }
        })
        .await
    }

    /// Stores a newly registered invite (owner-signed, from the link).
    pub async fn insert_invite(
        &self,
        invite_id: &[u8],
        owner_account_id: &[u8],
        invite: &[u8],
        invite_sig: &[u8],
        expires_at: &str,
        now: &str,
    ) -> Result<(), ApiError> {
        let invite_id = invite_id.to_vec();
        let owner_account_id = owner_account_id.to_vec();
        let invite = invite.to_vec();
        let invite_sig = invite_sig.to_vec();
        let expires_at = expires_at.to_string();
        let now = now.to_string();
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT OR IGNORE INTO invites (invite_id, owner_account_id, invite, invite_sig, expires_at, consumed, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
                rusqlite::params![invite_id, owner_account_id, invite, invite_sig, expires_at, now],
            )?;
            Ok(())
        })
        .await
    }

    /// Records one acceptance attempt for an invite (D-1107). Returns
    /// `Ok(attempt)` when stored; `Err(ApiError::Conflict)` when consumed,
    /// `Err(ApiError::TooManyRequests)` past the 5-attempt limit.
    pub async fn add_invite_acceptance(
        &self,
        invite_id: &[u8],
        acceptance: &[u8],
        account_id: &[u8],
        now: &str,
    ) -> Result<Result<u32, ApiError>, ApiError> {
        let invite_id = invite_id.to_vec();
        let acceptance = acceptance.to_vec();
        let account_id = account_id.to_vec();
        let now = now.to_string();
        self.with_conn(move |conn| {
            let consumed: i64 = conn.query_row(
                "SELECT consumed FROM invites WHERE invite_id = ?1",
                [&invite_id as &dyn rusqlite::ToSql],
                |row| row.get(0),
            )?;
            if consumed != 0 {
                return Ok(Err(ApiError::Gone));
            }
            let attempts: i64 = conn.query_row(
                "SELECT COUNT(*) FROM invite_acceptances WHERE invite_id = ?1",
                [&invite_id as &dyn rusqlite::ToSql],
                |row| row.get(0),
            )?;
            if attempts >= 5 {
                return Ok(Err(ApiError::RateLimited));
            }
            let attempt = attempts + 1;
            conn.execute(
                "INSERT INTO invite_acceptances (invite_id, attempt, acceptance, account_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![invite_id, attempt, acceptance, account_id, now],
            )?;
            Ok(Ok(attempt as u32))
        })
        .await
    }

    /// The pending invites of an owner with their acceptances.
    pub async fn pending_invites(
        &self,
        owner_account_id: &[u8],
    ) -> Result<Vec<(Vec<u8>, Vec<u8>, String, Vec<(u32, Vec<u8>, Vec<u8>)>)>, ApiError> {
        let owner_account_id = owner_account_id.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT invite_id, invite, invite_sig, expires_at FROM invites
                 WHERE owner_account_id = ?1 AND consumed = 0 ORDER BY created_at",
            )?;
            let invite_rows =
                stmt.query_map([&owner_account_id as &dyn rusqlite::ToSql], |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                })?;
            let mut out = Vec::new();
            for row in invite_rows {
                let (invite_id, invite, invite_sig, expires_at) = row?;
                let mut astmt = conn.prepare(
                    "SELECT attempt, acceptance, account_id FROM invite_acceptances
                     WHERE invite_id = ?1 ORDER BY attempt",
                )?;
                let accs = astmt.query_map([&invite_id as &dyn rusqlite::ToSql], |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u32,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                    ))
                })?;
                let mut acc_list = Vec::new();
                for a in accs {
                    acc_list.push(a?);
                }
                out.push((invite, invite_sig, expires_at, acc_list));
            }
            Ok(out)
        })
        .await
    }

    /// Marks an invite consumed (single use), by the owner's session only.
    pub async fn consume_invite(
        &self,
        invite_id: &[u8],
        owner_account_id: &[u8],
    ) -> Result<bool, ApiError> {
        let invite_id = invite_id.to_vec();
        let owner_account_id = owner_account_id.to_vec();
        self.with_conn(move |conn| {
            let n = conn.execute(
                "UPDATE invites SET consumed = 1
                 WHERE invite_id = ?1 AND owner_account_id = ?2 AND consumed = 0",
                rusqlite::params![invite_id, owner_account_id],
            )?;
            Ok(n > 0)
        })
        .await
    }
}

// Phase 12 store methods: recovery and emergency access (migration 0005,
// SPEC §10.11). Inserted into `store.rs` before the test module.

/// One row of `recovery_requests`, for route code.
pub struct RecoveryRequestRow {
    /// The request id (16 bytes).
    pub request_id: Vec<u8>,
    /// The request CBOR bytes.
    pub request: Vec<u8>,
    /// The account (16 bytes).
    pub account_id: Vec<u8>,
    /// Policy epoch the request applies to.
    pub recovery_epoch: i64,
    /// `open|approved|completed|cancelled|expired`.
    pub status: String,
    /// Cancellation window length.
    pub window_seconds: i64,
    /// When the window started (2nd approval), if ever.
    pub window_started_at: Option<String>,
    /// Expiry of the request itself.
    pub expires_at: String,
    /// Completion time.
    pub completed_at: Option<String>,
    /// Cancellation time.
    pub cancelled_at: Option<String>,
}

/// One row of `recovery_approvals`.
pub struct RecoveryApprovalRow {
    /// Approving guardian account (16 bytes).
    pub guardian_account_id: Vec<u8>,
    /// Share index 1..=3.
    pub share_index: i64,
    /// Approval CBOR bytes.
    pub approval: Vec<u8>,
}

/// One row of `emergency_grants`.
pub struct EmergencyGrantRow {
    /// Grant id (16 bytes).
    pub grant_id: Vec<u8>,
    /// Owner account.
    pub account_id: Vec<u8>,
    /// Contact account.
    pub contact_id: Vec<u8>,
    /// Vault.
    pub vault_id: Vec<u8>,
    /// Full signed grant CBOR.
    pub grant: Vec<u8>,
    /// Waiting period.
    pub wait_seconds: i64,
}

/// One row of `emergency_requests`.
pub struct EmergencyRequestRow {
    /// Request id.
    pub request_id: Vec<u8>,
    /// Grant id.
    pub grant_id: Vec<u8>,
    /// Contact account.
    pub contact_id: Vec<u8>,
    /// `open|rejected|released`.
    pub status: String,
    /// When the relay may release.
    pub release_at: String,
}

impl RelayStore {
    // ── recovery policy / envelope / shares ────────────────────────────────

    /// Stores the owner-signed policy; refuses a lower-or-equal epoch (R-1203).
    pub async fn put_recovery_policy(
        &self,
        account_id: &[u8],
        policy: &[u8],
        sig: &[u8],
        epoch: i64,
        now: &str,
    ) -> Result<bool, ApiError> {
        let account_id = account_id.to_vec();
        let policy = policy.to_vec();
        let sig = sig.to_vec();
        let now = now.to_string();
        self.with_conn(move |conn| {
            let existing: Option<i64> = conn
                .query_row(
                    "SELECT epoch FROM recovery_policy WHERE account_id = ?1",
                    [&account_id as &dyn rusqlite::ToSql],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(current) = existing {
                if epoch <= current {
                    return Ok(false);
                }
            }
            conn.execute(
                "INSERT OR REPLACE INTO recovery_policy (account_id, policy, sig, epoch, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![account_id, policy, sig, epoch, now],
            )?;
            Ok(true)
        })
        .await
    }

    /// The current policy (policy CBOR, sig, epoch) for an account.
    pub async fn recovery_policy(
        &self,
        account_id: &[u8],
    ) -> Result<Option<(Vec<u8>, Vec<u8>, i64)>, ApiError> {
        let account_id = account_id.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare("SELECT policy, sig, epoch FROM recovery_policy WHERE account_id = ?1")?;
            let mut rows = stmt.query([&account_id as &dyn rusqlite::ToSql])?;
            match rows.next()? {
                Some(row) => Ok(Some((row.get(0)?, row.get(1)?, row.get(2)?))),
                None => Ok(None),
            }
        })
        .await
    }

    /// Stores the `k_rec` envelope at the given epoch.
    pub async fn put_recovery_envelope(
        &self,
        account_id: &[u8],
        envelope: &[u8],
        epoch: i64,
        now: &str,
    ) -> Result<(), ApiError> {
        let account_id = account_id.to_vec();
        let envelope = envelope.to_vec();
        let now = now.to_string();
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT OR REPLACE INTO recovery_envelope (account_id, envelope, epoch, updated_at)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![account_id, envelope, epoch, now],
            )?;
            Ok(())
        })
        .await
    }

    /// The current `k_rec` envelope (bytes, epoch).
    pub async fn recovery_envelope(
        &self,
        account_id: &[u8],
    ) -> Result<Option<(Vec<u8>, i64)>, ApiError> {
        let account_id = account_id.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare("SELECT envelope, epoch FROM recovery_envelope WHERE account_id = ?1")?;
            let mut rows = stmt.query([&account_id as &dyn rusqlite::ToSql])?;
            match rows.next()? {
                Some(row) => Ok(Some((row.get(0)?, row.get(1)?))),
                None => Ok(None),
            }
        })
        .await
    }

    /// Replaces all sealed shares of an account (guardian change deletes the
    /// old ones, SPEC §10.2). `shares` = (share_index, guardian_account_id, sealed).
    pub async fn replace_recovery_shares(
        &self,
        account_id: &[u8],
        epoch: i64,
        shares: &[(i64, Vec<u8>, Vec<u8>)],
        now: &str,
    ) -> Result<(), ApiError> {
        let account_id = account_id.to_vec();
        let shares: Vec<(i64, Vec<u8>, Vec<u8>)> = shares.to_vec();
        let now = now.to_string();
        self.with_conn(move |conn| {

            conn.execute(
                "DELETE FROM recovery_shares WHERE account_id = ?1",
                [&account_id as &dyn rusqlite::ToSql],
            )?;
            for (index, guardian, sealed) in &shares {
                conn.execute(
                    "INSERT INTO recovery_shares (account_id, share_index, guardian_account_id, sealed, epoch)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![account_id.clone(), index, guardian.clone(), sealed.clone(), epoch],
                )?;
            }
            conn.execute(
                "UPDATE recovery_envelope SET epoch = ?1, updated_at = ?2 WHERE account_id = ?3",
                rusqlite::params![epoch, now, account_id],
            )?;

            Ok(())
        })
        .await
    }

    /// The sealed share addressed to `guardian_account_id` (share_index, sealed, epoch).
    pub async fn recovery_share_for_guardian(
        &self,
        account_id: &[u8],
        guardian_account_id: &[u8],
    ) -> Result<Option<(i64, Vec<u8>, i64)>, ApiError> {
        let account_id = account_id.to_vec();
        let guardian = guardian_account_id.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT share_index, sealed, epoch FROM recovery_shares
                 WHERE account_id = ?1 AND guardian_account_id = ?2",
            )?;
            let mut rows = stmt.query(rusqlite::params![&account_id, &guardian])?;
            match rows.next()? {
                Some(row) => Ok(Some((row.get(0)?, row.get(1)?, row.get(2)?))),
                None => Ok(None),
            }
        })
        .await
    }

    // ── recovery requests / approvals / cancellations ──────────────────────

    /// Creates a request. Returns `Ok(false)` when the account already has an
    /// active request (the unique partial index enforces it too).
    #[allow(clippy::too_many_arguments)]
    pub async fn create_recovery_request(
        &self,
        request_id: &[u8],
        account_id: &[u8],
        request: &[u8],
        epoch: i64,
        window_seconds: i64,
        now: &str,
        expires_at: &str,
    ) -> Result<bool, ApiError> {
        let request_id = request_id.to_vec();
        let account_id = account_id.to_vec();
        let request = request.to_vec();
        let now = now.to_string();
        let expires_at = expires_at.to_string();
        self.with_conn(move |conn| {
            let n = conn.execute(
                "INSERT INTO recovery_requests
                   (request_id, account_id, request, recovery_epoch, status, window_seconds, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, 'open', ?5, ?6, ?7)",
                rusqlite::params![request_id, account_id, request, epoch, window_seconds, now, expires_at],
            );
            match n {
                Ok(_) => Ok(true),
                Err(rusqlite::Error::SqliteFailure(code, _))
                    if code.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    Ok(false)
                }
                Err(e) => Err(e),
            }
        })
        .await
    }

    /// A request row by id.
    pub async fn recovery_request(
        &self,
        request_id: &[u8],
    ) -> Result<Option<RecoveryRequestRow>, ApiError> {
        let request_id = request_id.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT request_id, request, account_id, recovery_epoch, status, window_seconds,
                        window_started_at, expires_at, completed_at, cancelled_at
                 FROM recovery_requests WHERE request_id = ?1",
            )?;
            let mut rows = stmt.query([&request_id as &dyn rusqlite::ToSql])?;
            match rows.next()? {
                Some(row) => Ok(Some(RecoveryRequestRow {
                    request_id: row.get(0)?,
                    request: row.get(1)?,
                    account_id: row.get(2)?,
                    recovery_epoch: row.get(3)?,
                    status: row.get(4)?,
                    window_seconds: row.get(5)?,
                    window_started_at: row.get(6)?,
                    expires_at: row.get(7)?,
                    completed_at: row.get(8)?,
                    cancelled_at: row.get(9)?,
                })),
                None => Ok(None),
            }
        })
        .await
    }

    /// The active (open/approved) request of an account, for the pending banner.
    pub async fn recovery_pending_for_account(
        &self,
        account_id: &[u8],
    ) -> Result<Option<RecoveryRequestRow>, ApiError> {
        let account_id = account_id.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT request_id, request, account_id, recovery_epoch, status, window_seconds,
                        window_started_at, expires_at, completed_at, cancelled_at
                 FROM recovery_requests
                 WHERE account_id = ?1 AND status IN ('open','approved')
                 ORDER BY created_at DESC LIMIT 1",
            )?;
            let mut rows = stmt.query([&account_id as &dyn rusqlite::ToSql])?;
            match rows.next()? {
                Some(row) => Ok(Some(RecoveryRequestRow {
                    request_id: row.get(0)?,
                    request: row.get(1)?,
                    account_id: row.get(2)?,
                    recovery_epoch: row.get(3)?,
                    status: row.get(4)?,
                    window_seconds: row.get(5)?,
                    window_started_at: row.get(6)?,
                    expires_at: row.get(7)?,
                    completed_at: row.get(8)?,
                    cancelled_at: row.get(9)?,
                })),
                None => Ok(None),
            }
        })
        .await
    }

    /// Adds an approval. Returns the new approval count; when it reaches 2 the
    /// window starts (status -> approved, window_started_at set).
    pub async fn add_recovery_approval(
        &self,
        request_id: &[u8],
        guardian_account_id: &[u8],
        share_index: i64,
        approval: &[u8],
        now: &str,
    ) -> Result<i64, ApiError> {
        let request_id = request_id.to_vec();
        let guardian = guardian_account_id.to_vec();
        let approval = approval.to_vec();
        let now = now.to_string();
        self.with_conn(move |conn| {

            conn.execute(
                "INSERT INTO recovery_approvals (request_id, guardian_account_id, share_index, approval, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![request_id.clone(), guardian, share_index, approval, now.clone()],
            )?;
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM recovery_approvals WHERE request_id = ?1",
                [&request_id as &dyn rusqlite::ToSql],
                |row| row.get(0),
            )?;
            if count >= 2 {
                conn.execute(
                    "UPDATE recovery_requests SET status = 'approved', window_started_at = ?1
                     WHERE request_id = ?2 AND status = 'open'",
                    rusqlite::params![now, request_id],
                )?;
            }

            Ok(count)
        })
        .await
    }

    /// All approvals of a request.
    pub async fn recovery_approvals(
        &self,
        request_id: &[u8],
    ) -> Result<Vec<RecoveryApprovalRow>, ApiError> {
        let request_id = request_id.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT guardian_account_id, share_index, approval FROM recovery_approvals
                 WHERE request_id = ?1 ORDER BY created_at",
            )?;
            let rows = stmt.query_map([&request_id as &dyn rusqlite::ToSql], |row| {
                Ok(RecoveryApprovalRow {
                    guardian_account_id: row.get(0)?,
                    share_index: row.get(1)?,
                    approval: row.get(2)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    /// Marks a request cancelled (signed cancellation verified by the route).
    pub async fn cancel_recovery_request(
        &self,
        request_id: &[u8],
        cancellation: &[u8],
        now: &str,
    ) -> Result<bool, ApiError> {
        let request_id = request_id.to_vec();
        let cancellation = cancellation.to_vec();
        let now = now.to_string();
        self.with_conn(move |conn| {

            let n = conn.execute(
                "UPDATE recovery_requests SET status = 'cancelled', cancelled_at = ?1
                 WHERE request_id = ?2 AND status IN ('open','approved')",
                rusqlite::params![now.clone(), request_id],
            )?;
            conn.execute(
                "INSERT OR REPLACE INTO recovery_cancellations (request_id, cancellation, created_at)
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![request_id, cancellation, now],
            )?;

            Ok(n == 1)
        })
        .await
    }

    /// Marks a request completed (called from the register/finish gate, R-1210).
    pub async fn complete_recovery_request(
        &self,
        request_id: &[u8],
        now: &str,
    ) -> Result<bool, ApiError> {
        let request_id = request_id.to_vec();
        let now = now.to_string();
        self.with_conn(move |conn| {
            let n = conn.execute(
                "UPDATE recovery_requests SET status = 'completed', completed_at = ?1
                 WHERE request_id = ?2 AND status = 'approved' AND cancelled_at IS NULL",
                rusqlite::params![now, request_id],
            )?;
            Ok(n == 1)
        })
        .await
    }

    /// R-1210 gate: the request must be approved (or already completed) and
    /// uncancelled for this account.
    pub async fn recovery_request_gate(
        &self,
        account_id: &[u8],
        request_id: &[u8],
    ) -> Result<bool, ApiError> {
        let account_id = account_id.to_vec();
        let request_id = request_id.to_vec();
        self.with_conn(move |conn| {
            let n: i64 = conn.query_row(
                "SELECT COUNT(*) FROM recovery_requests
                 WHERE account_id = ?1 AND request_id = ?2
                   AND status IN ('approved','completed') AND cancelled_at IS NULL",
                rusqlite::params![account_id, request_id],
                |row| row.get(0),
            )?;
            Ok(n > 0)
        })
        .await
    }

    /// The sweeper: expire old requests and purge finished/cancelled rows.
    pub async fn purge_expired_recovery_requests(&self, now: &str) -> Result<u64, ApiError> {
        let now = now.to_string();
        self.with_conn(move |conn| {
            let n = conn.execute(
                "UPDATE recovery_requests SET status = 'expired'
                 WHERE status IN ('open','approved') AND expires_at <= ?1",
                [&now as &dyn rusqlite::ToSql],
            )?;
            let p = conn.execute(
                "DELETE FROM recovery_requests
                 WHERE status IN ('completed','cancelled','expired') AND expires_at <= ?1",
                [&now as &dyn rusqlite::ToSql],
            )?;
            Ok(n as u64 + p as u64)
        })
        .await
    }

    /// Deletes every session of an account (recovery re-registration, R-1210).
    pub async fn delete_sessions_for_account(&self, account_id: &[u8]) -> Result<u64, ApiError> {
        let account_id = account_id.to_vec();
        self.with_conn(move |conn| {
            let n = conn.execute(
                "DELETE FROM sessions WHERE account_id = ?1",
                [&account_id as &dyn rusqlite::ToSql],
            )?;
            Ok(n as u64)
        })
        .await
    }

    /// Replaces the OPAQUE password file + account record after a completed
    /// recovery (R-1210). The route has already verified the completion proof.
    pub async fn replace_account_credentials(
        &self,
        account_id: &[u8],
        record: &[u8],
        password_file: &[u8],
    ) -> Result<bool, ApiError> {
        let account_id = account_id.to_vec();
        let record = record.to_vec();
        let password_file = password_file.to_vec();
        self.with_conn(move |conn| {
            let n = conn.execute(
                "UPDATE accounts SET record = ?1, record_version = record_version + 1,
                     password_file = ?2, deleted_at = NULL
                 WHERE account_id = ?3",
                rusqlite::params![record, password_file, account_id],
            )?;
            Ok(n == 1)
        })
        .await
    }

    // ── emergency grants / requests ────────────────────────────────────────

    /// Stores a signed grant.
    #[allow(clippy::too_many_arguments)]
    pub async fn put_emergency_grant(
        &self,
        grant_id: &[u8],
        account_id: &[u8],
        contact_id: &[u8],
        vault_id: &[u8],
        grant: &[u8],
        wait_seconds: i64,
        now: &str,
    ) -> Result<(), ApiError> {
        let grant_id = grant_id.to_vec();
        let account_id = account_id.to_vec();
        let contact_id = contact_id.to_vec();
        let vault_id = vault_id.to_vec();
        let grant = grant.to_vec();
        let now = now.to_string();
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT OR REPLACE INTO emergency_grants
                   (grant_id, account_id, contact_id, vault_id, grant, wait_seconds, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    grant_id,
                    account_id,
                    contact_id,
                    vault_id,
                    grant,
                    wait_seconds,
                    now
                ],
            )?;
            Ok(())
        })
        .await
    }

    /// One grant by id.
    pub async fn emergency_grant(
        &self,
        grant_id: &[u8],
    ) -> Result<Option<EmergencyGrantRow>, ApiError> {
        let grant_id = grant_id.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT grant_id, account_id, contact_id, vault_id, grant, wait_seconds
                 FROM emergency_grants WHERE grant_id = ?1",
            )?;
            let mut rows = stmt.query([&grant_id as &dyn rusqlite::ToSql])?;
            match rows.next()? {
                Some(row) => Ok(Some(EmergencyGrantRow {
                    grant_id: row.get(0)?,
                    account_id: row.get(1)?,
                    contact_id: row.get(2)?,
                    vault_id: row.get(3)?,
                    grant: row.get(4)?,
                    wait_seconds: row.get(5)?,
                })),
                None => Ok(None),
            }
        })
        .await
    }

    /// All grants of an owner account.
    pub async fn emergency_grants_for_owner(
        &self,
        account_id: &[u8],
    ) -> Result<Vec<EmergencyGrantRow>, ApiError> {
        let account_id = account_id.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT grant_id, account_id, contact_id, vault_id, grant, wait_seconds
                 FROM emergency_grants WHERE account_id = ?1 ORDER BY created_at",
            )?;
            let rows = stmt.query_map([&account_id as &dyn rusqlite::ToSql], |row| {
                Ok(EmergencyGrantRow {
                    grant_id: row.get(0)?,
                    account_id: row.get(1)?,
                    contact_id: row.get(2)?,
                    vault_id: row.get(3)?,
                    grant: row.get(4)?,
                    wait_seconds: row.get(5)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    /// Deletes a grant and everything hanging off it (owner revocation).
    pub async fn delete_emergency_grant(&self, grant_id: &[u8]) -> Result<u64, ApiError> {
        let grant_id = grant_id.to_vec();
        self.with_conn(move |conn| {
            // Children first: emergency_requests.grant_id has no ON DELETE
            // CASCADE, so the grant row must be deleted last. Capture the
            // vault id first for the access-row cleanup (vault_id is
            // globally unique since migration 0003).
            let vault_id: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT vault_id FROM emergency_grants WHERE grant_id = ?1",
                    [&grant_id as &dyn rusqlite::ToSql],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(vault_id) = vault_id {
                conn.execute(
                    "DELETE FROM emergency_vault_access WHERE vault_id = ?1",
                    [&vault_id as &dyn rusqlite::ToSql],
                )?;
            }
            conn.execute(
                "DELETE FROM emergency_requests WHERE grant_id = ?1",
                [&grant_id as &dyn rusqlite::ToSql],
            )?;
            let n = conn.execute(
                "DELETE FROM emergency_grants WHERE grant_id = ?1",
                [&grant_id as &dyn rusqlite::ToSql],
            )?;

            Ok(n as u64)
        })
        .await
    }

    /// The contact opens a request for a grant. One open request per grant.
    pub async fn create_emergency_request(
        &self,
        request_id: &[u8],
        grant_id: &[u8],
        contact_id: &[u8],
        release_at: &str,
        now: &str,
    ) -> Result<bool, ApiError> {
        let request_id = request_id.to_vec();
        let grant_id = grant_id.to_vec();
        let contact_id = contact_id.to_vec();
        let release_at = release_at.to_string();
        let now = now.to_string();
        self.with_conn(move |conn| {
            let n = conn.execute(
                "INSERT INTO emergency_requests (request_id, grant_id, contact_id, status, release_at, created_at)
                 VALUES (?1, ?2, ?3, 'open', ?4, ?5)",
                rusqlite::params![request_id, grant_id, contact_id, release_at, now],
            );
            match n {
                Ok(_) => Ok(true),
                Err(rusqlite::Error::SqliteFailure(code, _))
                    if code.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    Ok(false)
                }
                Err(e) => Err(e),
            }
        })
        .await
    }

    /// One emergency request by id.
    pub async fn emergency_request(
        &self,
        request_id: &[u8],
    ) -> Result<Option<EmergencyRequestRow>, ApiError> {
        let request_id = request_id.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT request_id, grant_id, contact_id, status, release_at FROM emergency_requests WHERE request_id = ?1",
            )?;
            let mut rows = stmt.query([&request_id as &dyn rusqlite::ToSql])?;
            match rows.next()? {
                Some(row) => Ok(Some(EmergencyRequestRow {
                    request_id: row.get(0)?,
                    grant_id: row.get(1)?,
                    contact_id: row.get(2)?,
                    status: row.get(3)?,
                    release_at: row.get(4)?,
                })),
                None => Ok(None),
            }
        })
        .await
    }

    /// The owner rejects an open request.
    pub async fn reject_emergency_request(
        &self,
        request_id: &[u8],
        now: &str,
    ) -> Result<bool, ApiError> {
        let request_id = request_id.to_vec();
        let now = now.to_string();
        self.with_conn(move |conn| {
            let n = conn.execute(
                "UPDATE emergency_requests SET status = 'rejected', decided_at = ?1
                 WHERE request_id = ?2 AND status = 'open'",
                rusqlite::params![now, request_id],
            )?;
            Ok(n == 1)
        })
        .await
    }

    /// Releases a request whose waiting period has ended: marks it released and
    /// grants read-only vault access to the contact (R-1206: an honest relay
    /// never releases early — this is the only release path).
    #[allow(clippy::type_complexity)]
    pub async fn release_emergency_request_if_due(
        &self,
        request_id: &[u8],
        now: &str,
    ) -> Result<bool, ApiError> {
        let request_id = request_id.to_vec();
        let now = now.to_string();
        self.with_conn(move |conn| {

            let row: Option<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> = conn
                .query_row(
                    "SELECT r.grant_id, g.account_id, g.vault_id, g.contact_id
                     FROM emergency_requests r JOIN emergency_grants g ON g.grant_id = r.grant_id
                     WHERE r.request_id = ?1 AND r.status = 'open' AND r.release_at <= ?2",
                    rusqlite::params![&request_id, &now],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()?;
            let Some((_grant_id, owner, vault_id, contact)) = row else {
                return Ok(false);
            };
            conn.execute(
                "UPDATE emergency_requests SET status = 'released', decided_at = ?1 WHERE request_id = ?2",
                rusqlite::params![now, request_id],
            )?;
            conn.execute(
                "INSERT OR IGNORE INTO emergency_vault_access (account_id, vault_id, contact_account_id, granted_at)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![owner, vault_id, contact, now],
            )?;

            Ok(true)
        })
        .await
    }

    /// Open emergency requests for grants of an owner account (the owner's inbox).
    pub async fn emergency_pending_for_owner(
        &self,
        account_id: &[u8],
    ) -> Result<Vec<EmergencyRequestRow>, ApiError> {
        let account_id = account_id.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT r.request_id, r.grant_id, r.contact_id, r.status, r.release_at
                 FROM emergency_requests r JOIN emergency_grants g ON g.grant_id = r.grant_id
                 WHERE g.account_id = ?1 AND r.status = 'open' ORDER BY r.created_at",
            )?;
            let rows = stmt.query_map([&account_id as &dyn rusqlite::ToSql], |row| {
                Ok(EmergencyRequestRow {
                    request_id: row.get(0)?,
                    grant_id: row.get(1)?,
                    contact_id: row.get(2)?,
                    status: row.get(3)?,
                    release_at: row.get(4)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: [u8; 16] = [0xA1; 16];
    const VAULT: [u8; 16] = [0x22; 16];

    async fn store() -> RelayStore {
        RelayStore::open_in_memory().await.expect("store")
    }

    #[tokio::test]
    async fn an_account_can_be_created_once() {
        let store = store().await;
        assert!(store
            .create_account(&ACCOUNT, b"record", b"file", "2026-11-06T00:00:00Z")
            .await
            .expect("create"));
        assert!(!store
            .create_account(&ACCOUNT, b"other", b"other", "2026-11-06T00:00:00Z")
            .await
            .expect("duplicate"));
        let row = store
            .account(&ACCOUNT)
            .await
            .expect("get")
            .expect("present");
        assert_eq!(row.record, b"record");
        assert_eq!(row.record_version, 1);
    }

    #[tokio::test]
    async fn the_record_version_drives_compare_and_swap() {
        let store = store().await;
        store
            .create_account(&ACCOUNT, b"r1", b"file", "2026-11-06T00:00:00Z")
            .await
            .expect("create");
        assert!(store
            .replace_account_record(&ACCOUNT, b"r2", 1)
            .await
            .expect("swap"));
        assert!(!store
            .replace_account_record(&ACCOUNT, b"r3", 1)
            .await
            .expect("stale swap"));
        assert_eq!(
            store
                .account(&ACCOUNT)
                .await
                .expect("get")
                .expect("row")
                .record_version,
            2
        );
    }

    #[tokio::test]
    async fn a_tombstoned_account_disappears_after_the_sweep() {
        let store = store().await;
        store
            .create_account(&ACCOUNT, b"r", b"file", "2020-01-01T00:00:00Z")
            .await
            .expect("create");
        store
            .tombstone_account(&ACCOUNT, "2020-01-02T00:00:00Z")
            .await
            .expect("tombstone");
        assert!(store
            .account(&ACCOUNT)
            .await
            .expect("get")
            .expect("still there")
            .deleted_at
            .is_some());
        let purged = store
            .purge_tombstones_before("2020-01-03T00:00:00Z")
            .await
            .expect("purge");
        assert_eq!(purged, 1);
        assert!(store.account(&ACCOUNT).await.expect("get").is_none());
    }

    #[tokio::test]
    async fn ops_are_idempotent_and_paginate() {
        let store = store().await;
        store
            .create_account(&ACCOUNT, b"r", b"file", "2026-11-06T00:00:00Z")
            .await
            .expect("create");
        store.claim_vault(&ACCOUNT, &VAULT).await.expect("vault");
        let ops = vec![
            OpRow {
                op_hash: vec![1u8; 32],
                op_id: vec![1u8; 16],
                lamport: 1,
                body: vec![9u8; 10],
                size: 10,
                ..OpRow::default()
            },
            OpRow {
                op_hash: vec![2u8; 32],
                op_id: vec![2u8; 16],
                lamport: 2,
                body: vec![9u8; 20],
                size: 20,
                ..OpRow::default()
            },
        ];
        assert_eq!(
            store
                .insert_ops(&ACCOUNT, &VAULT, &ops, 2, "2026-11-06T00:00:00Z")
                .await
                .expect("insert"),
            2
        );
        assert_eq!(
            store
                .insert_ops(&ACCOUNT, &VAULT, &ops, 2, "2026-11-06T00:00:00Z")
                .await
                .expect("reinsert"),
            0
        );
        let vault = store
            .vault(&ACCOUNT, &VAULT)
            .await
            .expect("v")
            .expect("row");
        assert_eq!(vault.op_count, 2);
        assert_eq!(vault.storage_bytes, 30);
        assert_eq!(vault.lamport_max, 2);

        let first_page = store
            .ops_after(&ACCOUNT, &VAULT, None, 1)
            .await
            .expect("page");
        assert_eq!(first_page.len(), 1);
        assert_eq!(first_page[0].lamport, 1);
        let next = store
            .ops_after(
                &ACCOUNT,
                &VAULT,
                Some((first_page[0].lamport, first_page[0].op_hash.clone())),
                10,
            )
            .await
            .expect("page 2");
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].lamport, 2);
    }

    #[tokio::test]
    async fn head_compare_and_swap_holds() {
        let store = store().await;
        store
            .create_account(&ACCOUNT, b"r", b"file", "2026-11-06T00:00:00Z")
            .await
            .expect("create");
        store.claim_vault(&ACCOUNT, &VAULT).await.expect("vault");
        assert!(store
            .compare_and_swap_head(&ACCOUNT, &VAULT, None, b"head1", b"h1")
            .await
            .expect("first"));
        assert!(!store
            .compare_and_swap_head(&ACCOUNT, &VAULT, None, b"head2", b"h2")
            .await
            .expect("second first"));
        assert!(store
            .compare_and_swap_head(&ACCOUNT, &VAULT, Some(b"h1"), b"head2", b"h2")
            .await
            .expect("swap"));
        assert!(!store
            .compare_and_swap_head(&ACCOUNT, &VAULT, Some(b"h1"), b"head3", b"h3")
            .await
            .expect("stale swap"));
    }

    #[tokio::test]
    async fn revoking_a_device_drops_its_sessions() {
        let store = store().await;
        store
            .create_account(&ACCOUNT, b"r", b"file", "2026-11-06T00:00:00Z")
            .await
            .expect("create");
        store
            .add_device(&ACCOUNT, &[1u8; 16], b"pk", b"cert", "2026-11-06T00:00:00Z")
            .await
            .expect("device");
        store
            .create_session(
                b"tok",
                &ACCOUNT,
                &[1u8; 16],
                "2026-11-06T00:00:00Z",
                "2099-01-01T00:00:00Z",
            )
            .await
            .expect("session");
        assert!(store.session(b"tok").await.expect("get").is_some());
        store
            .revoke_device(&ACCOUNT, &[1u8; 16], "2026-11-06T01:00:00Z")
            .await
            .expect("revoke");
        assert!(store.session(b"tok").await.expect("get").is_none());
    }

    #[tokio::test]
    async fn a_vault_id_is_claimed_by_one_account_only() {
        const OTHER: [u8; 16] = [0xB2; 16];
        let store = store().await;
        for account in [ACCOUNT, OTHER] {
            store
                .create_account(&account, b"r", b"file", "2026-11-06T00:00:00Z")
                .await
                .expect("create");
        }
        assert!(store
            .claim_vault(&ACCOUNT, &VAULT)
            .await
            .expect("first claim"));
        assert!(store
            .claim_vault(&ACCOUNT, &VAULT)
            .await
            .expect("repeat claim"));
        // The second account gets nothing, and no row is written for it.
        assert!(!store
            .claim_vault(&OTHER, &VAULT)
            .await
            .expect("foreign claim"));
        assert_eq!(
            store.vault_owner(&VAULT).await.expect("owner"),
            Some(ACCOUNT.to_vec())
        );
        assert!(
            store.vault(&OTHER, &VAULT).await.expect("vault").is_none(),
            "a refused claim must not create a vault row"
        );
        assert_eq!(store.vault_count(&OTHER).await.expect("count"), 0);
    }

    #[tokio::test]
    async fn deleting_an_account_deletes_its_ops() {
        let store = store().await;
        store
            .create_account(&ACCOUNT, b"r", b"file", "2020-01-01T00:00:00Z")
            .await
            .expect("create");
        assert!(store.claim_vault(&ACCOUNT, &VAULT).await.expect("vault"));
        let ops = vec![OpRow {
            op_hash: vec![7u8; 32],
            op_id: vec![7u8; 16],
            lamport: 1,
            body: vec![9u8; 10],
            size: 10,
            ..OpRow::default()
        }];
        assert_eq!(
            store
                .insert_ops(&ACCOUNT, &VAULT, &ops, 1, "2020-01-01T00:00:00Z")
                .await
                .expect("insert"),
            1
        );
        store
            .tombstone_account(&ACCOUNT, "2020-01-02T00:00:00Z")
            .await
            .expect("tombstone");
        store
            .purge_tombstones_before("2020-01-03T00:00:00Z")
            .await
            .expect("purge");
        // R-0607: the op ciphertext goes with the account, not just the vault row.
        assert!(
            store
                .ops_after(&ACCOUNT, &VAULT, None, 10)
                .await
                .expect("ops")
                .is_empty(),
            "ops must not outlive the account"
        );
    }

    #[tokio::test]
    async fn counters_increment_per_bucket() {
        let store = store().await;
        for expected in 1..=3 {
            let count = store
                .bump_counter("login:abc:2026110600", "2026-11-06T00:00:00Z", 10)
                .await
                .expect("bump");
            assert_eq!(count, expected);
        }
        let other = store
            .bump_counter("login:abc:2026110601", "2026-11-06T01:00:00Z", 10)
            .await
            .expect("bump");
        assert_eq!(other, 1);
    }

    #[tokio::test]
    async fn expired_audit_buckets_are_purged() {
        let store = store().await;
        store
            .bump_counter("login:abc:2020010100", "2020-01-01T00:00:00Z", 10)
            .await
            .expect("bump old");
        store
            .bump_counter("login:abc:2026110600", "2026-11-06T00:00:00Z", 10)
            .await
            .expect("bump new");
        let purged = store
            .purge_expired_counters("2026-01-01T00:00:00Z")
            .await
            .expect("purge");
        assert_eq!(purged, 1, "only the old bucket is removed");
        // The new bucket survives.
        let count = store
            .bump_counter("login:abc:2026110600", "2026-11-06T00:00:00Z", 10)
            .await
            .expect("bump");
        assert_eq!(count, 2);
    }

    /// R-0603 regression: flooding the audit table must never evict another
    /// user's *active* limit. The cap only deletes buckets whose window has
    /// already closed.
    #[tokio::test]
    async fn the_table_cap_never_evicts_active_limits() {
        let store = store().await;
        let now = "2026-11-27T12:00:00Z";
        let cutoff = "2026-11-26T12:00:00Z"; // windows started before this are closed
                                             // The victim is at its limit inside the current (active) window.
        for _ in 0..5 {
            store
                .bump_counter("login:victim:27", now, 5)
                .await
                .expect("bump victim");
        }
        // A flood of active buckets from other identities, past the cap.
        for i in 0..10_100 {
            let key = format!("login:flood{i}:27");
            store.bump_counter(&key, now, 10).await.expect("bump flood");
        }
        let deleted = store.cap_audit_table(10_000, cutoff).await.expect("cap");
        assert_eq!(
            deleted, 0,
            "no active window may be evicted, even over the cap"
        );
        // The victim's limit still holds.
        let count = store
            .bump_counter("login:victim:27", now, 5)
            .await
            .expect("bump victim");
        assert_eq!(count, 6, "victim count was not reset by the flood");
        // Expired buckets are evicted first when the table is over the cap.
        for i in 0..50 {
            let key = format!("login:old{i}:01");
            store
                .bump_counter(&key, "2026-11-20T00:00:00Z", 10)
                .await
                .expect("bump old");
        }
        let deleted = store.cap_audit_table(10_000, cutoff).await.expect("cap");
        assert_eq!(deleted, 50, "only the expired flood rows are removed");
        let count = store
            .bump_counter("login:victim:27", now, 5)
            .await
            .expect("bump victim");
        assert_eq!(count, 7, "victim count still intact");
    }

    /// R-0603 regression: one identity can hold at most `max` buckets, and the
    /// per-identity cap only ever drops that identity's own rows.
    #[tokio::test]
    async fn per_identity_cap_bounds_one_identity_only() {
        let store = store().await;
        let now = "2026-11-27T12:00:00Z";
        let cutoff = "2026-11-26T12:00:00Z";
        for bucket in 0..12 {
            let key = format!("login:eve:{bucket}");
            store.bump_counter(&key, now, 10).await.expect("bump eve");
        }
        // Another identity's active bucket.
        store
            .bump_counter("login:bob:0", now, 10)
            .await
            .expect("bump bob");
        let deleted = store
            .cap_identity_counters("login:eve:", 8, cutoff)
            .await
            .expect("cap eve");
        assert_eq!(deleted, 4, "eve's oldest active buckets are dropped");
        // A surviving bucket keeps its count (lexically-last keys survive here).
        let eve = store
            .bump_counter("login:eve:9", now, 10)
            .await
            .expect("bump eve");
        assert_eq!(eve, 2, "eve's surviving bucket is untouched");
        let bob = store
            .bump_counter("login:bob:0", now, 10)
            .await
            .expect("bump bob");
        assert_eq!(bob, 2, "bob's bucket was not reset by eve's cap");
    }

    /// The per-identity cap matches its prefix as an exact range: `login:eve:`
    /// must never touch `login:eve2:…` or `login:evf:…` (R-0603).
    #[tokio::test]
    async fn the_per_identity_cap_range_is_exact() {
        let store = store().await;
        let now = "2026-11-27T12:00:00Z";
        let cutoff = "2026-11-26T12:00:00Z";
        for bucket in 0..12 {
            store
                .bump_counter(&format!("login:eve:{bucket}"), now, 10)
                .await
                .expect("bump eve");
        }
        store
            .bump_counter("login:eve2:0", now, 10)
            .await
            .expect("bump eve2");
        store
            .bump_counter("login:evf:0", now, 10)
            .await
            .expect("bump evf");
        let deleted = store
            .cap_identity_counters("login:eve:", 8, cutoff)
            .await
            .expect("cap eve");
        assert_eq!(deleted, 4);
        // Neighbouring prefixes are untouched.
        let eve2 = store
            .bump_counter("login:eve2:0", now, 10)
            .await
            .expect("bump eve2");
        assert_eq!(eve2, 2, "login:eve2: must not match login:eve:");
        let evf = store
            .bump_counter("login:evf:0", now, 10)
            .await
            .expect("bump evf");
        assert_eq!(evf, 2, "login:evf: must not match login:eve:");
    }

    /// R-0609 regression: half-finished login states expire and are purged.
    #[tokio::test]
    async fn expired_login_states_are_rejected_and_purged() {
        let store = store().await;
        store
            .put_login_state(&ACCOUNT, &[1u8; 16], b"state-old", "2026-11-20T00:00:00Z")
            .await
            .expect("put old");
        store
            .put_login_state(&ACCOUNT, &[2u8; 16], b"state-new", "2026-11-27T12:00:00Z")
            .await
            .expect("put new");
        // A finalization after the TTL cutoff finds nothing.
        let taken = store
            .take_login_state(&ACCOUNT, &[1u8; 16], "2026-11-27T11:00:00Z")
            .await
            .expect("take old");
        assert!(taken.is_none(), "an expired half-finished login is refused");
        // The fresh state is still usable.
        let taken = store
            .take_login_state(&ACCOUNT, &[2u8; 16], "2026-11-27T11:00:00Z")
            .await
            .expect("take new");
        assert_eq!(taken.as_deref(), Some(b"state-new".as_slice()));
        // The sweeper's purge removes only the expired rows.
        store
            .put_login_state(&ACCOUNT, &[3u8; 16], b"state-old2", "2026-11-20T00:00:00Z")
            .await
            .expect("put old2");
        let purged = store
            .purge_login_states_before("2026-11-27T11:00:00Z")
            .await
            .expect("purge");
        assert_eq!(purged, 1);
        assert!(store
            .take_login_state(&ACCOUNT, &[3u8; 16], "2026-11-26T00:00:00Z")
            .await
            .expect("take old2")
            .is_none());
    }
}
