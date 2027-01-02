//! S3 verified local backup — desktop backend (work orders 2026-12-30 and
//! 2026-12-30b, part B).
//!
//! A one-time local file, made before the first sync and before any local
//! vault is replaced (sync design §9, D-S5). It is NOT a cloud backup, NOT
//! automatic, and has no screens yet: these are the backend functions the
//! later screen and the sync code will call.
//!
//! Guarantees (B1–B9 of the 2026-12-30b work order):
//! - B1: the backup is a consistent SQLite snapshot taken with SQLite's own
//!   online backup API — never a copy of an open file — written to a temp
//!   file in the same folder, flushed, then renamed. An older backup is
//!   never overwritten. The file carries the vault's own restricted
//!   permissions from its first byte and contains only what the vault
//!   database already stores encrypted. The RESTORE overwrites the live
//!   database's CONTENT through the same backup API while SQLite's own
//!   EXCLUSIVE lock is held (no file is renamed): every writer — this
//!   process or another one such as the CLI — is kept out for the whole
//!   critical window, so a save is either refused with a clear error
//!   ([`ApiError::VaultBusy`]) or lands in the kept copy or the active
//!   vault. A file lock follows the inode, so a rename swap could never
//!   hold a lock over the name `studge.db` (and Windows refuses to rename
//!   an open file at all) — that is why the restore writes content instead.
//! - B2: a backup counts only after the finished file is reopened READ-ONLY
//!   and passes SQLite's integrity check, the schema-version check, opening
//!   with the unlocked vault's keys, signed-history verification, and an
//!   item-count and history-heads comparison with the live vault. The
//!   restore's kept copy of the present vault is made the same way
//!   (snapshot + flush + verify) BEFORE the present vault is touched; if
//!   the present vault is too damaged for verification, the snapshot made
//!   through the locked connection is kept and the result says its content
//!   is NOT verified ([`KeptCopyMethod::SnapshotUnverified`], B3 of
//!   2026-12-30c — the live file is never opened through a second handle
//!   while the lock is held, because on POSIX that close would drop the
//!   process's fcntl locks). Any failure is a clear error — never a
//!   reported success.
//! - B3: restore verifies first with the same checks on a working COPY (the
//!   original backup file is never modified), keeps the present vault as a
//!   second file until the restored content has been verified through the
//!   locked live connection, and refuses a different account or vault and an
//!   unsupported schema. A failure at any point leaves the present vault
//!   usable; a failed overwrite leaves the live database unchanged (SQLite
//!   rolls the destination transaction back), and a failure AFTER the
//!   overwrite rolls the live database back from the kept copy — rollback
//!   errors are never ignored: they return [`ApiError::RollbackFailed`]
//!   naming the kept file. `unlock` never creates a new empty database when
//!   the config already names an account ([`ApiError::VaultFileMissing`]).
//! - B4: a restore keeps the newest known SERVER head (the sync-state
//!   `pinned_head`) separate from the local head, so a server showing an
//!   older history after the restore is still detected as a rollback
//!   (core engine, B5). A restore never makes the client forget what it has
//!   seen from the server.
//! - B5: [`require_verified_backup`] is the one guard the later sync code
//!   must call before the first sync and before any local-vault replacement.
//!   It requires the recorded backup to contain EVERY op now in the live
//!   vault, otherwise [`ApiError::NewBackupNeeded`].
//! - B6: [`RestoreInfo::server_head`] says clearly whether the pinned head
//!   was kept, none existed, or was lost because it was unreadable.
//! - B9: a full disk (simulated in tests with `PRAGMA max_page_count` on the
//!   writing connection) fails the backup or the restore overwrite with
//!   [`ApiError::StorageFull`] and leaves the present vault usable.
//!
//! Secrets policy: nothing here logs, prints or returns secret material;
//! the backup file itself holds only ciphertext (the same tables as the
//! vault DB, D-0306).

use super::*;

/// Secret-free description of a verified backup (safe for the later UI).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupInfo {
    pub file_name: String,
    pub created_at: String,
    pub item_count: usize,
    pub op_count: usize,
    /// B2 (2026-12-30c): ops whose parents are missing from the vault (id
    /// only — op hash hex, never contents). They are preserved in the file
    /// and in the live vault, but are not part of the verified history; the
    /// backup still completes and says so here instead of failing forever.
    #[serde(default)]
    pub orphan_ops: Vec<String>,
}

/// B6: what happened to the newest known server head (the pin) across a
/// restore. An unreadable pin in the present vault must never be silently
/// treated as "none" — the rollback protection is lost and the result says
/// so.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ServerHeadStatus {
    /// A verified pin is in the restored vault (the present vault's, the
    /// backup's, or the newer of both).
    Kept,
    /// Neither the present vault nor the backup had a pinned head.
    NoneExisted,
    /// The present vault HAD a pinned head but it could not be read or
    /// verified. Takes precedence over [`ServerHeadStatus::Kept`]: the user
    /// must know their present pin was unreadable (the kept backup pin may
    /// be older).
    LostUnreadable,
}

/// B2: how the kept copy of the present vault was made.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum KeptCopyMethod {
    /// SQLite snapshot + flush + full verification (integrity, schema,
    /// with-session checks).
    SnapshotVerified,
    /// B3 (2026-12-30c): the snapshot was made through the locked connection
    /// but its content failed verification — the present vault is damaged.
    /// The file is kept as-is and the result says the content is NOT
    /// verified. No second handle on the live file is opened while the lock
    /// is held (on POSIX, closing any handle drops the process's fcntl
    /// locks on that file).
    SnapshotUnverified,
    /// The present vault was too damaged for a verified snapshot: a
    /// byte-for-byte copy was flushed and compared with the source instead.
    /// Its content is NOT verified — the result says so.
    ByteCopy,
}

/// Secret-free result of a restore.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RestoreInfo {
    pub restored_from: String,
    /// The present vault was kept as this second file (never auto-deleted).
    pub kept_present_vault_as: String,
    /// How the kept copy was made (B2).
    pub kept_copy_method: KeptCopyMethod,
    pub item_count: usize,
    /// What happened to the newest known server head (B6).
    pub server_head: ServerHeadStatus,
    /// B2: ops in the restored content whose parents are missing (id only).
    #[serde(default)]
    pub orphan_ops: Vec<String>,
}

/// B4 (2026-12-30c): secret-free result of a restore that needed no
/// openable vault (backup file + master password + Secret Key).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RestoreWithoutVaultInfo {
    pub restored_from: String,
    /// Byte copy of the pre-existing vault file, when one existed (B4: kept
    /// first and named in the result; never auto-deleted).
    pub kept_present_vault_as: Option<String>,
    pub item_count: usize,
    /// B2: orphan op ids in the restored content (hash hex only).
    #[serde(default)]
    pub orphan_ops: Vec<String>,
    /// B4: the present vault could not be read, so the backup cannot be
    /// proven to be the newest — always false on this path, stated plainly.
    pub newest_proven: bool,
    /// The known server-head rules still apply: the present pin is
    /// unreadable when a (damaged) file existed, so a kept pin comes from
    /// the backup only.
    pub server_head: ServerHeadStatus,
    /// Any unlocked session was dropped before the file was replaced; the
    /// user must unlock again.
    pub session_dropped: bool,
}

/// The verification record written into the store's meta table after a
/// backup passes every B2 check (and after a restore re-verifies the file it
/// restored from). It lets the B5 guard re-verify the file standalone later
/// — against the record, not the live vault, which may have moved on — and
/// so detects a cut-off or changed backup file.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct VerificationRecord {
    file_name: String,
    created_at: String,
    item_count: usize,
    op_count: usize,
    lamport_max: u64,
    /// Sorted DAG head hashes, hex.
    heads: Vec<String>,
    /// The signed local head's hash, hex, when present.
    local_head: Option<String>,
    /// B2: orphan op ids (hash hex) reported at verification time.
    #[serde(default)]
    orphan_ops: Vec<String>,
}

/// The meta key prefix for the verification record of one vault.
const VERIFIED_BACKUP_META_PREFIX: &str = "verified_backup:";

/// File-name pattern of a backup made by this build.
const BACKUP_FILE_PREFIX: &str = "studge-backup-";
const BACKUP_FILE_SUFFIX: &str = ".db";

fn verified_backup_meta_key(vault_id: &[u8; 16]) -> String {
    format!("{VERIFIED_BACKUP_META_PREFIX}{}", hex(vault_id))
}

/// A compact, file-name-safe UTC timestamp (ISO colons are illegal in
/// Windows file names) plus random bytes, so generated names never collide
/// and an older file is never overwritten.
fn unique_name(prefix: &str, suffix: &str) -> Result<String, ApiError> {
    let now = Timestamp::now().map_err(|_| ApiError::Internal)?;
    let compact: String = now
        .as_str()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let random: [u8; 8] = studge_core::crypto::random::array().map_err(|_| ApiError::Internal)?;
    Ok(format!("{prefix}{compact}-{}{suffix}", hex(&random)))
}

/// The session data a backup, restore or guard needs, cloned up front so no
/// session lock is held while files are written (a concurrent write must be
/// able to proceed; the B6 mid-backup write test relies on this).
fn session_and_key(state: &AppState) -> Result<(Session, AccountKey), ApiError> {
    let guard = state.session.lock().map_err(|_| ApiError::Internal)?;
    let session = guard.as_ref().ok_or(ApiError::Locked)?.clone_shallow();
    let account_key = AccountKey::from_bytes(session.account_key_bytes());
    Ok((session, account_key))
}

/// Test-only fault injection for the B6 crash-between-steps test: an error
/// when `fail_at_step` names this step. `None` disables it. The non-test
/// build is a no-op, so release behaviour is identical with `None`.
#[cfg(test)]
fn fail_point(fail_at_step: Option<usize>, step: usize) -> Result<(), ApiError> {
    if fail_at_step == Some(step) {
        Err(ApiError::Internal)
    } else {
        Ok(())
    }
}

#[cfg(not(test))]
fn fail_point(_fail_at_step: Option<usize>, _step: usize) -> Result<(), ApiError> {
    Ok(())
}

/// B9 test support: which write of a restore simulates a full disk.
/// `None` in every production caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SimFull {
    None,
    /// The overwrite of the live database hits SQLITE_FULL (limit applied
    /// before the overwrite).
    Overwrite,
    /// The rollback after a post-overwrite failure hits SQLITE_FULL (limit
    /// applied after the overwrite succeeded).
    Rollback,
}

/// B9 test support: simulates a full disk on a SQLite connection with
/// `PRAGMA max_page_count` (per-connection, so it must be set on the
/// connection that does the writing — verified by core test
/// `a_failed_backup_into_leaves_the_destination_unchanged`). The limit is
/// set to the current page count (at least 1), so the next growth fails
/// with SQLITE_FULL. No-op in release builds.
#[cfg(test)]
fn apply_simulated_full(connection: &rusqlite::Connection, on: bool) {
    if on {
        let pages: i64 = connection
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .expect("page count");
        let limit = pages.max(1);
        connection
            .execute_batch(&format!("PRAGMA max_page_count = {limit}"))
            .expect("max_page_count");
    }
}

#[cfg(not(test))]
fn apply_simulated_full(_connection: &rusqlite::Connection, _on: bool) {}

/// B9 test support: lifts a simulated full-disk limit again.
#[cfg(test)]
fn clear_simulated_full(connection: &rusqlite::Connection) {
    let _ = connection.execute_batch("PRAGMA max_page_count = 4294967294");
}

#[cfg(not(test))]
fn clear_simulated_full(_connection: &rusqlite::Connection) {}

/// Flushes a file to disk (sync_all) — a backup or kept copy is not
/// durable until this succeeds.
fn flush_file(path: &Path) -> Result<(), ApiError> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|_| ApiError::Internal)?;
    file.sync_all().map_err(|_| ApiError::Internal)
}

/// The outcome of verifying one store with the unlocked session's keys.
#[derive(Debug, Clone, PartialEq, Eq)]
struct VerifiedVault {
    item_count: usize,
    op_count: usize,
    lamport_max: u64,
    /// Sorted DAG heads.
    heads: Vec<OpHash>,
    /// The signed local head's hash, when present.
    local_head: Option<OpHash>,
    /// B2 (2026-12-30c): sorted ids of ops whose parents are missing from
    /// the store (orphans) — reported, preserved, never silently dropped.
    orphan_ops: Vec<OpHash>,
}

/// Verifies one store with the unlocked session's keys (the B2/B3 checks):
/// - the account bundle for the session's account id must be present and
///   unwrap with the session's account key — same account, because the
///   bundle is sealed to that key (AEAD), so a different account's file
///   cannot pass;
/// - every vault id in the file must be the session's vault — a different
///   vault's file is refused;
/// - every op must verify into the DAG (signatures, parents, Lamport) —
///   any rejected op fails the verification, unlike a live load which
///   surfaces and tolerates it. EXCEPTION (B2, 2026-12-30c): an op whose
///   parents are missing from the store (an orphan) is collected into
///   `VerifiedVault::orphan_ops` and reported by id instead of failing —
///   the backup must not be blocked forever by damage a pre-guard writer
///   left behind;
/// - every vault key must unwrap and match its key id (read-only load: the
///   file being checked is never modified);
/// - every item must decrypt (materialise);
/// - the signed local head must verify and name only ops in the DAG.
fn verify_store_with_session(
    store: &SqliteStore,
    session: &Session,
    account_key: &AccountKey,
) -> Result<VerifiedVault, ApiError> {
    let aid: [u8; 16] = hex_decode(&session.account_id_hex)?
        .try_into()
        .map_err(|_| ApiError::Internal)?;
    verify_store_with_keys(store, aid, session.vault_id, account_key)
}

/// B4 (2026-12-30c): the same verification with explicit ids, so the
/// no-openable-vault restore path can verify a backup with the account key
/// derived from the master password + Secret Key (no session needed).
fn verify_store_with_keys(
    store: &SqliteStore,
    aid: [u8; 16],
    vault_id: [u8; 16],
    account_key: &AccountKey,
) -> Result<VerifiedVault, ApiError> {
    let bundle = store
        .get_bundle(&aid)
        .map_err(|_| ApiError::BackupVerificationFailed)?
        .ok_or(ApiError::BackupAccountMismatch)?;
    let devices = studge_core::account::device_registry_from_bundle(account_key, &bundle)
        .map_err(|_| ApiError::BackupAccountMismatch)?;
    if store
        .vault_ids_present()
        .map_err(|_| ApiError::BackupVerificationFailed)?
        != vec![vault_id]
    {
        return Err(ApiError::BackupAccountMismatch);
    }
    let (dag, rejected, _) = load_dag(store, vault_id, &devices)?;
    // B2 (2026-12-30c): an op whose parents are missing from the store (an
    // orphan — the shape pre-guard writers left after a restore) is reported
    // by id and does NOT fail the verification: the backup completes and the
    // result lists the ids, and the op is preserved in the file and the live
    // vault (never dropped, never deleted). Any OTHER rejection — bad
    // signature, unknown device, a parent that exists but was itself
    // rejected — still fails verification.
    let mut orphan_ops: Vec<OpHash> = Vec::new();
    if !rejected.is_empty() {
        let ops = store
            .list_ops(&vault_id)
            .map_err(|_| ApiError::BackupVerificationFailed)?;
        let mut all: std::collections::BTreeSet<OpHash> = std::collections::BTreeSet::new();
        let mut parents_of: std::collections::BTreeMap<OpHash, Vec<OpHash>> =
            std::collections::BTreeMap::new();
        for op in &ops {
            let hash = op.hash().map_err(|_| ApiError::BackupVerificationFailed)?;
            all.insert(hash);
            parents_of.insert(hash, op.op().parents().to_vec());
        }
        for hash in &rejected {
            match parents_of.get(hash) {
                Some(parents) if parents.iter().any(|p| !all.contains(p)) => {
                    orphan_ops.push(*hash);
                }
                _ => return Err(ApiError::BackupVerificationFailed),
            }
        }
        orphan_ops.sort();
    }
    let ring = studge_core::oplog::load_vault_keyring_readonly(store, account_key, &vault_id, &dag)
        .map_err(|_| ApiError::BackupVerificationFailed)?;
    let materialised = materialise(&dag, &ring).map_err(|_| ApiError::BackupVerificationFailed)?;
    let local_head = match store
        .get_head(&vault_id)
        .map_err(|_| ApiError::BackupVerificationFailed)?
    {
        Some(head) => {
            head.verify(&devices)
                .map_err(|_| ApiError::BackupVerificationFailed)?;
            if head.vault_id() != &vault_id {
                return Err(ApiError::BackupVerificationFailed);
            }
            for tip in head.heads() {
                if !dag.has(tip) {
                    return Err(ApiError::BackupVerificationFailed);
                }
            }
            Some(
                head.hash()
                    .map_err(|_| ApiError::BackupVerificationFailed)?,
            )
        }
        None => None,
    };
    let mut heads = dag.heads();
    heads.sort();
    Ok(VerifiedVault {
        item_count: materialised.items().count(),
        op_count: dag.len(),
        lamport_max: dag.lamport_max(),
        heads,
        local_head,
        orphan_ops,
    })
}

/// B2 verification of a finished backup file: reopened READ-ONLY (never
/// modified by the act of checking it), SQLite integrity check, schema
/// version, then the full with-session verification.
fn verify_backup_file(
    path: &Path,
    session: &Session,
    account_key: &AccountKey,
) -> Result<VerifiedVault, ApiError> {
    let store =
        SqliteStore::open_read_only(path).map_err(|_| ApiError::BackupVerificationFailed)?;
    store
        .integrity_check()
        .map_err(|_| ApiError::BackupVerificationFailed)?;
    verify_store_with_session(&store, session, account_key)
}

/// Validates a caller-supplied backup file name: a bare name (no path
/// separators — the frontend never chooses paths), matching this build's
/// backup pattern, and present in the vault's folder.
fn backup_path(home: &Path, file_name: &str) -> Result<PathBuf, ApiError> {
    if Path::new(file_name).components().count() != 1
        || !file_name.starts_with(BACKUP_FILE_PREFIX)
        || !file_name.ends_with(BACKUP_FILE_SUFFIX)
    {
        return Err(ApiError::BackupFileInvalid);
    }
    let path = home.join(file_name);
    if !path.is_file() {
        return Err(ApiError::BackupFileInvalid);
    }
    Ok(path)
}

/// Builds the verification record for a verified vault state.
fn record_for(file_name: &str, verified: &VerifiedVault) -> Result<VerificationRecord, ApiError> {
    Ok(VerificationRecord {
        file_name: file_name.to_string(),
        created_at: Timestamp::now()
            .map_err(|_| ApiError::Internal)?
            .as_str()
            .to_string(),
        item_count: verified.item_count,
        op_count: verified.op_count,
        lamport_max: verified.lamport_max,
        heads: verified.heads.iter().map(|h| hex(h)).collect(),
        local_head: verified.local_head.map(|h| hex(&h)),
        orphan_ops: verified.orphan_ops.iter().map(|h| hex(h)).collect(),
    })
}

/// B1+B2: make a verified local backup of the unlocked vault.
///
/// Requires the required "recovery kit confirmed" input (prepared for the
/// later screen): the existing `recovery_kit_confirmed` flag must be set,
/// otherwise the backup is refused with [`ApiError::RecoveryKitNotConfirmed`].
pub fn create_verified_backup(state: &AppState) -> Result<BackupInfo, ApiError> {
    create_verified_backup_inner(state, &mut || {}, &mut || {}, false)
}

fn create_verified_backup_inner(
    state: &AppState,
    on_step: &mut dyn FnMut(),
    after_snapshot: &mut dyn FnMut(),
    simulate_full_snapshot: bool,
) -> Result<BackupInfo, ApiError> {
    let cfg = read_config(&state.home)?;
    if cfg.get("recovery_kit_confirmed").and_then(|v| v.as_bool()) != Some(true) {
        return Err(ApiError::RecoveryKitNotConfirmed);
    }
    let (session, account_key) = session_and_key(state)?;
    let db_path = state.home.join("studge.db");
    if !db_path.is_file() {
        return Err(ApiError::VaultFileMissing);
    }
    let mut live = SqliteStore::open_existing(&db_path).map_err(ApiError::from)?;

    // B1: consistent snapshot via SQLite's own backup API into a temp file
    // in the same folder, pre-created with the vault's own permissions so
    // the ciphertext is restricted from its first byte.
    let temp_path = state.home.join(unique_name(BACKUP_FILE_PREFIX, ".tmp")?);
    let final_name = unique_name(BACKUP_FILE_PREFIX, BACKUP_FILE_SUFFIX)?;
    let final_path = state.home.join(&final_name);
    let snapshot = (|| -> Result<(), ApiError> {
        {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)
                .map_err(|_| ApiError::Internal)?;
            let permissions = std::fs::metadata(&db_path)
                .map_err(|_| ApiError::Internal)?
                .permissions();
            file.set_permissions(permissions)
                .map_err(|_| ApiError::Internal)?;
        }
        // The destination connection is opened here (not inside core) so
        // tests can simulate a full disk on it (B9).
        let mut destination =
            rusqlite::Connection::open(&temp_path).map_err(|_| ApiError::Internal)?;
        apply_simulated_full(&destination, simulate_full_snapshot);
        let result = live
            .backup_into(&mut destination, on_step)
            .map_err(ApiError::from);
        drop(destination);
        result?;
        // Flush, then rename into place. The final name is unique and must
        // not exist: an older backup is never overwritten.
        flush_file(&temp_path)?;
        if final_path.exists() {
            return Err(ApiError::Internal);
        }
        std::fs::rename(&temp_path, &final_path).map_err(|_| ApiError::Internal)?;
        Ok(())
    })();
    if let Err(error) = snapshot {
        let _ = std::fs::remove_file(&temp_path);
        let _ = std::fs::remove_file(&final_path);
        return Err(error);
    }
    after_snapshot();

    // B2: verify the FINISHED file read-only, then compare with the live
    // vault. Any failure removes the file and returns a clear error — a
    // backup is never reported successful on a failed check.
    let verified = verify_backup_file(&final_path, &session, &account_key);
    let live_verified = verify_store_with_session(&live, &session, &account_key);
    let record = match (verified, live_verified) {
        (Ok(backup), Ok(live_v)) if backup == live_v => match record_for(&final_name, &backup) {
            Ok(record) => record,
            Err(error) => {
                let _ = std::fs::remove_file(&final_path);
                return Err(error);
            }
        },
        (Ok(_), Ok(_)) => {
            let _ = std::fs::remove_file(&final_path);
            return Err(ApiError::BackupVerificationFailed);
        }
        (Err(error), _) | (_, Err(error)) => {
            let _ = std::fs::remove_file(&final_path);
            return Err(error);
        }
    };
    live.put_meta(
        &verified_backup_meta_key(&session.vault_id),
        &serde_json::to_vec(&record).map_err(|_| ApiError::Internal)?,
    )
    .map_err(ApiError::from)?;
    Ok(BackupInfo {
        file_name: record.file_name,
        created_at: record.created_at,
        item_count: record.item_count,
        op_count: record.op_count,
        orphan_ops: record.orphan_ops.clone(),
    })
}

/// B6: the outcome of reading one store's pinned head. `Unreadable` means a
/// sync state with a pinned head EXISTS but could not be read or verified —
/// distinct from `Absent`, so a restore can report the loss instead of
/// silently treating it as "none".
enum PinRead {
    Present(VaultHead),
    Absent,
    Unreadable,
}

/// B4/B6: reads the newest known server head (the sync-state `pinned_head`)
/// from a store, verifying its signature with that store's own account
/// bundle. Unreadable or unverifiable data is `Unreadable`, never silently
/// `Absent`: a restore must remain possible exactly when the present vault
/// is damaged, but the result must say the protection was lost.
fn read_pinned_head(store: &SqliteStore, session: &Session, account_key: &AccountKey) -> PinRead {
    let aid: [u8; 16] = match hex_decode(&session.account_id_hex)
        .ok()
        .and_then(|v| v.try_into().ok())
    {
        Some(aid) => aid,
        None => return PinRead::Unreadable,
    };
    read_pinned_head_with(store, aid, session.vault_id, account_key)
}

/// B4 (2026-12-30c): the same pinned-head read with explicit ids (no
/// session needed).
fn read_pinned_head_with(
    store: &SqliteStore,
    aid: [u8; 16],
    vault_id: [u8; 16],
    account_key: &AccountKey,
) -> PinRead {
    let bundle = match store.get_bundle(&aid) {
        Ok(Some(bundle)) => bundle,
        Ok(None) => return PinRead::Absent,
        Err(_) => return PinRead::Unreadable,
    };
    let devices = match studge_core::account::device_registry_from_bundle(account_key, &bundle) {
        Ok(devices) => devices,
        Err(_) => return PinRead::Unreadable,
    };
    let record = match store.get_sync_state(&vault_id) {
        Ok(Some(record)) => record,
        Ok(None) => return PinRead::Absent,
        Err(_) => return PinRead::Unreadable,
    };
    let head = match record.pinned_head {
        Some(head) => head,
        None => return PinRead::Absent,
    };
    if head.verify(&devices).is_err() || head.vault_id() != &vault_id {
        return PinRead::Unreadable;
    }
    PinRead::Present(head)
}

/// B4 merge rule: of two verified server heads, the strictly newer one (by
/// op count and Lamport clock) wins. Heads that cannot be ordered — equal
/// counters but different hashes, or incomparable counters — refuse the
/// restore: two conflicting server views mean something is wrong, and
/// refusing is the safest option (no file has been touched at that point).
fn newer_pin(a: &VaultHead, b: &VaultHead) -> Result<VaultHead, ApiError> {
    let ha = a.hash().map_err(|_| ApiError::BackupVerificationFailed)?;
    let hb = b.hash().map_err(|_| ApiError::BackupVerificationFailed)?;
    if ha == hb {
        return Ok(a.clone());
    }
    let dominates = |x: &VaultHead, y: &VaultHead| {
        x.op_count() >= y.op_count()
            && x.lamport_max() >= y.lamport_max()
            && (x.op_count() > y.op_count() || x.lamport_max() > y.lamport_max())
    };
    if dominates(a, b) {
        Ok(a.clone())
    } else if dominates(b, a) {
        Ok(b.clone())
    } else {
        Err(ApiError::BackupVerificationFailed)
    }
}

/// B4 merge rule over the tri-state reads: of two verified server heads the
/// strictly newer one wins; an unreadable side is treated as absent for the
/// MERGE (it is still reported through [`server_head_status`]).
fn merge_pins(present: &PinRead, backup: &PinRead) -> Result<Option<VaultHead>, ApiError> {
    match (present, backup) {
        (PinRead::Present(p), PinRead::Present(b)) => newer_pin(p, b).map(Some),
        (PinRead::Present(p), _) => Ok(Some(p.clone())),
        (_, PinRead::Present(b)) => Ok(Some(b.clone())),
        _ => Ok(None),
    }
}

/// B6: what the restore result reports about the pinned head. An unreadable
/// pin in the PRESENT vault takes precedence — the user must know their
/// present pin was lost, even if a (possibly older) backup pin was kept.
fn server_head_status(present: &PinRead, merged: &Option<VaultHead>) -> ServerHeadStatus {
    if matches!(present, PinRead::Unreadable) {
        ServerHeadStatus::LostUnreadable
    } else if merged.is_some() {
        ServerHeadStatus::Kept
    } else {
        ServerHeadStatus::NoneExisted
    }
}

/// B3+B4+B6: restore a verified backup over the present vault.
///
/// The backup is verified first with the B2 checks on a working copy (an
/// older schema migrates there; a newer one is refused). The present vault
/// is kept as a second file (`studge.db.pre-restore-…`, never auto-deleted),
/// made with the same snapshot + flush + verify as a backup (byte-copy
/// fallback stated in the result). The restore then overwrites the live
/// database's CONTENT through SQLite's backup API while holding SQLite's
/// own EXCLUSIVE lock on it — no file is renamed — so every writer is kept
/// out for the whole critical window (B1). A failure at any point leaves
/// the present vault usable; a failure after the overwrite rolls the live
/// database back from the kept copy, and a failed rollback returns
/// [`ApiError::RollbackFailed`] naming the kept file (B3).
pub fn restore_verified_backup(state: &AppState, file_name: &str) -> Result<RestoreInfo, ApiError> {
    restore_inner(state, file_name, None, &mut || {}, SimFull::None)
}

/// B4 (2026-12-30c): restore a verified backup when the present vault file
/// is missing or cannot be opened at all. Needs NO openable vault: the
/// backup file + master password + Secret Key are enough. The whole backup
/// is verified on a working copy BEFORE anything changes; the backup must
/// belong to the account named in the config. If a file exists, a byte copy
/// of it is kept first and named in the result. The present vault cannot be
/// read, so newest-ness is unprovable — the result says so.
pub fn restore_backup_without_vault(
    state: &AppState,
    file_name: &str,
    password: &str,
    secret_key_hex: &str,
    replace_anyway: bool,
) -> Result<RestoreWithoutVaultInfo, ApiError> {
    restore_without_vault_inner(
        state,
        file_name,
        password,
        secret_key_hex,
        None,
        replace_anyway,
    )
}

fn restore_without_vault_inner(
    state: &AppState,
    file_name: &str,
    password: &str,
    secret_key_hex: &str,
    fail_at_step: Option<usize>,
    replace_anyway: bool,
) -> Result<RestoreWithoutVaultInfo, ApiError> {
    let cfg = read_config(&state.home)?;
    let account_id_hex = cfg
        .get("account_id")
        .and_then(|v| v.as_str())
        .ok_or(ApiError::NoAccount)?
        .to_string();
    let vault_hex = cfg
        .get("vault_id")
        .and_then(|v| v.as_str())
        .ok_or(ApiError::NoAccount)?;
    let aid: [u8; 16] = hex_decode(&account_id_hex)?
        .try_into()
        .map_err(|_| ApiError::Internal)?;
    let vid: [u8; 16] = hex_decode(vault_hex)?
        .try_into()
        .map_err(|_| ApiError::Internal)?;
    let backup = backup_path(&state.home, file_name)?;
    fail_point(fail_at_step, 1)?;

    // Classify the present vault file BEFORE anything else. B1 (2027-01-01b):
    // refuse only when the present vault can REALLY be used — not merely
    // opened. Six reproduced cases (zero bytes, fresh empty schema, bundle
    // row deleted, bundle row damaged, all op bodies damaged, vault key row
    // deleted) all open fine yet are useless; refusing them trapped the user
    // with a good backup and no way to use it.
    let db_path = state.home.join("studge.db");
    let journal_path = state.home.join("studge.db-journal");
    let mut present_existed = false;
    if db_path.is_file() {
        present_existed = true;
        // Test-open a COPY — never the live file: opening it read-write
        // could migrate it, and B3 keeps second handles away from it.
        // B2: the journal travels with the file under the matching name
        // BEFORE the file is judged — after a power loss the journal is what
        // repairs the file, and judging a copy without it can condemn a
        // repairable vault.
        let probe_path = state.home.join(unique_name(".studge-probe-", ".tmp")?);
        let probe_journal = state.home.join(format!(
            "{}-journal",
            probe_path
                .file_name()
                .expect("probe name")
                .to_string_lossy()
        ));
        let classification = match std::fs::copy(&db_path, &probe_path) {
            Ok(_) => {
                if journal_path.is_file() {
                    // A journal that cannot be copied means the judgment
                    // below would run without the repair evidence — refuse
                    // rather than condemn a repairable vault.
                    std::fs::copy(&journal_path, &probe_journal).map_err(|_| ApiError::Internal)?;
                }
                classify_present_vault(
                    &probe_path,
                    aid,
                    vid,
                    password,
                    secret_key_hex,
                    replace_anyway,
                )
            }
            Err(_) => Err(ApiError::Internal),
        };
        let _ = std::fs::remove_file(&probe_path);
        let _ = std::fs::remove_file(&probe_journal);
        classification?;
    }
    fail_point(fail_at_step, 2)?;

    // Phase 1 — verify the WHOLE backup on a working copy before changing
    // anything. The original backup file is never modified.
    let work_path = state.home.join(unique_name(".studge-restore-", ".tmp")?);
    let phase1 = (|| -> Result<(VerifiedVault, PinRead), ApiError> {
        std::fs::copy(&backup, &work_path).map_err(|_| ApiError::Internal)?;
        fail_point(fail_at_step, 3)?;
        let working = match SqliteStore::open_existing(&work_path) {
            Ok(store) => store,
            Err(studge_core::CoreError::UnsupportedSchemaVersion) => {
                return Err(ApiError::BackupSchemaUnsupported)
            }
            Err(_) => return Err(ApiError::BackupVerificationFailed),
        };
        fail_point(fail_at_step, 4)?;
        working
            .integrity_check()
            .map_err(|_| ApiError::BackupVerificationFailed)?;
        // Account match: the bundle must be stored under the CONFIG's account
        // id and unwrap with the given master password + Secret Key.
        let bundle = working
            .get_bundle(&aid)
            .map_err(|_| ApiError::BackupVerificationFailed)?
            .ok_or(ApiError::BackupAccountMismatch)?;
        if bundle.account_id() != &aid {
            return Err(ApiError::BackupAccountMismatch);
        }
        let secret_key =
            SecretKey::decode(secret_key_hex).map_err(|_| ApiError::WrongCredentials)?;
        let account = studge_core::account::unlock(password, &secret_key, &bundle)
            .map_err(|_| ApiError::WrongCredentials)?;
        let account_key = AccountKey::from_bytes(account.account_key_bytes());
        fail_point(fail_at_step, 5)?;
        // Full verification with the derived key: same vault, every op
        // verifies, every vault key unwraps, every item decrypts, the signed
        // local head verifies (orphans are reported, B2).
        let verified = verify_store_with_keys(&working, aid, vid, &account_key)?;
        fail_point(fail_at_step, 6)?;
        let backup_pin = read_pinned_head_with(&working, aid, vid, &account_key);
        drop(working);
        flush_file(&work_path)?;
        Ok((verified, backup_pin))
    })();
    let (verified, backup_pin) = match phase1 {
        Ok(done) => done,
        Err(error) => {
            let _ = std::fs::remove_file(&work_path);
            return Err(error);
        }
    };
    fail_point(fail_at_step, 7)?;

    // Phase 2 — install. This path holds no lock (the present vault is
    // missing or unopenable), so std::fs is safe here; B3's second-handle
    // rule applies only while a lock is held.
    let install = (|| -> Result<(Option<String>, bool), ApiError> {
        // B1 (2027-01-02): refuse when another process holds a WRITE lock
        // on the live file — never rename over a vault someone is using.
        // The probe opens no store (no initialise: no schema creation, no
        // migration, no journal recovery) and writes nothing. Only SQLITE_BUSY
        // is evidence of another writer: any other probe error (a corrupt
        // file — this path exists to replace those — or a race) is not, and
        // the probe copy already proved the file readable moments ago.
        if present_existed {
            if let Err(e) = SqliteStore::probe_write_lock(&db_path) {
                if matches!(e, studge_core::CoreError::StorageBusy) {
                    return Err(ApiError::VaultBusy);
                }
            }
        }
        // Drop any session first: the vault file is about to be replaced and
        // a live session would desync from it. Secrets are zeroized on drop.
        let session_dropped = {
            let mut guard = state.session.lock().map_err(|_| ApiError::Internal)?;
            guard.take().is_some()
        };
        // Keep a byte copy of any existing file FIRST, named in the result.
        // B2: the journal travels with the kept copy under the matching name
        // — after a power loss it is the only repair evidence.
        let mut kept: Option<String> = None;
        if present_existed {
            let keep_name = unique_name("studge.db.pre-restore-", "")?;
            byte_copy_kept(&db_path, &state.home.join(&keep_name))?;
            if journal_path.is_file() {
                byte_copy_kept(
                    &journal_path,
                    &state.home.join(format!("{keep_name}-journal")),
                )?;
            }
            kept = Some(keep_name);
        }
        fail_point(fail_at_step, 8)?;
        // B2: never delete a journal that was not kept. If no present db file
        // existed but a journal did (power loss during the first write), keep
        // the journal on its own before removing it.
        if journal_path.is_file() && kept.is_none() {
            let keep_name = unique_name("studge.db.pre-restore-", "")?;
            byte_copy_kept(
                &journal_path,
                &state.home.join(format!("{keep_name}-journal")),
            )?;
            kept = Some(keep_name);
        }
        // Stale sidecar files belong to the old file; leaving them would
        // corrupt the next open of the replaced database. (-wal/-shm cannot
        // exist here: the store never leaves rollback-journal mode.)
        let _ = std::fs::remove_file(state.home.join("studge.db-wal"));
        let _ = std::fs::remove_file(state.home.join("studge.db-shm"));
        let _ = std::fs::remove_file(&journal_path);
        // Atomic install: rename the verified working copy over studge.db.
        std::fs::rename(&work_path, &db_path).map_err(|_| ApiError::Internal)?;
        fail_point(fail_at_step, 9)?;
        Ok((kept, session_dropped))
    })();
    let (kept, session_dropped) = match install {
        Ok(done) => done,
        Err(error) => {
            // Before the rename the working copy may still exist; remove it.
            let _ = std::fs::remove_file(&work_path);
            return Err(error);
        }
    };

    // The present vault could not be read, so newest-ness is unprovable —
    // the result states it. The known server-head rules still apply: a
    // present pin is unreadable when a (damaged) file existed; a kept pin
    // comes from the backup only.
    let present_pin = if present_existed {
        PinRead::Unreadable
    } else {
        PinRead::Absent
    };
    let merged = match &backup_pin {
        PinRead::Present(head) => Some(head.clone()),
        _ => None,
    };
    let server_head = server_head_status(&present_pin, &merged);

    Ok(RestoreWithoutVaultInfo {
        restored_from: file_name.to_string(),
        kept_present_vault_as: kept,
        item_count: verified.item_count,
        orphan_ops: verified.orphan_ops.iter().map(|h| hex(h)).collect(),
        newest_proven: false,
        server_head,
        session_dropped,
    })
}

/// B1 (2027-01-02): map a probe-open error to refuse-vs-proceed. Only
/// content damage proceeds (this restore path's case); everything that says
/// nothing about damage — busy, full, missing, unopenable, a newer schema —
/// refuses, never goes on.
fn classify_open_error(error: studge_core::CoreError) -> Result<(), ApiError> {
    match error {
        studge_core::CoreError::UnsupportedSchemaVersion => Err(ApiError::VaultFileNewerSchema),
        studge_core::CoreError::StorageBusy => Err(ApiError::VaultBusy),
        studge_core::CoreError::StorageFull => Err(ApiError::StorageFull),
        studge_core::CoreError::VaultFileMissing | studge_core::CoreError::VaultFileUnreadable => {
            Err(ApiError::VaultFileNotOpenable)
        }
        // Content damage (garbage, truncated): this path's case — proceed.
        _ => Ok(()),
    }
}

/// B1 (2027-01-02): the outcome of judging the present vault with UNLOCK's
/// rules. `Openable` means unlock would work; `Damage` means the load failed
/// on the content (this restore path's case); `Refuse` carries an
/// environmental error that says nothing about damage.
enum PresentJudgment {
    Openable,
    Damage,
    Refuse(ApiError),
}

/// B1 (2027-01-02): map a load error inside the judgment. Busy, full and
/// unopenable refuse; everything else is content damage.
fn judgment_env(error: studge_core::CoreError) -> PresentJudgment {
    match error {
        studge_core::CoreError::StorageBusy => PresentJudgment::Refuse(ApiError::VaultBusy),
        studge_core::CoreError::StorageFull => PresentJudgment::Refuse(ApiError::StorageFull),
        studge_core::CoreError::VaultFileMissing | studge_core::CoreError::VaultFileUnreadable => {
            PresentJudgment::Refuse(ApiError::VaultFileNotOpenable)
        }
        _ => PresentJudgment::Damage,
    }
}

/// B1 (2027-01-02): judge the present vault with the SAME rules as unlock —
/// the load sequence `api::unlock` runs, which TOLERATES rejected ops (it
/// surfaces them via `Status.rejected_ops`). The old code ran the strict
/// backup check (`verify_store_with_keys`), which fails on any rejected op,
/// and treated every error of it as "damaged" — so a vault unlock can still
/// open (the founder's reproduction: one rejected op beside healthy ones,
/// unlock shows the remaining items and reports rejected_ops 1) was replaced
/// by the restore, the newer item surviving only in the kept copy. Now: if
/// this load succeeds, unlock would work and the vault is refused with
/// `PresentVaultOpenable`; environmental errors refuse; only content damage
/// proceeds.
fn judge_present_vault(
    probe: &SqliteStore,
    vid: [u8; 16],
    account_key: &AccountKey,
    bundle: &studge_core::account::AccountBundle,
) -> PresentJudgment {
    let devices = match studge_core::account::device_registry_from_bundle(account_key, bundle) {
        Ok(devices) => devices,
        Err(e) => return judgment_env(e),
    };
    // load_dag already maps through vault_content_error: busy and full keep
    // their own ApiError, everything else is VaultFileDamaged (content).
    // Rejected ops are tolerated here exactly as unlock tolerates them.
    let (dag, _rejected, _newly_accepted) = match load_dag(probe, vid, &devices) {
        Ok(loaded) => loaded,
        Err(ApiError::VaultBusy) => return PresentJudgment::Refuse(ApiError::VaultBusy),
        Err(ApiError::StorageFull) => return PresentJudgment::Refuse(ApiError::StorageFull),
        Err(_) => return PresentJudgment::Damage,
    };
    let ring = match studge_core::oplog::load_vault_keyring_readonly(probe, account_key, &vid, &dag)
    {
        Ok(ring) => ring,
        Err(e) => return judgment_env(e),
    };
    if materialise(&dag, &ring).is_err() {
        return PresentJudgment::Damage;
    }
    // unlock also requires a write key (it maps its absence to VaultFileDamaged).
    if ring.write_key().is_err() {
        return PresentJudgment::Damage;
    }
    PresentJudgment::Openable
}

/// B1 (2027-01-01b, judged with unlock's rules since 2027-01-02): judge
/// whether the present vault (opened on a probe COPY) can REALLY be used.
/// Returns `Err` to refuse the restore, `Ok(())` to proceed. Refuse when the
/// account bundle is there, belongs to the account the config names, the
/// given password and Secret Key open it, and the unlock-rule load succeeds
/// (rejected ops tolerated, exactly as unlock tolerates them). A readable
/// bundle the credentials do not open can be a healthy vault with a newer
/// password — refused with its own error unless the caller explicitly passed
/// `replace_anyway`. A newer schema stays refused. Errors that say nothing
/// about damage (busy, disk full, a file that cannot be read) refuse, never
/// go on; only content damage proceeds.
fn classify_present_vault(
    probe_path: &Path,
    aid: [u8; 16],
    vid: [u8; 16],
    password: &str,
    secret_key_hex: &str,
    replace_anyway: bool,
) -> Result<(), ApiError> {
    let probe = match SqliteStore::open_existing(probe_path) {
        Ok(store) => store,
        Err(e) => return classify_open_error(e),
    };
    let bundle = match probe.get_bundle(&aid) {
        Ok(Some(bundle)) => bundle,
        // No bundle for the config's account: empty, replaced or damaged —
        // not usable, proceed.
        Ok(None) => return Ok(()),
        Err(e) => return classify_open_error(e),
    };
    if bundle.account_id() != &aid {
        // Another account's file, not the one the config names — proceed.
        return Ok(());
    }
    let secret_key = SecretKey::decode(secret_key_hex).map_err(|_| ApiError::WrongCredentials)?;
    let account = match studge_core::account::unlock(password, &secret_key, &bundle) {
        Ok(account) => account,
        Err(_) => {
            // Readable bundle the credentials do not open: possibly a healthy
            // vault with a newer password — never replace it silently.
            return if replace_anyway {
                Ok(())
            } else {
                Err(ApiError::PresentVaultPasswordDiffers)
            };
        }
    };
    let account_key = AccountKey::from_bytes(account.account_key_bytes());
    match judge_present_vault(&probe, vid, &account_key, &bundle) {
        PresentJudgment::Openable => Err(ApiError::PresentVaultOpenable),
        PresentJudgment::Damage => Ok(()),
        PresentJudgment::Refuse(e) => Err(e),
    }
}

fn restore_inner(
    state: &AppState,
    file_name: &str,
    fail_at_step: Option<usize>,
    on_critical_point: &mut dyn FnMut(),
    simulate_full: SimFull,
) -> Result<RestoreInfo, ApiError> {
    let (session, account_key) = session_and_key(state)?;
    let db_path = state.home.join("studge.db");
    if !db_path.is_file() {
        return Err(ApiError::VaultFileMissing);
    }
    let backup = backup_path(&state.home, file_name)?;
    fail_point(fail_at_step, 1)?;

    // ── Phase 1 — verify the backup on a working COPY. ──────────────────
    // Any error removes the working copy and leaves the present vault
    // untouched. The original backup file is never opened for writing and
    // never modified — it stays the user's untouched recovery evidence.
    let work_path = state.home.join(unique_name(".studge-restore-", ".tmp")?);
    let phase1 = (|| -> Result<(VerifiedVault, PinRead), ApiError> {
        std::fs::copy(&backup, &work_path).map_err(|_| ApiError::Internal)?;
        fail_point(fail_at_step, 2)?;
        let working = match SqliteStore::open_existing(&work_path) {
            Ok(store) => store,
            Err(studge_core::CoreError::UnsupportedSchemaVersion) => {
                return Err(ApiError::BackupSchemaUnsupported)
            }
            Err(_) => return Err(ApiError::BackupVerificationFailed),
        };
        fail_point(fail_at_step, 3)?;
        working
            .integrity_check()
            .map_err(|_| ApiError::BackupVerificationFailed)?;
        fail_point(fail_at_step, 4)?;
        let verified = verify_store_with_session(&working, &session, &account_key)?;
        fail_point(fail_at_step, 5)?;
        let backup_pin = read_pinned_head(&working, &session, &account_key);
        drop(working);
        flush_file(&work_path)?;
        fail_point(fail_at_step, 6)?;
        Ok((verified, backup_pin))
    })();
    let (verified, backup_pin) = match phase1 {
        Ok(done) => done,
        Err(error) => {
            let _ = std::fs::remove_file(&work_path);
            return Err(error);
        }
    };

    // ── Phase 2 — the critical window, under SQLite's own lock. ─────────
    // If the present vault cannot be opened at all, refuse BEFORE touching
    // it — but keep a byte-for-byte copy first (B2 fallback, named in the
    // error).
    let mut live = match SqliteStore::open_existing(&db_path) {
        Ok(store) => store,
        Err(_) => {
            let keep_name = unique_name("studge.db.pre-restore-", "")?;
            let keep_path = state.home.join(&keep_name);
            let _ = std::fs::remove_file(&work_path);
            return match byte_copy_kept(&db_path, &keep_path) {
                Ok(()) => Err(ApiError::PresentVaultUnreadable(keep_name)),
                Err(error) => Err(error),
            };
        }
    };
    // B1: lock out EVERY writer — this process and other processes such as
    // the CLI — for the whole critical window. A lock that stays busy means
    // a writer is mid-transaction: fail clearly before anything is touched.
    if let Err(error) = live.lock_exclusive() {
        let _ = std::fs::remove_file(&work_path);
        return Err(ApiError::from(error));
    }

    let locked = (|| -> Result<RestoreInfo, ApiError> {
        fail_point(fail_at_step, 7)?;
        let present_pin = read_pinned_head(&live, &session, &account_key);

        // B2: the kept copy of the present vault, made and verified BEFORE
        // the present vault is touched.
        let keep_name = unique_name("studge.db.pre-restore-", "")?;
        let keep_path = state.home.join(&keep_name);
        let kept_method = make_kept_copy(&live, &db_path, &keep_path, &session, &account_key)?;
        fail_point(fail_at_step, 8)?;

        // B4/B6: merge the newest known server head into the working copy
        // (separate from the local head, which stays the backup's own).
        let merged_pin = merge_pins(&present_pin, &backup_pin)?;
        let server_head = server_head_status(&present_pin, &merged_pin);
        {
            let mut working = SqliteStore::open_existing(&work_path).map_err(ApiError::from)?;
            if let Some(pin) = &merged_pin {
                let mut record = working
                    .get_sync_state(&session.vault_id)
                    .map_err(ApiError::from)?
                    .unwrap_or_default();
                record.pinned_head = Some(pin.clone());
                working
                    .put_sync_state(&session.vault_id, &record)
                    .map_err(ApiError::from)?;
            }
            drop(working);
            flush_file(&work_path)?;
        }
        let working = SqliteStore::open_existing(&work_path).map_err(ApiError::from)?;
        fail_point(fail_at_step, 9)?;

        // The exact point the founder reproduced the save-loss bug: between
        // the kept copy and the overwrite. A save here is REFUSED with a
        // clear error (the lock holds) — never silently lost (B1).
        on_critical_point();

        // B1: overwrite the live database's CONTENT with SQLite's backup
        // API while the exclusive lock is held. No file is renamed, so the
        // lock keeps covering the name studge.db for every writer. A failed
        // overwrite leaves the destination UNCHANGED (SQLite rolls its
        // transaction back) — no rollback is needed on this path.
        if simulate_full == SimFull::Overwrite {
            apply_simulated_full(live.connection(), true);
        }
        let overwrite = working.backup_into(live.connection_mut(), &mut || {});
        drop(working);
        if let Err(error) = overwrite {
            clear_simulated_full(live.connection());
            return Err(ApiError::from(error));
        }
        if simulate_full == SimFull::Rollback {
            apply_simulated_full(live.connection(), true);
        }

        // Everything after the overwrite rolls back on failure (B3).
        let post = (|| -> Result<(), ApiError> {
            fail_point(fail_at_step, 10)?;
            // Post-verify through the SAME locked connection: a second
            // connection cannot open the file while the lock is held — by
            // design, that is what keeps writers out. The content verified
            // here is the live file's content.
            let after = verify_store_with_session(&live, &session, &account_key)?;
            if after != verified {
                return Err(ApiError::BackupVerificationFailed);
            }
            fail_point(fail_at_step, 11)?;
            // Record the verification so the B5 guard passes after a
            // restore: the file just restored from was verified above.
            let record = record_for(file_name, &verified)?;
            live.put_meta(
                &verified_backup_meta_key(&session.vault_id),
                &serde_json::to_vec(&record).map_err(|_| ApiError::Internal)?,
            )
            .map_err(ApiError::from)?;
            fail_point(fail_at_step, 12)?;
            Ok(())
        })();
        if let Err(error) = post {
            // B3: put the kept present vault back into the live database,
            // still under the lock. A failed rollback is NEVER ignored: the
            // error names the kept file so the user can recover manually.
            let rollback = rollback_from_kept(&mut live, &keep_path);
            clear_simulated_full(live.connection());
            return match rollback {
                Ok(()) => Err(error),
                Err(()) => Err(ApiError::RollbackFailed(keep_name)),
            };
        }
        clear_simulated_full(live.connection());

        // Refresh the in-memory session from the locked connection (no
        // second connection can open the file while the lock is held).
        // B5 (2026-12-30c): the overwrite and the post-verify already
        // SUCCEEDED here — the live vault IS the restored backup. If the
        // session refresh fails now, say what really happened and lock the
        // session (the user must unlock again against the restored vault)
        // instead of a generic error that reads as "the restore failed" and
        // leaves the stale session in place.
        if refresh_session_from_store(state, &live, &session, &account_key, fail_at_step).is_err() {
            let mut guard = state.session.lock().map_err(|_| ApiError::Internal)?;
            *guard = None;
            return Err(ApiError::RestoredUnlockAgain);
        }

        Ok(RestoreInfo {
            restored_from: file_name.to_string(),
            kept_present_vault_as: keep_name,
            kept_copy_method: kept_method,
            item_count: verified.item_count,
            server_head,
            orphan_ops: verified.orphan_ops.iter().map(|h| hex(h)).collect(),
        })
    })();

    // Always release the lock and remove the working copy, on every path.
    let unlock_result = live.unlock_exclusive();
    drop(live);
    let _ = std::fs::remove_file(&work_path);
    let info = locked?;
    unlock_result.map_err(ApiError::from)?;
    Ok(info)
}

/// B2: makes the kept copy of the present vault — the same snapshot +
/// flush + verify as a backup — BEFORE the present vault is touched. If the
/// present vault is too damaged for a verified snapshot, falls back to a
/// byte-for-byte copy (flushed and compared with the source) and says so in
/// the result.
fn make_kept_copy(
    live: &SqliteStore,
    db_path: &Path,
    keep_path: &Path,
    session: &Session,
    account_key: &AccountKey,
) -> Result<KeptCopyMethod, ApiError> {
    // Pre-create with the vault's own permissions (restricted from the
    // first byte).
    {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(keep_path)
            .map_err(|_| ApiError::Internal)?;
        let permissions = std::fs::metadata(db_path)
            .map_err(|_| ApiError::Internal)?
            .permissions();
        file.set_permissions(permissions)
            .map_err(|_| ApiError::Internal)?;
    }
    // B3 (2026-12-30c): the copy is made THROUGH THE LOCKED CONNECTION
    // (SQLite's online backup API). The live file is never opened through a
    // second handle while the lock is held — on POSIX, closing any handle
    // to a file drops ALL of the process's fcntl locks on that file, which
    // would let a second process write during the restore (its write would
    // then be lost). The -wal/-shm files are never touched either (the
    // store uses SQLite's rollback journal, never WAL).
    let snapshot = (|| -> Result<(), ApiError> {
        let mut destination =
            rusqlite::Connection::open(keep_path).map_err(|_| ApiError::Internal)?;
        let result = live
            .backup_into(&mut destination, &mut || {})
            .map_err(ApiError::from);
        drop(destination);
        result?;
        flush_file(keep_path)?;
        Ok(())
    })();
    if let Err(error) = snapshot {
        // The present vault could not be copied through its own locked
        // connection. Refuse BEFORE anything is touched: the present vault
        // is unchanged and the user still has both files. We do NOT fall
        // back to a std::fs byte copy here (B3: that would open and close
        // the live file through a second handle and drop the lock). A full
        // disk or a busy database keeps its own actionable error.
        let _ = std::fs::remove_file(keep_path);
        return Err(match error {
            ApiError::StorageFull | ApiError::VaultBusy => error,
            _ => ApiError::PresentVaultUncopyable,
        });
    }
    // Verify the kept copy (a different file, opened read-only — safe)
    // before the present vault is touched.
    let verified = (|| -> Result<(), ApiError> {
        let kept = SqliteStore::open_read_only(keep_path)
            .map_err(|_| ApiError::BackupVerificationFailed)?;
        kept.integrity_check()
            .map_err(|_| ApiError::BackupVerificationFailed)?;
        verify_store_with_session(&kept, session, account_key)?;
        Ok(())
    })();
    match verified {
        Ok(()) => Ok(KeptCopyMethod::SnapshotVerified),
        // The snapshot is a faithful copy of the damaged present vault.
        // Keep it as recovery evidence and say plainly that its content is
        // NOT verified (B3) — instead of opening the live file through a
        // second handle to byte-copy it.
        Err(_) => Ok(KeptCopyMethod::SnapshotUnverified),
    }
}

/// B2 fallback: a byte-for-byte copy of the present vault, flushed and
/// compared with the source. Used when the present vault is too damaged for
/// a verified snapshot; the result states the method.
fn byte_copy_kept(db_path: &Path, keep_path: &Path) -> Result<(), ApiError> {
    std::fs::copy(db_path, keep_path).map_err(|_| ApiError::Internal)?;
    flush_file(keep_path)?;
    let source = std::fs::read(db_path).map_err(|_| ApiError::Internal)?;
    let copy = std::fs::read(keep_path).map_err(|_| ApiError::Internal)?;
    if source != copy {
        return Err(ApiError::Internal);
    }
    Ok(())
}

/// B3: puts the kept present vault back into the live database (still under
/// the lock). The kept file is opened READ-ONLY — it is the user's recovery
/// evidence and is never modified. `Err(())` means the rollback could not
/// be done; the caller turns that into [`ApiError::RollbackFailed`] naming
/// the kept file.
fn rollback_from_kept(live: &mut SqliteStore, keep_path: &Path) -> Result<(), ()> {
    let kept = SqliteStore::open_read_only(keep_path).map_err(|_| ())?;
    kept.backup_into(live.connection_mut(), &mut || {})
        .map_err(|_| ())
}

/// Refreshes the in-memory session from an already-open store connection —
/// the restore's locked live connection, which no second connection can
/// open while the lock is held.
fn refresh_session_from_store(
    state: &AppState,
    store: &SqliteStore,
    session: &Session,
    account_key: &AccountKey,
    fail_at_step: Option<usize>,
) -> Result<(), ApiError> {
    // Step 13 (test hook): a failure of the session refresh itself.
    fail_point(fail_at_step, 13)?;
    let aid: [u8; 16] = hex_decode(&session.account_id_hex)?
        .try_into()
        .map_err(|_| ApiError::Internal)?;
    let bundle = store
        .get_bundle(&aid)
        .map_err(ApiError::from)?
        .ok_or(ApiError::NoAccount)?;
    let devices = studge_core::account::device_registry_from_bundle(account_key, &bundle)
        .map_err(ApiError::from)?;
    let (dag, rejected, _) = load_dag(store, session.vault_id, &devices)?;
    let ring = studge_core::oplog::load_vault_keyring_readonly(
        store,
        account_key,
        &session.vault_id,
        &dag,
    )
    .map_err(ApiError::from)?;
    let materialised = materialise(&dag, &ring).map_err(ApiError::from)?;
    let items: Vec<Item> = materialised.items().cloned().collect();
    let mut guard = state.session.lock().map_err(|_| ApiError::Internal)?;
    if let Some(live_session) = guard.as_mut() {
        live_session.items = items;
        live_session.rejected_ops = rejected.len();
    }
    Ok(())
}

/// B5: the one guard the later sync code must call before the first sync
/// and before any replacement of the local vault. Refuses unless a verified
/// backup from THIS vault exists, still verifies standalone against its
/// verification record (which also detects a cut-off or changed backup
/// file), AND contains every op now in the live vault — otherwise
/// [`ApiError::NewBackupNeeded`]: a backup from before the latest edits
/// would let the first sync run although newer items are in no backup
/// (B4). Nothing calls sync yet, so this function is only tested here.
pub fn require_verified_backup(state: &AppState) -> Result<(), ApiError> {
    let (session, account_key) = session_and_key(state)?;
    let db_path = state.home.join("studge.db");
    if !db_path.is_file() {
        return Err(ApiError::VaultFileMissing);
    }
    let live = SqliteStore::open_existing(&db_path).map_err(ApiError::from)?;
    let raw = live
        .get_meta(&verified_backup_meta_key(&session.vault_id))
        .map_err(ApiError::from)?
        .ok_or(ApiError::NoVerifiedBackup)?;
    let record: VerificationRecord =
        serde_json::from_slice(&raw).map_err(|_| ApiError::BackupVerificationFailed)?;
    let path =
        backup_path(&state.home, &record.file_name).map_err(|_| ApiError::NoVerifiedBackup)?;

    // Re-verify standalone on a working copy (an older schema may need to
    // migrate there; the original file is never modified) and compare
    // against the RECORD — not the live vault, which may have moved on
    // since the backup was made.
    let work_path = state.home.join(unique_name(".studge-guard-", ".tmp")?);
    let result = (|| -> Result<(), ApiError> {
        std::fs::copy(&path, &work_path).map_err(|_| ApiError::Internal)?;
        let working = match SqliteStore::open_existing(&work_path) {
            Ok(store) => store,
            Err(studge_core::CoreError::UnsupportedSchemaVersion) => {
                return Err(ApiError::BackupSchemaUnsupported)
            }
            Err(_) => return Err(ApiError::BackupVerificationFailed),
        };
        working
            .integrity_check()
            .map_err(|_| ApiError::BackupVerificationFailed)?;
        let verified = verify_store_with_session(&working, &session, &account_key)?;
        let heads: Vec<String> = verified.heads.iter().map(|h| hex(h)).collect();
        let local_head = verified.local_head.map(|h| hex(&h));
        let orphan_hex: Vec<String> = verified.orphan_ops.iter().map(|h| hex(h)).collect();
        if verified.item_count != record.item_count
            || verified.op_count != record.op_count
            || verified.lamport_max != record.lamport_max
            || heads != record.heads
            || local_head != record.local_head
            || orphan_hex != record.orphan_ops
        {
            return Err(ApiError::BackupVerificationFailed);
        }
        // B4: the recorded backup must contain EVERY op that is in the live
        // vault now — otherwise a new backup is needed before the guarded
        // operation.
        let op_hashes =
            |store: &SqliteStore| -> Result<std::collections::BTreeSet<OpHash>, ApiError> {
                store
                    .list_ops(&session.vault_id)
                    .map_err(ApiError::from)?
                    .iter()
                    .map(|op| op.hash().map_err(ApiError::from))
                    .collect()
            };
        let live_ops = op_hashes(&live)?;
        let backup_ops = op_hashes(&working)?;
        if !live_ops.is_subset(&backup_ops) {
            return Err(ApiError::NewBackupNeeded);
        }
        Ok(())
    })();
    let _ = std::fs::remove_file(&work_path);
    result
}

#[cfg(all(test, feature = "test-keystore"))]
mod tests {
    use super::*;
    use crate::api::TEST_ENV_LOCK as ENV_LOCK;
    use crate::api::{add_item, init, list, lock, recovery_kit_confirm, unlock};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    /// Shared save results of the writer thread in the B1 restore tests.
    type SaveResults = Arc<Mutex<Vec<(String, Result<(), ApiError>)>>>;

    /// Run-time-built test password (CodeQL: no credential literals).
    fn pw() -> String {
        ["pw"; 6].join("-")
    }

    /// Run-time-built dummy account/vault id (CodeQL: no credential
    /// literals). The classify_present_vault refusal tests return at the
    /// open or the bundle read, before the id is ever used.
    fn dummy_id(seed: u8) -> [u8; 16] {
        std::array::from_fn(|i| seed.wrapping_add((i as u8).wrapping_mul(31)))
    }

    /// Run-time-built dummy Secret Key hex (CodeQL: no credential
    /// literals); never decoded on the refusal paths under test.
    fn dummy_secret_key_hex() -> String {
        ["ab"; 32].join("")
    }

    fn login_input(title: &str, password: &str) -> ItemInput {
        ItemInput {
            kind: "login".to_string(),
            fields: vec![
                ("title".to_string(), title.to_string()),
                ("username".to_string(), "user@demo.example".to_string()),
                ("password".to_string(), password.to_string()),
            ],
            urls: vec!["https://demo.example".to_string()],
            tags: vec!["demo".to_string()],
            favourite: false,
        }
    }

    /// A fresh home with an initialised, unlocked account, the recovery kit
    /// confirmed and one login item per title added.
    fn unlocked_home(titles: &[&str]) -> (tempfile::TempDir, AppState) {
        let (dir, state, _sk) = unlocked_home_with_kit(titles);
        (dir, state)
    }

    /// Like [`unlocked_home`] but also returns the one-time Secret Key from
    /// init (needed by the B4 no-openable-vault restore path tests).
    fn unlocked_home_with_kit(titles: &[&str]) -> (tempfile::TempDir, AppState, String) {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        std::env::set_var("STUDGE_HOME", &home);
        let state = AppState::new(home);
        let init_info = init(&state, &pw()).expect("init");
        unlock(&state, &pw()).expect("unlock");
        recovery_kit_confirm(&state).expect("confirm kit");
        for (i, title) in titles.iter().enumerate() {
            add_item(&state, login_input(title, &format!("{}-{i}", pw()))).expect("add item");
        }
        (dir, state, init_info.secret_key)
    }

    fn vault_id_of(state: &AppState) -> [u8; 16] {
        let cfg = read_config(&state.home).expect("cfg");
        let id = cfg
            .get("vault_id")
            .and_then(|v| v.as_str())
            .expect("vault id");
        hex_decode(id)
            .expect("decode")
            .try_into()
            .expect("16 bytes")
    }

    fn sorted_titles(state: &AppState) -> Vec<String> {
        let mut titles: Vec<String> = list(state)
            .expect("list")
            .iter()
            .map(|i| i.title.clone())
            .collect();
        titles.sort();
        titles
    }

    /// The sorted item titles inside an arbitrary vault file (a kept copy),
    /// verified with the session's keys — the file must be a readable vault
    /// of this account.
    fn titles_in_file(state: &AppState, path: &Path) -> Vec<String> {
        let (session, account_key) = session_and_key(state).expect("session");
        let aid: [u8; 16] = hex_decode(&session.account_id_hex)
            .expect("aid")
            .try_into()
            .expect("16");
        let store = SqliteStore::open_read_only(path).expect("open file");
        let bundle = store.get_bundle(&aid).expect("bundle").expect("present");
        let devices = studge_core::account::device_registry_from_bundle(&account_key, &bundle)
            .expect("devices");
        let (dag, rejected, _) = load_dag(&store, session.vault_id, &devices).expect("dag");
        assert!(rejected.is_empty(), "no rejected ops in the file");
        let ring = studge_core::oplog::load_vault_keyring_readonly(
            &store,
            &account_key,
            &session.vault_id,
            &dag,
        )
        .expect("ring");
        let materialised = materialise(&dag, &ring).expect("materialise");
        let mut titles: Vec<String> = materialised
            .items()
            .map(|i| i.field("title").unwrap_or("").to_string())
            .collect();
        titles.sort();
        titles
    }

    /// B1/B2: the required recovery-kit-confirmed input is enforced.
    #[test]
    fn backup_requires_the_confirmed_recovery_kit() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        std::env::set_var("STUDGE_HOME", &home);
        let state = AppState::new(home);
        init(&state, &pw()).expect("init");
        unlock(&state, &pw()).expect("unlock");
        assert_eq!(
            create_verified_backup(&state),
            Err(ApiError::RecoveryKitNotConfirmed)
        );
        recovery_kit_confirm(&state).expect("confirm");
        assert!(create_verified_backup(&state).is_ok());
    }

    /// B1/B2/B3: a backup restores over a vault that moved on; the present
    /// vault is kept as a verified second file that still holds the items
    /// added after the backup.
    #[test]
    fn backup_and_restore_round_trip_keeps_the_present_vault() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha", "Beta"]);
        let info = create_verified_backup(&state).expect("backup");
        add_item(&state, login_input("Gamma", &pw())).expect("add gamma");
        assert_eq!(list(&state).expect("list").len(), 3);

        let restored = restore_verified_backup(&state, &info.file_name).expect("restore");
        assert_eq!(restored.restored_from, info.file_name);
        assert_eq!(restored.item_count, 2);
        assert_eq!(restored.kept_copy_method, KeptCopyMethod::SnapshotVerified);
        assert_eq!(restored.server_head, ServerHeadStatus::NoneExisted);
        assert_eq!(sorted_titles(&state), vec!["Alpha", "Beta"]);
        // The present vault was kept as a second file, never deleted — and
        // it still holds the item added after the backup (B1: a save before
        // the restore lock is in the kept copy).
        let kept = state.home.join(&restored.kept_present_vault_as);
        assert!(kept.is_file());
        assert_eq!(
            titles_in_file(&state, &kept),
            vec!["Alpha", "Beta", "Gamma"]
        );
        // The guard passes after a restore: the record was written and the
        // restored vault contains exactly the backup's ops (B4).
        require_verified_backup(&state).expect("guard");
        // And the restored vault survives a re-unlock.
        lock(&state);
        unlock(&state, &pw()).expect("re-unlock");
        assert_eq!(sorted_titles(&state), vec!["Alpha", "Beta"]);
    }

    /// B1/B6: the backup file contains no item text, password, URL or master
    /// password in plain form.
    #[test]
    fn backup_file_contains_no_plaintext() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let secret_pw = format!("{}-item-secret", pw());
        let (_dir, state) = unlocked_home(&["PlaintextTitle"]);
        add_item(&state, login_input("PlaintextTitle", &secret_pw)).expect("add");
        let info = create_verified_backup(&state).expect("backup");
        let bytes = std::fs::read(state.home.join(&info.file_name)).expect("read backup");
        let haystack = String::from_utf8_lossy(&bytes);
        let master = pw();
        let needles = [
            "PlaintextTitle",
            secret_pw.as_str(),
            "user@demo.example",
            "demo.example",
            master.as_str(),
        ];
        for needle in needles {
            assert!(!haystack.contains(needle), "the backup leaked {needle:?}");
        }
    }

    /// B1: a second backup never overwrites the first file.
    #[test]
    fn a_second_backup_never_overwrites_the_first() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha"]);
        let first = create_verified_backup(&state).expect("first");
        let first_bytes = std::fs::read(state.home.join(&first.file_name)).expect("read first");
        let second = create_verified_backup(&state).expect("second");
        assert_ne!(first.file_name, second.file_name);
        assert_eq!(
            std::fs::read(state.home.join(&first.file_name)).expect("read first again"),
            first_bytes,
            "the first backup file is untouched"
        );
        assert!(state.home.join(&second.file_name).is_file());
    }

    /// B1/B6: a write during the backup still yields one consistent, verified
    /// snapshot (SQLite re-copies a source that changed mid-backup).
    #[test]
    fn a_write_during_the_backup_yields_a_consistent_verified_snapshot() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha"]);
        // Pad the live DB past one 64-page backup step so the backup takes
        // several steps and the hook actually runs between them (a tiny
        // vault finishes in a single step).
        {
            let mut store = SqliteStore::open(&state.home.join("studge.db")).expect("live");
            let pad = vec![0xABu8; 300_000];
            store.put_meta("pad", &pad).expect("pad");
        }
        let mut wrote = false;
        let info = create_verified_backup_inner(
            &state,
            &mut || {
                if !wrote {
                    wrote = true;
                    // A concurrent write through the normal API, mid-backup.
                    add_item(&state, login_input("Beta", &pw())).expect("mid-backup write");
                }
            },
            &mut || {},
            false,
        )
        .expect("backup with a concurrent write");
        assert!(wrote, "the hook ran between backup steps");
        // The snapshot includes the write and matches the live vault.
        assert_eq!(info.item_count, 2);
        assert_eq!(info.item_count, list(&state).expect("list").len());
        // It verifies standalone through the guard.
        require_verified_backup(&state).expect("guard");
    }

    /// B2/B6: if the live vault moves on between the snapshot and the
    /// check, the backup is refused, no record is written and no unverified
    /// file is left behind.
    #[test]
    fn a_backup_that_no_longer_matches_the_live_vault_is_refused() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha"]);
        let mut moved = false;
        let result = create_verified_backup_inner(
            &state,
            &mut || {},
            &mut || {
                if !moved {
                    moved = true;
                    add_item(&state, login_input("Beta", &pw())).expect("add");
                }
            },
            false,
        );
        assert_eq!(result, Err(ApiError::BackupVerificationFailed));
        assert_eq!(
            require_verified_backup(&state),
            Err(ApiError::NoVerifiedBackup)
        );
        let leftovers: Vec<_> = std::fs::read_dir(&state.home)
            .expect("read dir")
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(BACKUP_FILE_PREFIX)
            })
            .collect();
        assert!(
            leftovers.is_empty(),
            "no unverified backup file left behind"
        );
        assert_eq!(list(&state).expect("list").len(), 2);
    }

    /// B3/B6: a cut-off backup file is refused and the present vault stays
    /// usable.
    #[test]
    fn restore_refuses_a_cut_off_backup_and_keeps_the_present_vault() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha", "Beta"]);
        let info = create_verified_backup(&state).expect("backup");
        let path = state.home.join(&info.file_name);
        let len = std::fs::metadata(&path).expect("meta").len();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open")
            .set_len(len / 2)
            .expect("truncate");
        assert_eq!(
            restore_verified_backup(&state, &info.file_name),
            Err(ApiError::BackupVerificationFailed)
        );
        assert_eq!(list(&state).expect("list").len(), 2);
        lock(&state);
        unlock(&state, &pw()).expect("re-unlock");
        assert_eq!(list(&state).expect("list").len(), 2);
    }

    /// B3/B6: a changed backup file (one flipped byte inside the signed
    /// local head) is refused and the present vault stays usable.
    #[test]
    fn restore_refuses_a_changed_backup_and_keeps_the_present_vault() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha"]);
        let info = create_verified_backup(&state).expect("backup");
        let path = state.home.join(&info.file_name);
        let head_bytes = {
            let store = SqliteStore::open(&state.home.join("studge.db")).expect("live");
            store
                .get_head(&vault_id_of(&state))
                .expect("head")
                .expect("present")
                .to_cbor()
                .expect("cbor")
        };
        let mut bytes = std::fs::read(&path).expect("read backup");
        let offset = bytes
            .windows(head_bytes.len())
            .position(|w| w == head_bytes.as_slice())
            .expect("the signed head bytes are in the backup file");
        bytes[offset + head_bytes.len() / 2] ^= 0xFF;
        std::fs::write(&path, &bytes).expect("write back");
        assert_eq!(
            restore_verified_backup(&state, &info.file_name),
            Err(ApiError::BackupVerificationFailed)
        );
        assert_eq!(list(&state).expect("list").len(), 1);
    }

    /// B3/B6: a backup of a different account is refused.
    #[test]
    fn restore_refuses_a_backup_of_a_different_account() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir_a, state_a) = unlocked_home(&["Alpha"]);
        let info_a = create_verified_backup(&state_a).expect("backup a");
        // A second, independent account in another home.
        let dir_b = tempfile::tempdir().expect("tempdir b");
        let home_b = dir_b.path().join("home");
        std::env::set_var("STUDGE_HOME", &home_b);
        let state_b = AppState::new(home_b);
        init(&state_b, &pw()).expect("init b");
        unlock(&state_b, &pw()).expect("unlock b");
        recovery_kit_confirm(&state_b).expect("confirm b");
        std::fs::copy(
            state_a.home.join(&info_a.file_name),
            state_b.home.join(&info_a.file_name),
        )
        .expect("copy backup into b's home");
        assert_eq!(
            restore_verified_backup(&state_b, &info_a.file_name),
            Err(ApiError::BackupAccountMismatch)
        );
        // B's present vault is untouched and usable.
        assert_eq!(list(&state_b).expect("list b").len(), 0);
        lock(&state_b);
        unlock(&state_b, &pw()).expect("re-unlock b");
    }

    /// B3/B6: a backup file containing a different vault's data is refused.
    #[test]
    fn restore_refuses_a_backup_containing_a_different_vault() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha"]);
        let info = create_verified_backup(&state).expect("backup");
        let path = state.home.join(&info.file_name);
        {
            let (session, _) = session_and_key(&state).expect("session");
            let other_vault = [0x77; 16];
            let item_id = [0x42; 16];
            let payload =
                Op::seal_payload(&session.vk, &other_vault, &item_id, OpKind::Create, b"x")
                    .expect("seal");
            let op = Op::new(
                other_vault,
                [9u8; 16],
                vec![],
                1,
                session.device_id,
                Timestamp::now().expect("now"),
                OpKind::Create,
                Some(item_id),
                payload,
                studge_core::crypto::keys::vault_key_id(&session.vk, &other_vault),
            )
            .expect("op")
            .sign(&session.device_key())
            .expect("sign");
            let mut store = SqliteStore::open(&path).expect("open backup");
            store.put_op(&op).expect("put foreign op");
        }
        assert_eq!(
            restore_verified_backup(&state, &info.file_name),
            Err(ApiError::BackupAccountMismatch)
        );
        assert_eq!(list(&state).expect("list").len(), 1);
    }

    /// B2 (2026-12-30c): a vault that already carries an orphan op (an op
    /// whose parents are missing — the shape the pre-guard writers left
    /// after a restore) must not block backups forever. The backup completes,
    /// the orphan is reported by id only, and it is never dropped or deleted:
    /// it stays in the live vault and inside the backup file.
    #[test]
    fn backup_reports_orphan_ops_and_still_completes() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha"]);
        let (session, _ak) = session_and_key(&state).expect("session");

        // Inject an orphan op into the LIVE vault: signed by this device
        // (so the only thing wrong with it is the missing parent), sealed
        // with the vault key, parent existing nowhere. Raw SQL, because the
        // store guard (B1) now refuses exactly this write — the damage being
        // simulated is what pre-guard writers left behind.
        let orphan = {
            let item_id = [0x99u8; 16];
            let envelope = Op::seal_payload(
                &session.vk,
                &session.vault_id,
                &item_id,
                OpKind::Create,
                b"orphan",
            )
            .expect("seal");
            Op::new(
                session.vault_id,
                [0x98u8; 16],
                vec![[0xEE; 32]],
                99,
                session.device_id,
                Timestamp::now().expect("now"),
                OpKind::Create,
                Some(item_id),
                envelope,
                studge_core::crypto::keys::vault_key_id(&session.vk, &session.vault_id),
            )
            .expect("op")
            .sign(&session.device_key())
            .expect("sign")
        };
        let orphan_hash = orphan.hash().expect("hash");
        {
            let conn = rusqlite::Connection::open(state.home.join("studge.db")).expect("open");
            conn.execute(
                "INSERT INTO ops (vault_id, hash, lamport, body) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![
                    session.vault_id.to_vec(),
                    orphan_hash.to_vec(),
                    99i64,
                    orphan.to_cbor().expect("cbor")
                ],
            )
            .expect("insert orphan");
        }

        // The backup completes and reports the orphan by id (hash hex only).
        let info = create_verified_backup(&state).expect("backup completes despite the orphan");
        assert_eq!(
            info.orphan_ops,
            vec![hex(&orphan_hash)],
            "the orphan op is reported by id"
        );

        // Never deleted from the live vault...
        let live = SqliteStore::open(&state.home.join("studge.db")).expect("open live");
        assert!(
            live.get_op(&session.vault_id, &orphan_hash)
                .expect("get")
                .is_some(),
            "the orphan stays in the live vault"
        );
        // ...and never dropped from the backup file either.
        let backup =
            SqliteStore::open_read_only(&state.home.join(&info.file_name)).expect("open backup");
        assert!(
            backup
                .get_op(&session.vault_id, &orphan_hash)
                .expect("get")
                .is_some(),
            "the orphan is preserved inside the backup file"
        );

        // Not blocked forever: a new item and a second backup still work.
        add_item(&state, login_input("Beta", &format!("{}-1", pw()))).expect("add item");
        let info2 = create_verified_backup(&state).expect("second backup");
        assert_eq!(info2.orphan_ops, vec![hex(&orphan_hash)]);
        assert_eq!(list(&state).expect("list").len(), 2);
    }

    // ── B4 (2026-12-30c): the no-openable-vault restore path ──────────────

    /// B4: with the vault file MISSING, the backup + master password +
    /// Secret Key restore it; the result states newest-ness is unproven and
    /// that any session was dropped; unlock afterwards reads the items.
    #[test]
    fn restore_without_vault_recovers_a_missing_vault_file() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha", "Beta"]);
        let info = create_verified_backup(&state).expect("backup");
        std::fs::remove_file(state.home.join("studge.db")).expect("remove vault");

        let restored = restore_backup_without_vault(&state, &info.file_name, &pw(), &sk, false)
            .expect("restore");
        assert_eq!(restored.restored_from, info.file_name);
        assert_eq!(restored.kept_present_vault_as, None, "no file existed");
        assert!(!restored.newest_proven, "newest-ness is unprovable");
        assert!(restored.session_dropped, "the session was dropped");
        assert_eq!(restored.item_count, 2);

        // Unlock afterwards reads the restored items.
        unlock(&state, &pw()).expect("unlock after restore");
        assert_eq!(sorted_titles(&state), vec!["Alpha", "Beta"]);
    }

    /// B4: with a GARBAGE vault file, the restore keeps a byte copy of it
    /// (named in the result), states newest-ness is unproven and the present
    /// pin unreadable, and unlock works afterwards.
    #[test]
    fn restore_without_vault_keeps_a_byte_copy_of_a_garbage_file() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha"]);
        let info = create_verified_backup(&state).expect("backup");
        lock(&state);
        let garbage = b"this is not a sqlite database at all";
        std::fs::write(state.home.join("studge.db"), garbage).expect("garbage");

        let restored = restore_backup_without_vault(&state, &info.file_name, &pw(), &sk, false)
            .expect("restore");
        let kept = restored
            .kept_present_vault_as
            .clone()
            .expect("a byte copy of the garbage file is kept");
        assert!(!restored.newest_proven);
        assert!(
            matches!(restored.server_head, ServerHeadStatus::LostUnreadable),
            "the present pin is unreadable: {restored:?}"
        );
        assert_eq!(
            std::fs::read(state.home.join(&kept)).expect("kept bytes"),
            garbage.to_vec(),
            "the kept copy is byte-for-byte the garbage file"
        );
        unlock(&state, &pw()).expect("unlock after restore");
        assert_eq!(sorted_titles(&state), vec!["Alpha"]);
    }

    /// B4: a TRUNCATED present file is unopenable, so the path proceeds and
    /// keeps a byte copy; unlock on the damaged file gives the clear
    /// VaultFileUnreadable error, never Internal.
    #[test]
    fn restore_without_vault_handles_a_truncated_present_file() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha"]);
        let info = create_verified_backup(&state).expect("backup");
        lock(&state);
        let db_path = state.home.join("studge.db");
        let len = std::fs::metadata(&db_path).expect("meta").len();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&db_path)
            .expect("open")
            .set_len(len / 2)
            .expect("truncate");

        // Unlock on the damaged file: a clear error, not Internal.
        assert_eq!(
            unlock(&state, &pw()),
            Err(ApiError::VaultFileUnreadable),
            "a damaged vault file must give a clear error, not Internal"
        );

        let restored = restore_backup_without_vault(&state, &info.file_name, &pw(), &sk, false)
            .expect("restore");
        assert!(restored.kept_present_vault_as.is_some());
        unlock(&state, &pw()).expect("unlock after restore");
        assert_eq!(sorted_titles(&state), vec!["Alpha"]);
    }

    /// B4: a wrong master password is refused with WrongCredentials and
    /// NOTHING changes — the present file is untouched and no kept copy is
    /// made (verification happens before any change).
    #[test]
    fn restore_without_vault_refuses_a_wrong_password() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha"]);
        let info = create_verified_backup(&state).expect("backup");
        lock(&state);
        let garbage = b"garbage present vault";
        std::fs::write(state.home.join("studge.db"), garbage).expect("garbage");
        let wrong_pw = format!("{}-wrong", pw());

        assert_eq!(
            restore_backup_without_vault(&state, &info.file_name, &wrong_pw, &sk, false),
            Err(ApiError::WrongCredentials)
        );
        assert_eq!(
            std::fs::read(state.home.join("studge.db")).expect("read"),
            garbage.to_vec(),
            "the present file is untouched"
        );
        assert!(
            std::fs::read_dir(&state.home)
                .expect("dir")
                .filter_map(|e| e.ok())
                .all(|e| !e
                    .file_name()
                    .to_string_lossy()
                    .starts_with("studge.db.pre-restore-")),
            "no kept copy was made before verification passed"
        );
    }

    /// B4: a wrong Secret Key is refused the same way.
    #[test]
    fn restore_without_vault_refuses_a_wrong_secret_key() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha"]);
        let info = create_verified_backup(&state).expect("backup");
        lock(&state);
        std::fs::remove_file(state.home.join("studge.db")).expect("remove vault");
        // A well-formed but wrong Secret Key: decode succeeds, unwrap fails.
        let wrong_sk = SecretKey::generate().expect("sk").encode();

        assert_eq!(
            restore_backup_without_vault(&state, &info.file_name, &pw(), &wrong_sk, false),
            Err(ApiError::WrongCredentials)
        );
        assert!(
            !state.home.join("studge.db").is_file(),
            "nothing was installed"
        );
        let _ = sk;
    }

    /// B4: a backup of ANOTHER account is refused with BackupAccountMismatch
    /// and the present file is untouched.
    #[test]
    fn restore_without_vault_refuses_another_accounts_backup() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir_a, state_a, sk_a) = unlocked_home_with_kit(&["Alpha"]);
        std::fs::remove_file(state_a.home.join("studge.db")).expect("remove vault a");
        // A second account in a second home (STUDGE_HOME switches; the lock
        // serializes tests, and we switch it back before using home A).
        let (_dir_b, state_b, _sk_b) = unlocked_home_with_kit(&["Beta"]);
        let info_b = create_verified_backup(&state_b).expect("backup b");
        std::fs::copy(
            state_b.home.join(&info_b.file_name),
            state_a.home.join(&info_b.file_name),
        )
        .expect("copy b backup into a home");
        std::env::set_var("STUDGE_HOME", &state_a.home);

        assert_eq!(
            restore_backup_without_vault(&state_a, &info_b.file_name, &pw(), &sk_a, false),
            Err(ApiError::BackupAccountMismatch)
        );
        assert!(
            !state_a.home.join("studge.db").is_file(),
            "nothing was installed"
        );
    }

    /// B4: a changed backup file (one flipped byte) is refused and the
    /// present file is untouched.
    #[test]
    fn restore_without_vault_refuses_a_changed_backup_file() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha"]);
        let info = create_verified_backup(&state).expect("backup");
        lock(&state);
        std::fs::remove_file(state.home.join("studge.db")).expect("remove vault");
        let path = state.home.join(&info.file_name);
        let mut bytes = std::fs::read(&path).expect("read backup");
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xFF;
        std::fs::write(&path, &bytes).expect("write back");

        assert_eq!(
            restore_backup_without_vault(&state, &info.file_name, &pw(), &sk, false),
            Err(ApiError::BackupVerificationFailed)
        );
        assert!(!state.home.join("studge.db").is_file(), "nothing installed");
    }

    /// B4: the path refuses when the present vault file can still be opened
    /// — the normal (unlocked) restore is the right tool there.
    #[test]
    fn restore_without_vault_refuses_an_openable_present_vault() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha"]);
        let info = create_verified_backup(&state).expect("backup");
        let before = std::fs::read(state.home.join("studge.db")).expect("read");

        assert_eq!(
            restore_backup_without_vault(&state, &info.file_name, &pw(), &sk, false),
            Err(ApiError::PresentVaultOpenable)
        );
        assert_eq!(
            std::fs::read(state.home.join("studge.db")).expect("read"),
            before,
            "the openable present vault is untouched"
        );
    }

    /// B4: power loss at every step leaves a consistent state — either the
    /// old state fully intact or the new vault fully in place, never a
    /// partial file — and a clean run afterwards succeeds.
    #[test]
    fn restore_without_vault_power_loss_at_each_step_leaves_a_consistent_state() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for step in 1..=9usize {
            let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha"]);
            let info = create_verified_backup(&state).expect("backup");
            lock(&state);
            std::fs::remove_file(state.home.join("studge.db")).expect("remove vault");

            let result =
                restore_without_vault_inner(&state, &info.file_name, &pw(), &sk, Some(step), false);
            assert!(result.is_err(), "step {step} must fail when injected");
            let db_path = state.home.join("studge.db");
            if step <= 8 {
                // Before the rename: the vault file is still missing.
                assert!(
                    !db_path.is_file(),
                    "step {step}: no partial vault file may exist"
                );
            } else {
                // After the rename: the new vault is complete and verifies.
                let store = SqliteStore::open_read_only(&db_path).expect("open installed");
                store.integrity_check().expect("integrity");
                assert!(
                    store.count_ops(&vault_id_of(&state)).expect("count") > 0,
                    "step {step}: the installed vault is complete"
                );
            }
        }
        // A clean run afterwards succeeds.
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha"]);
        let info = create_verified_backup(&state).expect("backup");
        lock(&state);
        std::fs::remove_file(state.home.join("studge.db")).expect("remove vault");
        restore_backup_without_vault(&state, &info.file_name, &pw(), &sk, false)
            .expect("clean restore");
        unlock(&state, &pw()).expect("unlock");
        assert_eq!(sorted_titles(&state), vec!["Alpha"]);
    }

    /// B4: unlock on a vault file written by a NEWER version gives the clear
    /// VaultFileNewerSchema error, not Internal.
    #[test]
    fn unlock_gives_a_clear_error_for_a_newer_schema_vault_file() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, _sk) = unlocked_home_with_kit(&["Alpha"]);
        lock(&state);
        {
            let conn = rusqlite::Connection::open(state.home.join("studge.db")).expect("open");
            conn.execute(
                "UPDATE meta SET value = ?1 WHERE key = ?2",
                rusqlite::params![
                    99u32.to_be_bytes().to_vec(),
                    studge_core::storage::META_SCHEMA_VERSION
                ],
            )
            .expect("bump schema");
        }
        assert_eq!(
            unlock(&state, &pw()),
            Err(ApiError::VaultFileNewerSchema),
            "a newer-schema vault file must give a clear error, not Internal"
        );
    }

    /// B4: init refuses when the config already names an account — creating
    /// a new account would orphan the existing vault. The config and the
    /// store stay untouched, and the original account still unlocks.
    #[test]
    fn init_refuses_when_the_config_already_names_an_account() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha"]);
        lock(&state);
        let cfg_before = std::fs::read(state.home.join("config.json")).expect("cfg");

        assert!(
            matches!(init(&state, &pw()), Err(ApiError::AccountExists)),
            "init must refuse when the config already names an account"
        );
        assert_eq!(
            std::fs::read(state.home.join("config.json")).expect("cfg"),
            cfg_before,
            "the config is untouched"
        );
        // The original account still unlocks with its own credentials.
        unlock(&state, &pw()).expect("unlock original");
        assert_eq!(sorted_titles(&state), vec!["Alpha"]);
        let _ = sk;
    }

    /// B3/B6: an older-schema backup upgrades on restore; a newer-schema one
    /// is refused.
    #[test]
    fn restore_upgrades_an_older_schema_and_refuses_a_newer_one() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha", "Beta"]);
        let info = create_verified_backup(&state).expect("backup");

        // (a) A NEWER schema is refused.
        let newer_path = state
            .home
            .join(unique_name(BACKUP_FILE_PREFIX, BACKUP_FILE_SUFFIX).expect("name"));
        std::fs::copy(state.home.join(&info.file_name), &newer_path).expect("copy");
        {
            let conn = rusqlite::Connection::open(&newer_path).expect("open");
            conn.execute(
                "UPDATE meta SET value = ?1 WHERE key = ?2",
                rusqlite::params![
                    99u32.to_be_bytes().to_vec(),
                    studge_core::storage::META_SCHEMA_VERSION
                ],
            )
            .expect("stamp");
        }
        let newer_name = newer_path
            .file_name()
            .expect("name")
            .to_string_lossy()
            .into_owned();
        assert_eq!(
            restore_verified_backup(&state, &newer_name),
            Err(ApiError::BackupSchemaUnsupported)
        );
        assert_eq!(list(&state).expect("list").len(), 2);

        // (b) An OLDER (v2-layout) schema upgrades and restores.
        let older_path = state
            .home
            .join(unique_name(BACKUP_FILE_PREFIX, BACKUP_FILE_SUFFIX).expect("name"));
        std::fs::copy(state.home.join(&info.file_name), &older_path).expect("copy");
        {
            let conn = rusqlite::Connection::open(&older_path).expect("open");
            conn.execute_batch(
                "ALTER TABLE vault_keys RENAME TO vault_keys_v3;
                 CREATE TABLE vault_keys (vault_id BLOB PRIMARY KEY, envelope BLOB NOT NULL) STRICT;
                 INSERT INTO vault_keys (vault_id, envelope) SELECT vault_id, envelope FROM vault_keys_v3;
                 DROP TABLE vault_keys_v3;",
            )
            .expect("v2 layout");
            conn.execute(
                "UPDATE meta SET value = ?1 WHERE key = ?2",
                rusqlite::params![
                    2u32.to_be_bytes().to_vec(),
                    studge_core::storage::META_SCHEMA_VERSION
                ],
            )
            .expect("stamp v2");
        }
        let older_name = older_path
            .file_name()
            .expect("name")
            .to_string_lossy()
            .into_owned();
        let restored = restore_verified_backup(&state, &older_name).expect("restore older");
        assert_eq!(restored.item_count, 2);
        assert_eq!(sorted_titles(&state), vec!["Alpha", "Beta"]);
        // The restored vault is now the current schema and re-unlocks.
        {
            let store = SqliteStore::open(&state.home.join("studge.db")).expect("open");
            assert_eq!(
                store.schema_version().expect("schema"),
                studge_core::storage::SCHEMA_VERSION
            );
        }
        lock(&state);
        unlock(&state, &pw()).expect("re-unlock");
        assert_eq!(sorted_titles(&state), vec!["Alpha", "Beta"]);
    }

    /// B4/B6: a restore keeps the newest known server head separate from the
    /// local head. The restored client holds only the RESTORED history plus
    /// the preserved pin — the kept file is not what a restored client
    /// uses. Detection of an old server against that state is tested against
    /// the real SyncEngine in core (b5_restored_client_*).
    #[test]
    fn server_rollback_after_a_restore_is_still_detected() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha"]);
        let (session, account_key) = session_and_key(&state).expect("session");
        let device_key = session.device_key();
        let vault_id = vault_id_of(&state);
        let heads_v1 = {
            let (_, ctx) = open_vault(&state).expect("open vault");
            ctx.dag.heads()
        };
        let info = create_verified_backup(&state).expect("backup");
        // The vault moves on: a second op, tips [hB].
        add_item(&state, login_input("Beta", &pw())).expect("add beta");
        let (heads_v2, op_count_v2, lamport_v2) = {
            let (_, ctx) = open_vault(&state).expect("open vault");
            (ctx.dag.heads(), ctx.dag.len() as u64, ctx.dag.lamport_max())
        };
        // The newest server head this client has seen and pinned.
        let pin_v2 = VaultHead::create(
            &device_key,
            vault_id,
            session.device_id,
            heads_v2.clone(),
            op_count_v2,
            lamport_v2,
            Timestamp::now().expect("now"),
        )
        .expect("pin head");
        {
            let mut store = SqliteStore::open(&state.home.join("studge.db")).expect("live");
            let mut record = store
                .get_sync_state(&vault_id)
                .expect("sync")
                .unwrap_or_default();
            record.pinned_head = Some(pin_v2.clone());
            store.put_sync_state(&vault_id, &record).expect("pin");
        }

        // Restore the backup: the newer server head must survive it.
        let restored = restore_verified_backup(&state, &info.file_name).expect("restore");
        assert_eq!(restored.server_head, ServerHeadStatus::Kept);
        {
            let store = SqliteStore::open(&state.home.join("studge.db")).expect("restored");
            let record = store
                .get_sync_state(&vault_id)
                .expect("sync")
                .expect("record");
            let pin = record.pinned_head.expect("pin kept");
            assert_eq!(
                pin.hash().expect("hash"),
                pin_v2.hash().expect("hash"),
                "the newest known server head survived the restore"
            );
            // Separate from the local head: the local head is the backup's
            // own (one op), the pin names the newer history (two ops).
            let local = store
                .get_head(&vault_id)
                .expect("head")
                .expect("local head");
            assert_eq!(local.op_count(), 1);
            assert_eq!(pin.op_count(), 2);
            // The restored client's DAG holds only the RESTORED history —
            // not the kept file's.
            let aid: [u8; 16] = hex_decode(&session.account_id_hex)
                .expect("aid")
                .try_into()
                .expect("16");
            let bundle = store.get_bundle(&aid).expect("bundle").expect("present");
            let devices = studge_core::account::device_registry_from_bundle(&account_key, &bundle)
                .expect("devices");
            let (dag, rejected, _) = load_dag(&store, vault_id, &devices).expect("dag");
            assert!(rejected.is_empty());
            assert_eq!(
                dag.len(),
                1,
                "the restored client holds the restored history"
            );
            assert!(heads_v1.iter().all(|h| dag.has(h)));
        }
    }

    /// B5/B4: the guard refuses without a verified backup, passes with one,
    /// demands a NEW backup once the live vault has moved on (the backup must
    /// contain every op now in the live vault), and still detects a cut-off
    /// backup file.
    #[test]
    fn guard_refuses_without_a_backup_and_detects_a_changed_file() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha"]);
        assert_eq!(
            require_verified_backup(&state),
            Err(ApiError::NoVerifiedBackup)
        );
        let info = create_verified_backup(&state).expect("backup");
        require_verified_backup(&state).expect("guard passes with a fresh backup");
        // B4: the live vault moves on — the recorded backup no longer
        // contains every op, so a new backup is needed (it no longer
        // silently passes).
        add_item(&state, login_input("Beta", &pw())).expect("add");
        assert_eq!(
            require_verified_backup(&state),
            Err(ApiError::NewBackupNeeded)
        );
        // A new backup satisfies the guard again.
        let info2 = create_verified_backup(&state).expect("second backup");
        require_verified_backup(&state).expect("guard passes after a new backup");
        // A cut-off backup file is still detected as tampering.
        let path = state.home.join(&info2.file_name);
        let len = std::fs::metadata(&path).expect("meta").len();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open")
            .set_len(len / 2)
            .expect("truncate");
        assert_eq!(
            require_verified_backup(&state),
            Err(ApiError::BackupVerificationFailed)
        );
        let _ = info;
    }

    /// B3/B6: a failure injected at every restore step leaves the present
    /// vault usable — it still opens, unlocks and holds all its items.
    /// Steps after the overwrite exercise the rollback path. Step 13 (the
    /// session refresh after a FINISHED restore) has different semantics —
    /// the restore completed — and is covered by
    /// restore_reports_restored_unlock_again_when_the_session_refresh_fails.
    #[test]
    fn a_failure_at_every_restore_step_leaves_the_present_vault_usable() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for step in 1..=12usize {
            let (_dir, state) = unlocked_home(&["Alpha", "Beta"]);
            let info = create_verified_backup(&state).expect("backup");
            add_item(&state, login_input("Gamma", &pw())).expect("add gamma");
            let result = restore_inner(
                &state,
                &info.file_name,
                Some(step),
                &mut || {},
                SimFull::None,
            );
            assert!(result.is_err(), "step {step} must fail when injected");
            assert_eq!(
                list(&state).expect("list").len(),
                3,
                "step {step}: the present vault keeps all its items"
            );
            lock(&state);
            unlock(&state, &pw()).expect("re-unlock");
            assert_eq!(
                list(&state).expect("list").len(),
                3,
                "step {step}: the present vault re-unlocks with all items"
            );
        }
    }

    /// B5 (2026-12-30c): when the session refresh fails AFTER the restore
    /// finished (overwrite + post-verify succeeded), the error says the
    /// vault WAS restored and asks for a new unlock — and the session is
    /// locked. Pre-fix this returned the generic refresh error and left the
    /// stale session in place, reading as "the restore failed".
    #[test]
    fn restore_reports_restored_unlock_again_when_the_session_refresh_fails() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha", "Beta"]);
        let info = create_verified_backup(&state).expect("backup");
        add_item(&state, login_input("Gamma", &pw())).expect("add gamma");
        // Step 13 = the session refresh after the finished restore.
        let result = restore_inner(&state, &info.file_name, Some(13), &mut || {}, SimFull::None);
        match result {
            Err(ApiError::RestoredUnlockAgain) => {}
            other => panic!("expected RestoredUnlockAgain, got {other:?}"),
        }
        // The session is locked ...
        assert!(
            state
                .session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_none(),
            "the session must be locked after a failed refresh"
        );
        // ... and the live vault IS the restored backup (Gamma is gone).
        unlock(&state, &pw()).expect("unlock against the restored vault");
        assert_eq!(sorted_titles(&state), vec!["Alpha", "Beta"]);
    }

    /// B3: names that are not plain backup files of this folder are refused
    /// (no path traversal — the frontend never chooses paths).
    #[test]
    fn restore_refuses_names_that_are_not_plain_backup_files() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha"]);
        for name in [
            "../studge.db",
            "studge.db",
            "/etc/passwd",
            "studge-backup-evil.txt",
            "..\\..\\x.db",
            "studge-backup-missing.db",
        ] {
            assert_eq!(
                restore_verified_backup(&state, name),
                Err(ApiError::BackupFileInvalid),
                "{name:?} must be refused"
            );
        }
        assert_eq!(list(&state).expect("list").len(), 1);
    }

    /// B6: nothing the backup code returns or errors with contains secret
    /// material — no password, item text, account or vault id.
    #[test]
    fn backup_messages_contain_no_secrets() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let secret_pw = format!("{}-item-secret", pw());
        let (_dir, state) = unlocked_home(&["Alpha"]);
        add_item(&state, login_input("Alpha", &secret_pw)).expect("add");
        let info = create_verified_backup(&state).expect("backup");
        let restored = restore_verified_backup(&state, &info.file_name).expect("restore");
        let cfg = read_config(&state.home).expect("cfg");
        let account_id = cfg
            .get("account_id")
            .and_then(|v| v.as_str())
            .expect("account")
            .to_string();
        let vault_id = cfg
            .get("vault_id")
            .and_then(|v| v.as_str())
            .expect("vault")
            .to_string();
        let rendered = format!(
            "{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}",
            info,
            restored,
            ApiError::BackupVerificationFailed,
            ApiError::NoVerifiedBackup,
            ApiError::RecoveryKitNotConfirmed,
            ApiError::BackupAccountMismatch,
            ApiError::VaultBusy,
            ApiError::StorageFull,
            ApiError::VaultFileMissing,
            ApiError::NewBackupNeeded,
            ApiError::RollbackFailed("studge.db.pre-restore-0000-deadbeef".to_string()),
            ApiError::PresentVaultUnreadable("studge.db.pre-restore-0000-deadbeef".to_string()),
        );
        let master = pw();
        for needle in [
            master.as_str(),
            secret_pw.as_str(),
            "Alpha",
            account_id.as_str(),
            vault_id.as_str(),
            "user@demo.example",
        ] {
            assert!(!rendered.contains(needle), "a message leaked {needle:?}");
        }
    }

    // ── B1: a save during a restore is never lost ──────────────────────────

    /// B1: the founder's exact reproduce point — a save between the kept
    /// copy and the overwrite. It must be REFUSED with the clear busy error,
    /// never silently lost; the save made before the restore is in the kept
    /// copy.
    #[test]
    fn a_save_between_kept_copy_and_overwrite_is_refused_clearly() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha", "Beta"]);
        let info = create_verified_backup(&state).expect("backup");
        add_item(&state, login_input("Gamma", &pw())).expect("add gamma");
        let mut save_result = None;
        let restored = restore_inner(
            &state,
            &info.file_name,
            None,
            &mut || {
                save_result = Some(add_item(&state, login_input("Delta", &pw())));
            },
            SimFull::None,
        )
        .expect("restore");
        // The save at the exact reproduce point was refused with the clear
        // error — not silently lost.
        assert_eq!(save_result, Some(Err(ApiError::VaultBusy)));
        // The active vault is the backup's content; the kept copy holds the
        // present vault including the pre-restore save. Delta is nowhere —
        // but the user was told.
        assert_eq!(sorted_titles(&state), vec!["Alpha", "Beta"]);
        assert_eq!(
            titles_in_file(&state, &state.home.join(&restored.kept_present_vault_as)),
            vec!["Alpha", "Beta", "Gamma"]
        );
    }

    /// B1: a thread saving items the whole time during a restore — every
    /// save either succeeds (and is then in the active vault or the kept
    /// copy) or is refused with the clear busy error. No successful save is
    /// ever in neither.
    #[test]
    fn saves_during_the_whole_restore_are_never_lost() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha"]);
        let info = create_verified_backup(&state).expect("backup");
        let stop = Arc::new(AtomicBool::new(false));
        let results: SaveResults = Arc::new(Mutex::new(Vec::new()));
        let mut restored_info = None;
        std::thread::scope(|scope| {
            let stop_thread = stop.clone();
            let results_thread = results.clone();
            let state_ref = &state;
            scope.spawn(move || {
                let mut i = 0u32;
                while !stop_thread.load(Ordering::Relaxed) {
                    i += 1;
                    let title = format!("T{i}");
                    let result = add_item(state_ref, login_input(&title, &pw())).map(|_| ());
                    results_thread
                        .lock()
                        .expect("results")
                        .push((title, result));
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            });
            restored_info = Some(
                restore_inner(
                    &state,
                    &info.file_name,
                    None,
                    // A window longer than the effective SQLite busy timeout
                    // (rusqlite requests 5 s; ~7 s measured on Windows), so a
                    // save attempted early in the window times out with the
                    // clear VaultBusy error while the lock is still held. A
                    // save attempted late in the window waits out the lock
                    // and lands in the active vault — both branches satisfy
                    // the B1 invariant, and the compare-and-swap guard in
                    // commit_sync_point refuses any stale writer.
                    &mut || std::thread::sleep(std::time::Duration::from_millis(9000)),
                    SimFull::None,
                )
                .expect("restore"),
            );
            stop.store(true, Ordering::Relaxed);
        });
        let restored = restored_info.expect("restored");
        let results = results.lock().expect("results");
        assert!(!results.is_empty(), "the saver thread ran");
        let active = sorted_titles(&state);
        let kept = titles_in_file(&state, &state.home.join(&restored.kept_present_vault_as));
        let mut refused = 0usize;
        let mut succeeded = 0usize;
        for (title, result) in results.iter() {
            match result {
                Ok(()) => {
                    succeeded += 1;
                    assert!(
                        active.contains(title) || kept.contains(title),
                        "a successful save ({title}) must be in the active vault or the kept copy"
                    );
                }
                Err(ApiError::VaultBusy) | Err(ApiError::VaultChangedUnderneath) => refused += 1,
                Err(other) => panic!("unexpected save error: {other:?}"),
            }
        }
        assert!(succeeded > 0, "saves before/after the window succeed");
        assert!(refused > 0, "saves during the window are refused");
        // No orphaned ops: every op in the active vault verifies into its
        // DAG (the compare-and-swap guard refused stale writers instead of
        // letting them attach to replaced history).
        let (_, ctx) = open_vault(&state).expect("open vault");
        assert!(
            ctx.rejected_ops.is_empty(),
            "no orphaned ops after the restore"
        );
    }

    /// Child entry point for the second-process test (run via current_exe):
    /// attempts writes to the vault database from a SECOND PROCESS while the
    /// parent holds the restore lock. Exit code 1 if any write succeeded.
    #[test]
    #[ignore]
    fn b1_second_process_writer_child() {
        let (Ok(db), Ok(ready), Ok(start), Ok(stop), Ok(report)) = (
            std::env::var("SP_CHILD_DB"),
            std::env::var("SP_CHILD_READY"),
            std::env::var("SP_CHILD_START"),
            std::env::var("SP_CHILD_STOP"),
            std::env::var("SP_CHILD_REPORT"),
        ) else {
            return;
        };
        let conn = rusqlite::Connection::open(&db).expect("child open");
        // Fail fast like a CLI that reports "database is locked" immediately
        // instead of waiting out rusqlite's default 5 s busy timeout.
        conn.busy_timeout(std::time::Duration::ZERO)
            .expect("busy timeout");
        std::fs::write(&ready, b"ready").expect("ready signal");
        // Wait for the parent's start signal (the lock is held from here).
        for _ in 0..1200 {
            if Path::new(&start).exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let mut refused = 0usize;
        let mut succeeded = 0usize;
        for _ in 0..4000 {
            if Path::new(&stop).exists() {
                break;
            }
            match conn.execute_batch("CREATE TABLE IF NOT EXISTS _sp_child_probe (x INTEGER)") {
                Ok(()) => {
                    succeeded += 1;
                    let _ = conn.execute_batch("DROP TABLE _sp_child_probe");
                }
                Err(_) => refused += 1,
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        std::fs::write(&report, format!("{refused} {succeeded}")).expect("report");
        if succeeded > 0 {
            std::process::exit(1);
        }
    }

    /// B1: a second PROCESS (what the CLI would be) cannot write to the vault
    /// during the restore's critical window — every attempt is refused at
    /// the OS file-lock level. The child signals ready, the parent opens the
    /// window inside the restore hook (lock held), and closes it before the
    /// lock is released, so no attempt can race the release.
    #[test]
    fn a_second_process_cannot_write_during_the_restore_window() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha", "Beta"]);
        let info = create_verified_backup(&state).expect("backup");
        let home = state.home.clone();
        let ready = home.join("sp-ready");
        let start = home.join("sp-start");
        let stop = home.join("sp-stop");
        let report = home.join("sp-report");
        let mut child = std::process::Command::new(std::env::current_exe().expect("exe"))
            .arg("api::backup::tests::b1_second_process_writer_child")
            .arg("--ignored")
            .arg("--exact")
            .arg("--nocapture")
            .env("SP_CHILD_DB", home.join("studge.db"))
            .env("SP_CHILD_READY", &ready)
            .env("SP_CHILD_START", &start)
            .env("SP_CHILD_STOP", &stop)
            .env("SP_CHILD_REPORT", &report)
            .spawn()
            .expect("spawn child");
        let restored = restore_inner(
            &state,
            &info.file_name,
            None,
            &mut || {
                // Wait for the child to be ready, then open the window —
                // all while the restore lock is held.
                for _ in 0..1200 {
                    if ready.exists() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                assert!(ready.exists(), "the child signalled ready");
                std::fs::write(&start, b"go").expect("start signal");
                std::thread::sleep(std::time::Duration::from_millis(600));
                std::fs::write(&stop, b"stop").expect("stop signal");
            },
            SimFull::None,
        )
        .expect("restore");
        let status = child.wait().expect("wait child");
        let report_text = std::fs::read_to_string(&report).expect("attempt report");
        let mut parts = report_text.split_whitespace();
        let refused: usize = parts
            .next()
            .and_then(|p| p.parse().ok())
            .expect("refused count");
        let succeeded: usize = parts
            .next()
            .and_then(|p| p.parse().ok())
            .expect("succeeded count");
        assert!(
            status.success(),
            "the second process must never write during the window (report: {report_text})"
        );
        assert!(
            refused > 0,
            "the child actually attempted writes during the window"
        );
        assert_eq!(succeeded, 0, "no second-process write succeeded");
        // The restore itself succeeded and the vault is usable.
        assert_eq!(restored.item_count, 2);
        assert_eq!(sorted_titles(&state), vec!["Alpha", "Beta"]);
    }

    /// B3 (2026-12-30c): the same second-process guarantee when the PRESENT
    /// vault is damaged. The damage is an op signed by a device the registry
    /// does not know (parentless, so B2's orphan tolerance does not apply —
    /// verification of the present vault still fails). Before the fix, the
    /// kept-copy fallback opened the live file through std::fs while the
    /// lock was held; on POSIX that close drops the process's fcntl locks
    /// on the file and a second process could write during the restore (its
    /// write was then lost). The fix never opens the live file through a
    /// second handle in the locked window: the kept copy is the snapshot
    /// made through the locked connection, reported as SnapshotUnverified.
    #[test]
    fn a_second_process_cannot_write_during_the_restore_of_a_damaged_vault() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha", "Beta"]);
        let info = create_verified_backup(&state).expect("backup");
        let (session, _ak) = session_and_key(&state).expect("session");

        // Damage the present vault: a valid-CBOR op signed by a device the
        // registry does not know, injected via raw SQL while no lock is held.
        let foreign = {
            let item_id = [0x97u8; 16];
            let envelope = Op::seal_payload(
                &session.vk,
                &session.vault_id,
                &item_id,
                OpKind::Create,
                b"foreign",
            )
            .expect("seal");
            Op::new(
                session.vault_id,
                [0x96u8; 16],
                vec![],
                1,
                [0x95u8; 16],
                Timestamp::now().expect("now"),
                OpKind::Create,
                Some(item_id),
                envelope,
                studge_core::crypto::keys::vault_key_id(&session.vk, &session.vault_id),
            )
            .expect("op")
            .sign(&SigningKeyPair::from_seed([0x94u8; 32]))
            .expect("sign")
        };
        {
            let conn = rusqlite::Connection::open(state.home.join("studge.db")).expect("open");
            conn.execute(
                "INSERT INTO ops (vault_id, hash, lamport, body) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![
                    session.vault_id.to_vec(),
                    foreign.hash().expect("hash").to_vec(),
                    1i64,
                    foreign.to_cbor().expect("cbor")
                ],
            )
            .expect("insert foreign op");
        }

        let home = state.home.clone();
        let ready = home.join("sp-ready");
        let start = home.join("sp-start");
        let stop = home.join("sp-stop");
        let report = home.join("sp-report");
        let mut child = std::process::Command::new(std::env::current_exe().expect("exe"))
            .arg("api::backup::tests::b1_second_process_writer_child")
            .arg("--ignored")
            .arg("--exact")
            .arg("--nocapture")
            .env("SP_CHILD_DB", home.join("studge.db"))
            .env("SP_CHILD_READY", &ready)
            .env("SP_CHILD_START", &start)
            .env("SP_CHILD_STOP", &stop)
            .env("SP_CHILD_REPORT", &report)
            .spawn()
            .expect("spawn child");
        let restored = restore_inner(
            &state,
            &info.file_name,
            None,
            &mut || {
                // Wait for the child to be ready, then open the window —
                // all while the restore lock is held.
                for _ in 0..1200 {
                    if ready.exists() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                assert!(ready.exists(), "the child signalled ready");
                std::fs::write(&start, b"go").expect("start signal");
                std::thread::sleep(std::time::Duration::from_millis(600));
                std::fs::write(&stop, b"stop").expect("stop signal");
            },
            SimFull::None,
        )
        .expect("restore completes with a damaged present vault");
        // The kept copy is the snapshot made through the locked connection —
        // never a std::fs byte copy of the live file (B3).
        assert_eq!(
            restored.kept_copy_method,
            KeptCopyMethod::SnapshotUnverified,
            "a damaged present vault keeps an UNVERIFIED snapshot, not a second-handle byte copy"
        );
        let status = child.wait().expect("wait child");
        let report_text = std::fs::read_to_string(&report).expect("attempt report");
        let mut parts = report_text.split_whitespace();
        let refused: usize = parts
            .next()
            .and_then(|p| p.parse().ok())
            .expect("refused count");
        let succeeded: usize = parts
            .next()
            .and_then(|p| p.parse().ok())
            .expect("succeeded count");
        assert!(
            status.success(),
            "the second process must never write during the window (report: {report_text})"
        );
        assert!(
            refused > 0,
            "the child actually attempted writes during the window"
        );
        assert_eq!(succeeded, 0, "no second-process write succeeded");
        // The restore itself succeeded and the vault is usable.
        assert_eq!(restored.item_count, 2);
        assert_eq!(sorted_titles(&state), vec!["Alpha", "Beta"]);
    }

    // ── B2: the kept copy ──────────────────────────────────────────────────

    /// B2/B3: a present vault too damaged for a verified snapshot still
    /// restores: the kept copy is the snapshot made through the locked
    /// connection (B3 — never a second-handle byte copy of the live file),
    /// the result says the content is NOT verified, and the damaged bytes
    /// are preserved in it.
    #[test]
    fn a_damaged_present_vault_keeps_an_unverified_snapshot_and_says_so() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha", "Beta"]);
        let info = create_verified_backup(&state).expect("backup");
        // Damage the present vault's signed local head (one flipped byte
        // inside the head CBOR): the vault still opens, but a verified
        // snapshot of it cannot pass verification.
        let db_path = state.home.join("studge.db");
        let head_bytes = {
            let store = SqliteStore::open(&db_path).expect("live");
            store
                .get_head(&vault_id_of(&state))
                .expect("head")
                .expect("present")
                .to_cbor()
                .expect("cbor")
        };
        let mut bytes = std::fs::read(&db_path).expect("read live");
        let offset = bytes
            .windows(head_bytes.len())
            .position(|w| w == head_bytes.as_slice())
            .expect("the signed head bytes are in the live file");
        bytes[offset + head_bytes.len() / 2] ^= 0xFF;
        std::fs::write(&db_path, &bytes).expect("write back");
        // The corrupted head bytes as they now lie in the live file.
        let mut corrupted_head = head_bytes.clone();
        corrupted_head[head_bytes.len() / 2] ^= 0xFF;

        let restored = restore_verified_backup(&state, &info.file_name).expect("restore");
        assert_eq!(
            restored.kept_copy_method,
            KeptCopyMethod::SnapshotUnverified,
            "B3: the kept copy is the locked-connection snapshot, reported as unverified"
        );
        // The kept file carries the damaged present vault's content: the
        // corrupted head bytes are in it (a snapshot rebuilds the pages, so
        // compare content, not the whole file).
        let kept_bytes =
            std::fs::read(state.home.join(&restored.kept_present_vault_as)).expect("kept");
        assert!(
            kept_bytes
                .windows(corrupted_head.len())
                .any(|w| w == corrupted_head.as_slice()),
            "the kept snapshot carries the damaged present vault's content"
        );
        // …and it is exactly the damaged vault: it does NOT verify.
        {
            let (session, account_key) = session_and_key(&state).expect("session");
            let kept_store =
                SqliteStore::open_read_only(&state.home.join(&restored.kept_present_vault_as))
                    .expect("open kept");
            assert!(
                verify_store_with_session(&kept_store, &session, &account_key).is_err(),
                "the kept snapshot is the damaged vault, not a verified one"
            );
        }
        // The restored vault is healthy and usable.
        assert_eq!(sorted_titles(&state), vec!["Alpha", "Beta"]);
        lock(&state);
        unlock(&state, &pw()).expect("re-unlock");
        assert_eq!(sorted_titles(&state), vec!["Alpha", "Beta"]);
    }

    // ── B3: rollback errors and the missing vault file ────────────────────

    /// B3: when putting the old vault back fails, the error names the kept
    /// file — it is never ignored. Simulated with a full disk that is still
    /// active during the rollback.
    #[test]
    fn a_failed_rollback_returns_an_error_naming_the_kept_file() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha", "Beta"]);
        // The backup is made while the vault is small; the live vault is
        // padded afterwards, so the kept copy is much larger than the
        // restored content and the rollback must grow the live database.
        let info = create_verified_backup(&state).expect("backup");
        {
            let mut store = SqliteStore::open(&state.home.join("studge.db")).expect("live");
            store.put_meta("pad", &vec![0xABu8; 300_000]).expect("pad");
        }
        add_item(&state, login_input("Gamma", &pw())).expect("add gamma");
        // Fail after the overwrite (post-check step) with the simulated full
        // disk applied after the overwrite, so the rollback also fails.
        let result = restore_inner(
            &state,
            &info.file_name,
            Some(10),
            &mut || {},
            SimFull::Rollback,
        );
        match result {
            Err(ApiError::RollbackFailed(name)) => {
                assert!(name.starts_with("studge.db.pre-restore-"));
                assert!(
                    state.home.join(&name).is_file(),
                    "the kept file exists for manual recovery"
                );
            }
            other => panic!("expected RollbackFailed, got {other:?}"),
        }
        // The live database still opens and is usable (it holds the restored
        // content, which was verified before the injected failure).
        lock(&state);
        unlock(&state, &pw()).expect("re-unlock");
        assert_eq!(sorted_titles(&state), vec!["Alpha", "Beta"]);
    }

    /// B3: unlock never creates a new empty database when the config already
    /// names an account; creating a new account on a fresh home still works.
    #[test]
    fn unlock_never_creates_an_empty_database_for_a_configured_account() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha"]);
        lock(&state);
        std::fs::remove_file(state.home.join("studge.db")).expect("delete vault file");
        assert_eq!(unlock(&state, &pw()), Err(ApiError::VaultFileMissing));
        assert!(
            !state.home.join("studge.db").exists(),
            "unlock must not create a new empty database"
        );
        // A fresh home still creates a new account normally.
        let dir2 = tempfile::tempdir().expect("tempdir");
        let home2 = dir2.path().join("home");
        std::env::set_var("STUDGE_HOME", &home2);
        let state2 = AppState::new(home2);
        init(&state2, &pw()).expect("init on a fresh home");
        unlock(&state2, &pw()).expect("unlock the fresh account");
        assert!(state2.home.join("studge.db").is_file());
    }

    // ── B6: the pinned-head status in the restore result ──────────────────

    /// B6: an unreadable pinned head in the present vault is reported as
    /// lost — never silently treated as "none" — while the restore itself
    /// stays possible.
    #[test]
    fn restore_reports_an_unreadable_present_pin_as_lost() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha"]);
        let (session, _) = session_and_key(&state).expect("session");
        let vault_id = vault_id_of(&state);
        // Pin a server head in the present vault.
        let pin = {
            let (_, ctx) = open_vault(&state).expect("open vault");
            VaultHead::create(
                &session.device_key(),
                vault_id,
                session.device_id,
                ctx.dag.heads(),
                ctx.dag.len() as u64,
                ctx.dag.lamport_max(),
                Timestamp::now().expect("now"),
            )
            .expect("pin")
        };
        {
            let mut store = SqliteStore::open(&state.home.join("studge.db")).expect("live");
            let mut record = store
                .get_sync_state(&vault_id)
                .expect("sync")
                .unwrap_or_default();
            record.pinned_head = Some(pin);
            store.put_sync_state(&vault_id, &record).expect("pin");
        }
        // The backup (made now) contains the valid pin.
        let info = create_verified_backup(&state).expect("backup");
        // Corrupt the PRESENT vault's sync state so its pin is unreadable.
        {
            let conn = rusqlite::Connection::open(state.home.join("studge.db")).expect("live");
            conn.execute(
                "UPDATE sync_state SET body = x'FF' WHERE vault_id = ?1",
                rusqlite::params![vault_id.to_vec()],
            )
            .expect("corrupt sync state");
        }
        let restored = restore_verified_backup(&state, &info.file_name).expect("restore");
        assert_eq!(restored.server_head, ServerHeadStatus::LostUnreadable);
        // The restore stayed possible and the vault is usable.
        assert_eq!(sorted_titles(&state), vec!["Alpha"]);
    }

    // ── B9: simulated full disk ────────────────────────────────────────────

    /// B9: a full disk during the backup snapshot is a clean, clear error —
    /// no leftover file, no record, the live vault untouched.
    #[test]
    fn a_full_disk_during_the_backup_snapshot_is_a_clean_error() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha"]);
        let result = create_verified_backup_inner(&state, &mut || {}, &mut || {}, true);
        assert_eq!(result, Err(ApiError::StorageFull));
        let leftovers: Vec<_> = std::fs::read_dir(&state.home)
            .expect("read dir")
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(BACKUP_FILE_PREFIX)
            })
            .collect();
        assert!(leftovers.is_empty(), "no partial backup file left behind");
        assert_eq!(
            list(&state).expect("list").len(),
            1,
            "the live vault is untouched"
        );
        assert_eq!(
            require_verified_backup(&state),
            Err(ApiError::NoVerifiedBackup),
            "no verification record was written"
        );
    }

    /// B9: a full disk during the restore overwrite is a clean, clear error
    /// and the present vault is left unchanged and usable (the failed
    /// overwrite rolls its transaction back).
    #[test]
    fn a_full_disk_during_the_restore_overwrite_leaves_the_present_vault_usable() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha"]);
        let info = create_verified_backup(&state).expect("backup");
        add_item(&state, login_input("Gamma", &pw())).expect("add gamma");
        // Pad the BACKUP FILE so the overwrite would have to grow the live
        // database past its simulated limit.
        {
            let conn =
                rusqlite::Connection::open(state.home.join(&info.file_name)).expect("open backup");
            conn.execute(
                "INSERT INTO meta (key, value) VALUES ('pad', ?1)",
                rusqlite::params![vec![0xABu8; 300_000]],
            )
            .expect("pad backup");
        }
        let result = restore_inner(
            &state,
            &info.file_name,
            None,
            &mut || {},
            SimFull::Overwrite,
        );
        assert_eq!(result, Err(ApiError::StorageFull));
        // The present vault is unchanged and usable.
        assert_eq!(sorted_titles(&state), vec!["Alpha", "Gamma"]);
        lock(&state);
        unlock(&state, &pw()).expect("re-unlock");
        assert_eq!(sorted_titles(&state), vec!["Alpha", "Gamma"]);
        // The kept copy of the present vault exists for recovery.
        let kept: Vec<_> = std::fs::read_dir(&state.home)
            .expect("read dir")
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("studge.db.pre-restore-")
            })
            .collect();
        assert_eq!(kept.len(), 1, "the present vault was kept as a second file");
    }

    // ── B1/B2 (2027-01-01b): open-but-useless present vaults, the hot
    // ── journal, and the explicit replace-anyway value ──────────────────

    /// B1: run raw SQL against the live vault file (test-only damage
    /// injection for the six open-but-useless cases).
    fn damage_vault_sql(state: &AppState, sql: &str) {
        let conn = rusqlite::Connection::open(state.home.join("studge.db")).expect("raw open");
        conn.execute_batch(sql).expect("damage sql");
        conn.close().expect("close");
    }

    /// B1: replace the live vault file with a fresh, empty-schema database
    /// (valid SQLite file, our schema, no rows at all).
    fn replace_with_fresh_empty_schema(state: &AppState) {
        let fresh = state.home.join("fresh-empty.db");
        {
            let _store = SqliteStore::open(&fresh).expect("fresh schema");
        }
        std::fs::copy(&fresh, state.home.join("studge.db")).expect("copy fresh");
        let _ = std::fs::remove_file(&fresh);
    }

    /// B1: flip one byte inside the stored account bundle's `ak` envelope
    /// CIPHERTEXT. The bundle stays parseable with the same account id, but
    /// no password opens it any more (AEAD tag failure) — byte-identical
    /// from the outside to a healthy vault with a NEWER password, which is
    /// exactly why the restore must never replace it silently.
    fn corrupt_present_ak_envelope(state: &AppState, sk: &str) {
        let db = state.home.join("studge.db");
        let (aid, env, ct) = {
            let store = SqliteStore::open_read_only(&db).expect("open ro");
            let aid = store.list_account_ids().expect("ids")[0];
            let bundle = store.get_bundle(&aid).expect("bundle").expect("present");
            let env = bundle.ak_envelope().to_cbor().expect("env cbor");
            let ct = bundle.ak_envelope().ciphertext().to_vec();
            (aid, env, ct)
        };
        let conn = rusqlite::Connection::open(&db).expect("raw open");
        let body: Vec<u8> = conn
            .query_row(
                "SELECT body FROM bundles WHERE account_id = ?1",
                rusqlite::params![aid.as_slice()],
                |r| r.get(0),
            )
            .expect("body");
        let env_pos = body
            .windows(env.len())
            .position(|w| w == env.as_slice())
            .expect("ak envelope located in the stored CBOR");
        let ct_pos = body[env_pos..env_pos + env.len()]
            .windows(ct.len())
            .position(|w| w == ct.as_slice())
            .expect("ak ciphertext located inside the envelope")
            + env_pos;
        let mut corrupted = body.clone();
        corrupted[ct_pos] ^= 0x01;
        conn.execute(
            "UPDATE bundles SET body = ?1 WHERE account_id = ?2",
            rusqlite::params![corrupted, aid.as_slice()],
        )
        .expect("write corrupted");
        conn.close().expect("close");
        // Preconditions: the bundle still parses with the same account id,
        // but the given credentials no longer open it.
        let store = SqliteStore::open_read_only(&db).expect("open ro after");
        let bundle = store
            .get_bundle(&aid)
            .expect("bundle still parses")
            .expect("still present");
        assert_eq!(bundle.account_id(), &aid, "same account id");
        let secret_key = SecretKey::decode(sk).expect("sk");
        assert!(
            studge_core::account::unlock(&pw(), &secret_key, &bundle).is_err(),
            "the corrupted envelope opens with nothing"
        );
    }

    /// B1: unlock must fail with a CLEAR error — never Internal, never
    /// NoAccount while the config names an account.
    fn assert_clear_unlock_error(state: &AppState) -> ApiError {
        let err = unlock(state, &pw()).expect_err("unlock must fail on the damaged vault");
        assert!(err != ApiError::Internal, "unlock gave Internal: {err}");
        assert!(
            err != ApiError::NoAccount,
            "unlock gave NoAccount while the config names an account"
        );
        err
    }

    /// B1: the restore must proceed, keep a named byte copy of the present
    /// file, and leave the items restored and readable.
    fn assert_restored_and_readable(state: &AppState, sk: &str, backup: &str, expected: Vec<&str>) {
        let restored = restore_backup_without_vault(state, backup, &pw(), sk, false)
            .expect("restore proceeds");
        let kept = restored
            .kept_present_vault_as
            .expect("a byte copy of the present file is kept and named");
        assert!(state.home.join(&kept).is_file(), "the kept copy exists");
        assert!(!restored.newest_proven, "newest-ness stays unproven");
        unlock(state, &pw()).expect("unlock after restore");
        assert_eq!(sorted_titles(state), expected);
    }

    /// B1 case 1: a ZERO-BYTE vault file opens (SQLite treats it as an empty
    /// db) but is useless — the restore must proceed anyway.
    #[test]
    fn restore_without_vault_recovers_a_zero_byte_vault_file() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha", "Beta"]);
        let info = create_verified_backup(&state).expect("backup");
        lock(&state);
        std::fs::write(state.home.join("studge.db"), b"").expect("zero byte file");
        assert_clear_unlock_error(&state);
        assert_restored_and_readable(&state, &sk, &info.file_name, vec!["Alpha", "Beta"]);
    }

    /// B1 case 2: a FRESH EMPTY SCHEMA (valid file, no rows) — same.
    #[test]
    fn restore_without_vault_recovers_a_fresh_empty_schema_vault_file() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha", "Beta"]);
        let info = create_verified_backup(&state).expect("backup");
        lock(&state);
        replace_with_fresh_empty_schema(&state);
        assert_clear_unlock_error(&state);
        assert_restored_and_readable(&state, &sk, &info.file_name, vec!["Alpha", "Beta"]);
    }

    /// B1 case 3: the account bundle ROW DELETED — same.
    #[test]
    fn restore_without_vault_recovers_a_vault_file_with_the_bundle_row_deleted() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha", "Beta"]);
        let info = create_verified_backup(&state).expect("backup");
        lock(&state);
        damage_vault_sql(&state, "DELETE FROM bundles");
        assert_clear_unlock_error(&state);
        assert_restored_and_readable(&state, &sk, &info.file_name, vec!["Alpha", "Beta"]);
    }

    /// B1 case 4: the account bundle row DAMAGED (unparseable CBOR) — same.
    #[test]
    fn restore_without_vault_recovers_a_vault_file_with_a_damaged_bundle_row() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha", "Beta"]);
        let info = create_verified_backup(&state).expect("backup");
        lock(&state);
        damage_vault_sql(&state, "UPDATE bundles SET body = x'00FF00FF00FF00FF00FF'");
        assert_clear_unlock_error(&state);
        assert_restored_and_readable(&state, &sk, &info.file_name, vec!["Alpha", "Beta"]);
    }

    /// B1 case 5: ALL OP BODIES damaged — the bundle still opens with the
    /// right password, but the history does not load, so the vault is not
    /// really usable and the restore must proceed.
    #[test]
    fn restore_without_vault_recovers_a_vault_file_with_all_op_bodies_damaged() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha", "Beta"]);
        let info = create_verified_backup(&state).expect("backup");
        lock(&state);
        damage_vault_sql(&state, "UPDATE ops SET body = x'00'");
        assert_clear_unlock_error(&state);
        assert_restored_and_readable(&state, &sk, &info.file_name, vec!["Alpha", "Beta"]);
    }

    /// B1 case 6: the VAULT KEY row deleted — the bundle opens, the keys do
    /// not load, the restore must proceed.
    #[test]
    fn restore_without_vault_recovers_a_vault_file_with_the_vault_key_row_deleted() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha", "Beta"]);
        let info = create_verified_backup(&state).expect("backup");
        lock(&state);
        damage_vault_sql(&state, "DELETE FROM vault_keys");
        assert_clear_unlock_error(&state);
        assert_restored_and_readable(&state, &sk, &info.file_name, vec!["Alpha", "Beta"]);
    }

    /// B1: a HEALTHY vault whose bundle is readable but the given password
    /// does not open (it may have a newer password) is refused with its own
    /// clear error — never replaced silently. The explicit replace-anyway
    /// value does not bypass backup verification.
    #[test]
    fn restore_without_vault_refuses_a_readable_vault_the_password_does_not_open() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha"]);
        let info = create_verified_backup(&state).expect("backup");
        lock(&state);
        let before = std::fs::read(state.home.join("studge.db")).expect("read");
        let wrong_pw = format!("{}-wrong", pw());

        assert_eq!(
            restore_backup_without_vault(&state, &info.file_name, &wrong_pw, &sk, false),
            Err(ApiError::PresentVaultPasswordDiffers)
        );
        assert_eq!(
            std::fs::read(state.home.join("studge.db")).expect("read"),
            before,
            "the present vault is untouched"
        );
        // With the explicit value the classification proceeds, but phase 1
        // still verifies the BACKUP with the given credentials — no bypass.
        assert_eq!(
            restore_backup_without_vault(&state, &info.file_name, &wrong_pw, &sk, true),
            Err(ApiError::WrongCredentials)
        );
        assert_eq!(
            std::fs::read(state.home.join("studge.db")).expect("read"),
            before,
            "still untouched"
        );
    }

    /// B1: with the explicit replace-anyway value, a present vault whose
    /// readable bundle the password does not open IS replaced — the backup
    /// verifies with the given credentials and the items come back.
    #[test]
    fn restore_without_vault_replaces_a_newer_password_vault_only_with_the_explicit_value() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha", "Beta"]);
        let info = create_verified_backup(&state).expect("backup");
        lock(&state);
        // Simulate a healthy vault with a newer password: the bundle stays
        // readable with the same account id, but no given password opens it.
        corrupt_present_ak_envelope(&state, &sk);
        let before = std::fs::read(state.home.join("studge.db")).expect("read");

        // Without the explicit value: refused with the own clear error.
        assert_eq!(
            restore_backup_without_vault(&state, &info.file_name, &pw(), &sk, false),
            Err(ApiError::PresentVaultPasswordDiffers)
        );
        assert_eq!(
            std::fs::read(state.home.join("studge.db")).expect("read"),
            before
        );

        // With the explicit value: the restore proceeds and the items return.
        let restored = restore_backup_without_vault(&state, &info.file_name, &pw(), &sk, true)
            .expect("restore proceeds with the explicit value");
        let kept = restored
            .kept_present_vault_as
            .expect("byte copy kept and named");
        assert!(state.home.join(&kept).is_file());
        unlock(&state, &pw()).expect("unlock after restore");
        assert_eq!(sorted_titles(&state), vec!["Alpha", "Beta"]);
    }

    /// B2: build a rollback journal in SQLite's documented format that
    /// restores `page_no` of the vault to its committed content. SQLite's
    /// own hot-journal playback verifies the record checksum and applies
    /// the page — the test below proves the repair happens through SQLite
    /// itself, never through test code. Format (sqlite3.c pager.c): header
    /// sector = magic(8) | nRec(4 BE) | nonce(4 BE) | dbSizePages(4 BE) |
    /// sectorSize(4 BE) | pageSize(4 BE) | zero padding to sectorSize;
    /// record = pgno(4 BE) | page data | cksum(4 BE) with
    /// cksum = nonce + sum of every 200th page byte (from pageSize-200
    /// downwards, step -200). A 16-byte zero trailer keeps the
    /// super-journal probe at the end of the file inert (len == 0).
    fn forged_restore_journal(
        committed_db: &[u8],
        page_size: usize,
        sector_size: usize,
        page_no: u32,
        nonce: u32,
    ) -> Vec<u8> {
        let npages = (committed_db.len() / page_size) as u32;
        let page = &committed_db[(page_no as usize - 1) * page_size..page_no as usize * page_size];
        let mut cksum = nonce;
        let mut i = page_size as isize - 200;
        while i > 0 {
            cksum = cksum.wrapping_add(page[i as usize] as u32);
            i -= 200;
        }
        let mut j = Vec::new();
        j.extend_from_slice(&[0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7]);
        j.extend_from_slice(&1u32.to_be_bytes()); // nRec
        j.extend_from_slice(&nonce.to_be_bytes()); // cksumInit
        j.extend_from_slice(&npages.to_be_bytes()); // db size in pages
        j.extend_from_slice(&(sector_size as u32).to_be_bytes());
        j.extend_from_slice(&(page_size as u32).to_be_bytes());
        j.resize(sector_size, 0); // rest of the header sector
        j.extend_from_slice(&page_no.to_be_bytes());
        j.extend_from_slice(page);
        j.extend_from_slice(&cksum.to_be_bytes());
        j.extend_from_slice(&[0u8; 16]); // inert super-journal trailer
        j
    }

    /// B2: a vault that SQLite can REPAIR (hot journal) must be seen as
    /// usable — the restore refuses — and must lose nothing. Pre-fix the
    /// probe copied only the db file, judged the torn copy unusable,
    /// proceeded and deleted the only repair evidence.
    #[test]
    fn restore_without_vault_sees_a_repairable_hot_journal_vault_as_usable() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha", "Beta"]);
        let info = create_verified_backup(&state).expect("backup");
        let home = state.home.clone();
        let db = home.join("studge.db");
        let journal = home.join("studge.db-journal");
        let committed = std::fs::read(&db).expect("read committed vault");

        // Page geometry, and the sector size this SQLite build records in a
        // real journal header (read from a real mid-transaction journal).
        let (page_size, sector_size, meta_root) = {
            let conn = rusqlite::Connection::open(&db).expect("raw open");
            let ps: i64 = conn
                .query_row("PRAGMA page_size", [], |r| r.get(0))
                .expect("page size");
            let root: i64 = conn
                .query_row(
                    "SELECT rootpage FROM sqlite_master WHERE name = 'meta'",
                    [],
                    |r| r.get(0),
                )
                .expect("meta root");
            conn.execute_batch("BEGIN IMMEDIATE;").expect("begin");
            conn.execute(
                "INSERT INTO meta (key, value) VALUES ('sp-probe', x'00')",
                [],
            )
            .expect("probe write");
            let jb = std::fs::read(&journal).expect("real journal");
            let sector = u32::from_be_bytes([jb[20], jb[21], jb[22], jb[23]]) as usize;
            let jpage = u32::from_be_bytes([jb[24], jb[25], jb[26], jb[27]]) as usize;
            assert_eq!(jpage, ps as usize, "journal page size matches the db");
            conn.execute_batch("ROLLBACK;").expect("rollback");
            conn.close().expect("close");
            (ps as usize, sector, root as u32)
        };

        // The scene: the committed vault with its meta root page destroyed,
        // plus a hot journal that restores exactly that page.
        let mut scene = committed.clone();
        let off = (meta_root as usize - 1) * page_size;
        for b in &mut scene[off..off + page_size] {
            *b = 0xEE;
        }
        std::fs::write(&db, &scene).expect("write scene db");
        // The journal nonce is derived at run time from the page content
        // (CodeQL: no hard-coded cryptographic values) — any u32 works; the
        // record checksum is computed from the same nonce.
        let nonce = scene[off..off + page_size]
            .iter()
            .fold(0u32, |acc, b| acc.wrapping_add(*b as u32));
        let j = forged_restore_journal(&committed, page_size, sector_size, meta_root, nonce);
        std::fs::write(&journal, &j).expect("write hot journal");

        // Precondition 1: the db ALONE is not openable — the torn copy the
        // old probe judged. Open a copy with NO journal next to it.
        let alone = home.join("sp-alone.db");
        std::fs::copy(&db, &alone).expect("copy alone");
        assert!(
            SqliteStore::open(&alone).is_err(),
            "the torn db alone must not open (precondition of the red test)"
        );
        let _ = std::fs::remove_file(&alone);

        // Precondition 2: SQLite's own hot-journal playback repairs the PAIR
        // and the vault reads back with every committed item — the repair
        // loses nothing.
        let pair = home.join("sp-pair.db");
        std::fs::copy(&db, &pair).expect("copy pair");
        std::fs::copy(&journal, home.join("sp-pair.db-journal")).expect("copy pair journal");
        {
            let _repaired = SqliteStore::open(&pair).expect("SQLite repairs the pair");
        }
        assert_eq!(
            titles_in_file(&state, &pair),
            vec!["Alpha", "Beta"],
            "SQLite's repair loses nothing"
        );
        let _ = std::fs::remove_file(&pair);
        let _ = std::fs::remove_file(home.join("sp-pair.db-journal"));

        // The restore must REFUSE: the present vault is repairable and
        // usable. Pre-fix the probe copied only the db file, judged the torn
        // copy unusable, proceeded and deleted the journal.
        lock(&state);
        let db_before = std::fs::read(&db).expect("read live db");
        assert_eq!(
            restore_backup_without_vault(&state, &info.file_name, &pw(), &sk, false),
            Err(ApiError::PresentVaultOpenable)
        );
        assert_eq!(
            std::fs::read(&db).expect("read live db"),
            db_before,
            "db untouched"
        );
        assert!(journal.is_file(), "the journal is not deleted");

        // Unlock repairs the live pair through SQLite's own playback and
        // loses nothing.
        unlock(&state, &pw()).expect("unlock repairs the hot journal");
        assert_eq!(sorted_titles(&state), vec!["Alpha", "Beta"]);
        let _ = std::fs::remove_file(&journal);
    }

    /// B2: when the restore proceeds, the journal is kept NEXT TO the kept
    /// copy (byte-identical) and the live journal is removed only after it
    /// was kept. Pre-fix the install deleted the journal unconditionally.
    #[test]
    fn restore_without_vault_keeps_the_journal_next_to_the_kept_copy() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha"]);
        let info = create_verified_backup(&state).expect("backup");
        lock(&state);
        let db = state.home.join("studge.db");
        let journal = state.home.join("studge.db-journal");
        // Capture a REAL journal deterministically: mid-transaction it exists
        // on disk; roll back, then put the captured bytes back.
        let journal_bytes = {
            let conn = rusqlite::Connection::open(&db).expect("raw open");
            conn.execute_batch("BEGIN IMMEDIATE;").expect("begin");
            conn.execute("INSERT INTO meta (key, value) VALUES ('sp-j', x'00')", [])
                .expect("write");
            assert!(journal.is_file(), "a real journal exists mid-transaction");
            let bytes = std::fs::read(&journal).expect("read journal");
            conn.execute_batch("ROLLBACK;").expect("rollback");
            conn.close().expect("close");
            bytes
        };
        std::fs::write(&journal, &journal_bytes).expect("replace journal");
        // Make the present vault unusable even with the journal: truncate it.
        let bytes = std::fs::read(&db).expect("read db");
        std::fs::write(&db, &bytes[..bytes.len() / 2]).expect("truncate");

        let restored = restore_backup_without_vault(&state, &info.file_name, &pw(), &sk, false)
            .expect("restore proceeds on the unusable vault");
        let kept = restored.kept_present_vault_as.expect("kept copy named");
        let kept_journal = state.home.join(format!("{kept}-journal"));
        assert!(
            kept_journal.is_file(),
            "the journal is kept next to the kept copy"
        );
        assert_eq!(
            std::fs::read(&kept_journal).expect("read kept journal"),
            journal_bytes,
            "the kept journal is byte-identical"
        );
        assert!(
            !journal.is_file(),
            "the live journal was removed only after being kept"
        );
        unlock(&state, &pw()).expect("unlock after restore");
        assert_eq!(sorted_titles(&state), vec!["Alpha"]);
    }

    /// B2: with NO present db file but a journal present (power loss during
    /// the first write), the journal is still kept before it is removed —
    /// never deleted unkept.
    #[test]
    fn restore_without_vault_never_deletes_a_journal_it_did_not_keep() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha"]);
        let info = create_verified_backup(&state).expect("backup");
        lock(&state);
        let db = state.home.join("studge.db");
        let journal = state.home.join("studge.db-journal");
        let journal_bytes = {
            let conn = rusqlite::Connection::open(&db).expect("raw open");
            conn.execute_batch("BEGIN IMMEDIATE;").expect("begin");
            conn.execute("INSERT INTO meta (key, value) VALUES ('sp-j', x'00')", [])
                .expect("write");
            let bytes = std::fs::read(&journal).expect("read journal");
            conn.execute_batch("ROLLBACK;").expect("rollback");
            conn.close().expect("close");
            bytes
        };
        std::fs::remove_file(&db).expect("remove db");
        std::fs::write(&journal, &journal_bytes).expect("orphan journal");

        let restored = restore_backup_without_vault(&state, &info.file_name, &pw(), &sk, false)
            .expect("restore proceeds with no db file");
        let kept = restored
            .kept_present_vault_as
            .expect("the orphan journal is kept and named");
        assert!(
            state.home.join(format!("{kept}-journal")).is_file(),
            "the orphan journal was kept before removal"
        );
        assert!(
            !journal.is_file(),
            "the live journal was removed after being kept"
        );
        unlock(&state, &pw()).expect("unlock after restore");
        assert_eq!(sorted_titles(&state), vec!["Alpha"]);
    }

    /// B1 (2027-01-02): flip one byte inside the TIP op's signature. The
    /// CBOR still parses and the op hash (which covers the unsigned op
    /// only) is unchanged, but the signature check fails — so load_dag
    /// reports the op as rejected and TOLERATES it. This is the founder's
    /// reproduced vault shape: unlock still works and reports
    /// rejected_ops 1.
    fn reject_tip_op_signature(state: &AppState) {
        let db = state.home.join("studge.db");
        let vid = vault_id_of(state);
        let conn = rusqlite::Connection::open(&db).expect("raw open");
        let (hash, body): (Vec<u8>, Vec<u8>) = conn
            .query_row(
                "SELECT hash, body FROM ops WHERE vault_id = ?1 ORDER BY lamport DESC LIMIT 1",
                rusqlite::params![vid.to_vec()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("tip op");
        let stored = studge_core::oplog::op::StoredOp::from_cbor(&body).expect("parse tip op");
        let sig = stored.signature();
        let pos = body
            .windows(sig.len())
            .position(|w| w == &sig[..])
            .expect("signature located in the stored CBOR");
        let mut corrupted = body.clone();
        corrupted[pos + 7] ^= 0x01;
        conn.execute(
            "UPDATE ops SET body = ?1 WHERE vault_id = ?2 AND hash = ?3",
            rusqlite::params![corrupted, vid.to_vec(), hash],
        )
        .expect("write corrupted tip op");
        conn.close().expect("close");
    }

    /// B1 (2027-01-02), the founder's reproduction: a vault unlock CAN
    /// still open — one op the history rejects beside healthy ones — must
    /// be REFUSED with PresentVaultOpenable, never replaced. Pre-fix
    /// classify_present_vault ran the strict backup check, treated its
    /// failure on the rejected op as "damaged" and let the restore replace
    /// the working vault (the newer item survived only in the kept copy).
    #[test]
    fn restore_without_vault_refuses_a_vault_unlock_can_still_open() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha", "Beta", "Gamma"]);
        let info = create_verified_backup(&state).expect("backup");
        lock(&state);
        reject_tip_op_signature(&state);

        // The reproduction, asserted: unlock works, shows the remaining
        // items and reports exactly one rejected op.
        let status = unlock(&state, &pw()).expect("unlock still works");
        assert_eq!(status.rejected_ops, 1, "exactly one op is rejected");
        assert_eq!(sorted_titles(&state), vec!["Alpha", "Beta"]);
        lock(&state);

        let db = state.home.join("studge.db");
        let before = std::fs::read(&db).expect("read");
        assert_eq!(
            restore_backup_without_vault(&state, &info.file_name, &pw(), &sk, false),
            Err(ApiError::PresentVaultOpenable),
            "a vault unlock can still open must never be replaced"
        );
        assert_eq!(
            std::fs::read(&db).expect("read"),
            before,
            "the present vault is untouched"
        );

        // The normal restore is the way for such a vault — and it works.
        unlock(&state, &pw()).expect("unlock for the normal restore");
        restore_verified_backup(&state, &info.file_name).expect("normal restore works");
        assert_eq!(sorted_titles(&state), vec!["Alpha", "Beta", "Gamma"]);
    }

    /// B1 (2027-01-02): a busy probe during the check says nothing about
    /// damage — classify must refuse, never proceed.
    #[test]
    fn classify_present_vault_refuses_a_busy_probe() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, _sk) = unlocked_home_with_kit(&["Alpha"]);
        lock(&state);
        let probe = state.home.join("probe-busy.db");
        std::fs::copy(state.home.join("studge.db"), &probe).expect("copy");
        // Another connection holds an exclusive lock on the probe file.
        let holder = rusqlite::Connection::open(&probe).expect("holder open");
        holder
            .execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE;")
            .expect("hold the lock");
        // The credentials are never reached: the open itself is busy.
        assert_eq!(
            classify_present_vault(
                &probe,
                dummy_id(1),
                dummy_id(2),
                &pw(),
                &dummy_secret_key_hex(),
                false
            ),
            Err(ApiError::VaultBusy)
        );
        drop(holder);
    }

    /// B1 (2027-01-02): a busy PRESENT vault says nothing about damage —
    /// the restore must refuse before anything touches the file, even when
    /// the content looks useless (here: the bundle row deleted, one of the
    /// six cases that normally proceeds). Pre-fix the install renamed over
    /// the locked file without any lock check.
    #[test]
    fn restore_without_vault_refuses_a_busy_present_vault() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, sk) = unlocked_home_with_kit(&["Alpha"]);
        let info = create_verified_backup(&state).expect("backup");
        lock(&state);
        damage_vault_sql(&state, "DELETE FROM bundles");
        let db = state.home.join("studge.db");
        let holder = rusqlite::Connection::open(&db).expect("holder open");
        holder
            .execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE;")
            .expect("hold the lock");
        let before = std::fs::read(&db).expect("read");
        assert_eq!(
            restore_backup_without_vault(&state, &info.file_name, &pw(), &sk, false),
            Err(ApiError::VaultBusy),
            "a busy present vault must refuse, never be replaced"
        );
        assert_eq!(
            std::fs::read(&db).expect("read"),
            before,
            "the busy vault is untouched"
        );
        drop(holder);
    }

    /// B1 (2027-01-02): probe errors that say nothing about damage must
    /// refuse; only content damage proceeds (this path's case).
    #[test]
    fn classify_present_vault_refuses_environmental_probe_errors() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().expect("tempdir");
        // The probe copy vanished — environmental, must refuse.
        let missing = dir.path().join("gone.db");
        assert_eq!(
            classify_present_vault(
                &missing,
                dummy_id(1),
                dummy_id(2),
                &pw(),
                &dummy_secret_key_hex(),
                false
            ),
            Err(ApiError::VaultFileNotOpenable),
            "a missing probe must refuse, not proceed as damage"
        );
        // Present but unopenable (a directory in the file's place) —
        // environmental, must refuse. Platform-independent: unlike the
        // read-only attribute, a directory fails the open everywhere.
        let dir_probe = dir.path().join("dir.db");
        std::fs::create_dir(&dir_probe).expect("mkdir");
        assert_eq!(
            classify_present_vault(
                &dir_probe,
                dummy_id(1),
                dummy_id(2),
                &pw(),
                &dummy_secret_key_hex(),
                false
            ),
            Err(ApiError::VaultFileNotOpenable),
            "an unopenable probe must refuse, not proceed as damage"
        );
        // Content damage (garbage) still proceeds — this path's case.
        let garbage = dir.path().join("garbage.db");
        std::fs::write(&garbage, b"not a database at all").expect("write");
        assert_eq!(
            classify_present_vault(
                &garbage,
                dummy_id(1),
                dummy_id(2),
                &pw(),
                &dummy_secret_key_hex(),
                false
            ),
            Ok(()),
            "garbage content is damage and proceeds"
        );
    }

    /// B1 (2027-01-02): the open-error mapping refuses everything that says
    /// nothing about damage — including a full disk mid-check, which cannot
    /// be injected deterministically into the probe connection (it is
    /// internal), so the mapping itself is tested here.
    #[test]
    fn classify_open_error_refuses_everything_that_is_not_damage() {
        use studge_core::CoreError;
        assert_eq!(
            classify_open_error(CoreError::StorageBusy),
            Err(ApiError::VaultBusy)
        );
        assert_eq!(
            classify_open_error(CoreError::StorageFull),
            Err(ApiError::StorageFull),
            "a full disk during the check must refuse, never proceed"
        );
        assert_eq!(
            classify_open_error(CoreError::VaultFileMissing),
            Err(ApiError::VaultFileNotOpenable)
        );
        assert_eq!(
            classify_open_error(CoreError::VaultFileUnreadable),
            Err(ApiError::VaultFileNotOpenable)
        );
        assert_eq!(
            classify_open_error(CoreError::UnsupportedSchemaVersion),
            Err(ApiError::VaultFileNewerSchema)
        );
        assert_eq!(classify_open_error(CoreError::StorageFailure), Ok(()));
    }

    /// B1 (2027-01-02): the judgment's load-error mapping refuses the
    /// environmental errors and treats everything else as content damage.
    #[test]
    fn judgment_env_refuses_environmental_errors_only() {
        use studge_core::CoreError;
        assert!(matches!(
            judgment_env(CoreError::StorageBusy),
            PresentJudgment::Refuse(ApiError::VaultBusy)
        ));
        assert!(matches!(
            judgment_env(CoreError::StorageFull),
            PresentJudgment::Refuse(ApiError::StorageFull)
        ));
        assert!(matches!(
            judgment_env(CoreError::VaultFileUnreadable),
            PresentJudgment::Refuse(ApiError::VaultFileNotOpenable)
        ));
        assert!(matches!(
            judgment_env(CoreError::StorageFailure),
            PresentJudgment::Damage
        ));
        assert!(matches!(
            judgment_env(CoreError::OpVerificationFailed),
            PresentJudgment::Damage
        ));
    }

    /// B2 (2027-01-02): a vault file that is there but cannot be opened
    /// must not be called missing. Unix-only: the trigger is mode 0o000
    /// (no read permission — the founder's case); a merely read-only 0o444
    /// file is opened read-only by SQLite's EACCES fallback, so it is not
    /// this case (observed on the ubuntu CI runner). On Windows the
    /// read-only ATTRIBUTE does not block the read-write open in practice
    /// (verified empirically on the dev machine); the directory case is
    /// covered platform-independently in core and in
    /// classify_present_vault_refuses_environmental_probe_errors.
    #[cfg(unix)]
    #[test]
    fn unlock_gives_a_clear_error_for_an_unopenable_vault_file() {
        use std::os::unix::fs::PermissionsExt;
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state, _sk) = unlocked_home_with_kit(&["Alpha"]);
        lock(&state);
        let db = state.home.join("studge.db");
        let orig_perms = std::fs::metadata(&db).expect("meta").permissions();
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o000))
            .expect("no permission bits");
        let result = unlock(&state, &pw());
        // Restore the ORIGINAL permissions captured above so the tempdir
        // cleanup can remove the file.
        std::fs::set_permissions(&db, orig_perms).expect("restore");
        assert_eq!(
            result,
            Err(ApiError::VaultFileNotOpenable),
            "a present-but-unopenable vault file must not be called missing"
        );
    }
}
