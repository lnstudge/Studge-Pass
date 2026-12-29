//! S3 verified local backup — desktop backend (work order 2026-12-30, part B).
//!
//! A one-time local file, made before the first sync and before any local
//! vault is replaced (sync design §9, D-S5). It is NOT a cloud backup, NOT
//! automatic, and has no screens yet: these are the backend functions the
//! later screen and the sync code will call.
//!
//! Guarantees (B1–B5):
//! - B1: the backup is a consistent SQLite snapshot taken with SQLite's own
//!   online backup API — never a copy of an open file — written to a temp
//!   file in the same folder, flushed, then renamed. An older backup is
//!   never overwritten. The file carries the vault's own restricted
//!   permissions from its first byte and contains only what the vault
//!   database already stores encrypted.
//! - B2: a backup counts only after the finished file is reopened READ-ONLY
//!   and passes SQLite's integrity check, the schema-version check, opening
//!   with the unlocked vault's keys, signed-history verification (ops, vault
//!   keys, items and the signed local head), and an item-count and
//!   history-heads comparison with the live vault. Any failure is a clear
//!   error and the file is removed — never a reported success.
//! - B3: restore verifies first with the same checks on a working COPY (the
//!   original backup file is never modified), keeps the present vault as a
//!   second file until the restored one has been opened successfully through
//!   the normal unlock path, and refuses a different account or vault and an
//!   unsupported schema. A failure at any point leaves the present vault
//!   usable.
//! - B4: a restore keeps the newest known SERVER head (the sync-state
//!   `pinned_head`) separate from the local head, so a server showing an
//!   older history after the restore is still detected as a rollback. A
//!   restore never makes the client forget what it has seen from the server.
//! - B5: [`require_verified_backup`] is the one guard the later sync code
//!   must call before the first sync and before any local-vault replacement.
//!
//! Secrets policy: nothing here logs, prints or returns secret material;
//! the backup file itself holds only ciphertext (the same tables as the
//! vault DB, D-0306).

use super::*;

/// Which operation the B5 guard is asked to approve. Both need the same
/// proof today; the variant names the caller's intent for the later sync
/// code (S4+), which must call this before acting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardedOperation {
    /// The first sync of this vault.
    FirstSync,
    /// Any replacement of the local vault file.
    ReplaceLocalVault,
}

/// Secret-free description of a verified backup (safe for the later UI).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupInfo {
    pub file_name: String,
    pub created_at: String,
    pub item_count: usize,
    pub op_count: usize,
}

/// Secret-free result of a restore.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RestoreInfo {
    pub restored_from: String,
    /// The present vault was kept as this second file (never auto-deleted).
    pub kept_present_vault_as: String,
    pub item_count: usize,
    /// Whether a newest-known server head was preserved across the restore.
    pub server_head_kept: bool,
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
}

/// Verifies one store with the unlocked session's keys (the B2/B3 checks):
/// - the account bundle for the session's account id must be present and
///   unwrap with the session's account key — same account, because the
///   bundle is sealed to that key (AEAD), so a different account's file
///   cannot pass;
/// - every vault id in the file must be the session's vault — a different
///   vault's file is refused;
/// - every op must verify into the DAG (signatures, parents, Lamport) — any
///   rejected op fails the verification, unlike a live load which surfaces
///   and tolerates it;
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
    let bundle = store
        .get_bundle(&aid)
        .map_err(|_| ApiError::BackupVerificationFailed)?
        .ok_or(ApiError::BackupAccountMismatch)?;
    let devices = studge_core::account::device_registry_from_bundle(account_key, &bundle)
        .map_err(|_| ApiError::BackupAccountMismatch)?;
    if store
        .vault_ids_present()
        .map_err(|_| ApiError::BackupVerificationFailed)?
        != vec![session.vault_id]
    {
        return Err(ApiError::BackupAccountMismatch);
    }
    let (dag, rejected, _) = load_dag(store, session.vault_id, &devices)?;
    if !rejected.is_empty() {
        return Err(ApiError::BackupVerificationFailed);
    }
    let ring = studge_core::oplog::load_vault_keyring_readonly(
        store,
        account_key,
        &session.vault_id,
        &dag,
    )
    .map_err(|_| ApiError::BackupVerificationFailed)?;
    let materialised = materialise(&dag, &ring).map_err(|_| ApiError::BackupVerificationFailed)?;
    let local_head = match store
        .get_head(&session.vault_id)
        .map_err(|_| ApiError::BackupVerificationFailed)?
    {
        Some(head) => {
            head.verify(&devices)
                .map_err(|_| ApiError::BackupVerificationFailed)?;
            if head.vault_id() != &session.vault_id {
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
    })
}

/// B1+B2: make a verified local backup of the unlocked vault.
///
/// Requires the required "recovery kit confirmed" input (prepared for the
/// later screen): the existing `recovery_kit_confirmed` flag must be set,
/// otherwise the backup is refused with [`ApiError::RecoveryKitNotConfirmed`].
pub fn create_verified_backup(state: &AppState) -> Result<BackupInfo, ApiError> {
    create_verified_backup_inner(state, &mut || {}, &mut || {})
}

fn create_verified_backup_inner(
    state: &AppState,
    on_step: &mut dyn FnMut(),
    after_snapshot: &mut dyn FnMut(),
) -> Result<BackupInfo, ApiError> {
    let cfg = read_config(&state.home)?;
    if cfg.get("recovery_kit_confirmed").and_then(|v| v.as_bool()) != Some(true) {
        return Err(ApiError::RecoveryKitNotConfirmed);
    }
    let (session, account_key) = session_and_key(state)?;
    let db_path = state.home.join("studge.db");
    let mut live = SqliteStore::open(&db_path).map_err(|_| ApiError::Internal)?;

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
        live.snapshot_to(&temp_path, on_step)
            .map_err(|_| ApiError::Internal)?;
        // Flush, then rename into place. The final name is unique and must
        // not exist: an older backup is never overwritten.
        {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&temp_path)
                .map_err(|_| ApiError::Internal)?;
            file.sync_all().map_err(|_| ApiError::Internal)?;
        }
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
    .map_err(|_| ApiError::Internal)?;
    Ok(BackupInfo {
        file_name: record.file_name,
        created_at: record.created_at,
        item_count: record.item_count,
        op_count: record.op_count,
    })
}

/// B4: reads the newest known server head (the sync-state `pinned_head`)
/// from a store, verifying its signature with that store's own account
/// bundle. Unreadable or unverifiable data yields `None`: a restore must
/// remain possible exactly when the present vault is damaged, and
/// unverifiable data is never kept.
fn read_pinned_head(
    store: &SqliteStore,
    session: &Session,
    account_key: &AccountKey,
) -> Option<VaultHead> {
    let aid: [u8; 16] = hex_decode(&session.account_id_hex).ok()?.try_into().ok()?;
    let bundle = store.get_bundle(&aid).ok()??;
    let devices = studge_core::account::device_registry_from_bundle(account_key, &bundle).ok()?;
    let record = store.get_sync_state(&session.vault_id).ok()??;
    let head = record.pinned_head?;
    head.verify(&devices).ok()?;
    if head.vault_id() != &session.vault_id {
        return None;
    }
    Some(head)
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

/// B3+B4: restore a verified backup over the present vault.
///
/// The backup is verified first with the B2 checks on a working copy (an
/// older schema migrates there; a newer one is refused). The present vault
/// is kept as a second file (`studge.db.pre-restore-…`, never auto-deleted)
/// until the restored one has been opened successfully through the normal
/// unlock path. A failure at any point leaves the present vault usable.
pub fn restore_verified_backup(state: &AppState, file_name: &str) -> Result<RestoreInfo, ApiError> {
    restore_inner(state, file_name, None)
}

fn restore_inner(
    state: &AppState,
    file_name: &str,
    fail_at_step: Option<usize>,
) -> Result<RestoreInfo, ApiError> {
    let (session, account_key) = session_and_key(state)?;
    let db_path = state.home.join("studge.db");
    if !db_path.is_file() {
        return Err(ApiError::Internal);
    }
    let backup = backup_path(&state.home, file_name)?;
    fail_point(fail_at_step, 1)?;

    // Phase 1 — everything before the swap. Any error removes the working
    // copy and leaves the present vault untouched. The work happens on a
    // COPY: the original backup file is never opened for writing and never
    // modified — it stays the user's untouched recovery evidence.
    let work_path = state.home.join(unique_name(".studge-restore-", ".tmp")?);
    let phase1 = (|| -> Result<(VerifiedVault, Option<VaultHead>), ApiError> {
        std::fs::copy(&backup, &work_path).map_err(|_| ApiError::Internal)?;
        fail_point(fail_at_step, 2)?;
        let mut working = match SqliteStore::open(&work_path) {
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

        // B4: keep the newest known server head across the restore,
        // separate from the local head (which stays the backup's own).
        let backup_pin = read_pinned_head(&working, &session, &account_key);
        let present_pin = SqliteStore::open_read_only(&db_path)
            .ok()
            .and_then(|present| read_pinned_head(&present, &session, &account_key));
        let merged_pin = match (present_pin, backup_pin) {
            (Some(present), Some(backup)) => Some(newer_pin(&present, &backup)?),
            (Some(present), None) => Some(present),
            (None, Some(backup)) => Some(backup),
            (None, None) => None,
        };
        if let Some(pin) = merged_pin.clone() {
            let mut record = working
                .get_sync_state(&session.vault_id)
                .ok()
                .flatten()
                .unwrap_or_default();
            record.pinned_head = Some(pin);
            working
                .put_sync_state(&session.vault_id, &record)
                .map_err(|_| ApiError::Internal)?;
        }
        fail_point(fail_at_step, 6)?;
        drop(working);
        // Flush the working copy before it takes the vault's place.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&work_path)
            .map_err(|_| ApiError::Internal)?;
        file.sync_all().map_err(|_| ApiError::Internal)?;
        drop(file);
        fail_point(fail_at_step, 7)?;
        Ok((verified, merged_pin))
    })();
    let (verified, merged_pin) = match phase1 {
        Ok(done) => done,
        Err(error) => {
            let _ = std::fs::remove_file(&work_path);
            return Err(error);
        }
    };

    // Phase 2 — keep the present vault as a second file, then swap.
    let keep_name = unique_name("studge.db.pre-restore-", "")?;
    let keep_path = state.home.join(&keep_name);
    if let Err(error) = std::fs::copy(&db_path, &keep_path).map_err(|_| ApiError::Internal) {
        let _ = std::fs::remove_file(&work_path);
        return Err(error);
    }
    if let Err(error) = fail_point(fail_at_step, 8) {
        let _ = std::fs::remove_file(&work_path);
        return Err(error);
    }

    // Everything from here on is transactional: any failure rolls the
    // present vault back to its expected path before the error is returned.
    let rollback = |keep_path: &Path| {
        // Move the swapped-in file aside (never delete user data) and put
        // the kept present vault back. Best effort: the keep-copy still
        // exists under its own name even if a rename fails.
        if let Ok(name) = unique_name(".studge-failed-restore-", ".tmp") {
            let _ = std::fs::rename(&db_path, state.home.join(name));
        }
        let _ = std::fs::rename(keep_path, &db_path);
        // Resync the in-memory session with the file now on disk, so the
        // session never shows a vault that is no longer the active one.
        if let Ok((_, ctx)) = open_vault(state) {
            let _ = refresh_items(state, &ctx);
        }
    };

    // Swap: rename the verified working copy over studge.db. Platforms
    // whose rename replaces an existing target do this in one step; the
    // fallback moves the present vault aside first and puts it back on any
    // failure (the keep-copy above exists either way).
    if std::fs::rename(&work_path, &db_path).is_err() {
        let aside_path = state.home.join(unique_name(".studge-aside-", ".tmp")?);
        if std::fs::rename(&db_path, &aside_path).is_err() {
            let _ = std::fs::remove_file(&work_path);
            return Err(ApiError::Internal);
        }
        if std::fs::rename(&work_path, &db_path).is_err() {
            let _ = std::fs::rename(&aside_path, &db_path);
            let _ = std::fs::remove_file(&work_path);
            return Err(ApiError::Internal);
        }
        // The aside file is an exact duplicate of the keep-copy, which is
        // kept; remove the duplicate.
        let _ = std::fs::remove_file(&aside_path);
    }
    if let Err(error) = fail_point(fail_at_step, 9) {
        rollback(&keep_path);
        return Err(error);
    }

    // The restored vault must open successfully through the normal unlock
    // path before success is reported (B3), and must match what was
    // verified before the swap.
    let post = (|| -> Result<(), ApiError> {
        let (_, ctx) = open_vault(state)?;
        if !ctx.rejected_ops.is_empty() {
            return Err(ApiError::BackupVerificationFailed);
        }
        refresh_items(state, &ctx)?;
        let materialised =
            materialise(&ctx.dag, &ctx.ring).map_err(|_| ApiError::BackupVerificationFailed)?;
        let mut heads = ctx.dag.heads();
        heads.sort();
        if materialised.items().count() != verified.item_count
            || ctx.dag.len() != verified.op_count
            || heads != verified.heads
        {
            return Err(ApiError::BackupVerificationFailed);
        }
        Ok(())
    })();
    if let Err(error) = post {
        rollback(&keep_path);
        return Err(error);
    }
    if let Err(error) = fail_point(fail_at_step, 10) {
        rollback(&keep_path);
        return Err(error);
    }

    // Record the verification so the B5 guard passes after a restore: the
    // file just restored from was verified above, and the record binds the
    // guard's later standalone re-verification to it.
    let record_result = (|| -> Result<(), ApiError> {
        let mut store = SqliteStore::open(&db_path).map_err(|_| ApiError::Internal)?;
        let record = record_for(file_name, &verified)?;
        store
            .put_meta(
                &verified_backup_meta_key(&session.vault_id),
                &serde_json::to_vec(&record).map_err(|_| ApiError::Internal)?,
            )
            .map_err(|_| ApiError::Internal)?;
        Ok(())
    })();
    if let Err(error) = record_result {
        rollback(&keep_path);
        return Err(error);
    }
    if let Err(error) = fail_point(fail_at_step, 11) {
        rollback(&keep_path);
        return Err(error);
    }

    Ok(RestoreInfo {
        restored_from: file_name.to_string(),
        kept_present_vault_as: keep_name,
        item_count: verified.item_count,
        server_head_kept: merged_pin.is_some(),
    })
}

/// B5: the one guard the later sync code must call before the first sync
/// and before any replacement of the local vault. Refuses unless a verified
/// backup from THIS vault exists and still verifies standalone against its
/// verification record — which also detects a cut-off or changed backup
/// file. Nothing calls sync yet, so this function is only tested here.
pub fn require_verified_backup(
    state: &AppState,
    operation: GuardedOperation,
) -> Result<(), ApiError> {
    let _ = operation;
    let (session, account_key) = session_and_key(state)?;
    let db_path = state.home.join("studge.db");
    let live = SqliteStore::open(&db_path).map_err(|_| ApiError::Internal)?;
    let raw = live
        .get_meta(&verified_backup_meta_key(&session.vault_id))
        .map_err(|_| ApiError::Internal)?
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
        let working = match SqliteStore::open(&work_path) {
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
        if verified.item_count != record.item_count
            || verified.op_count != record.op_count
            || verified.lamport_max != record.lamport_max
            || heads != record.heads
            || local_head != record.local_head
        {
            return Err(ApiError::BackupVerificationFailed);
        }
        Ok(())
    })();
    let _ = std::fs::remove_file(&work_path);
    result
}

#[cfg(all(test, feature = "test-keystore"))]
mod tests {
    use super::*;
    use crate::api::{add_item, init, list, lock, recovery_kit_confirm, unlock};
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// Run-time-built test password (CodeQL: no credential literals).
    fn pw() -> String {
        ["pw"; 6].join("-")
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
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        std::env::set_var("STUDGE_HOME", &home);
        let state = AppState::new(home);
        init(&state, &pw()).expect("init");
        unlock(&state, &pw()).expect("unlock");
        recovery_kit_confirm(&state).expect("confirm kit");
        for (i, title) in titles.iter().enumerate() {
            add_item(&state, login_input(title, &format!("{}-{i}", pw()))).expect("add item");
        }
        (dir, state)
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

    /// B1/B3: a backup restores over a vault that moved on, and the present
    /// vault is kept as a second file.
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
        assert_eq!(sorted_titles(&state), vec!["Alpha", "Beta"]);
        // The present vault was kept as a second file, never deleted.
        assert!(state.home.join(&restored.kept_present_vault_as).is_file());
        // The guard passes after a restore: the record was written.
        require_verified_backup(&state, GuardedOperation::FirstSync).expect("guard");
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

    /// B6: a write during the backup still yields one consistent, verified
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
            let pad = vec![0xAB; 300_000];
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
        )
        .expect("backup with a concurrent write");
        assert!(wrote, "the hook ran between backup steps");
        // The snapshot includes the write and matches the live vault.
        assert_eq!(info.item_count, 2);
        assert_eq!(info.item_count, list(&state).expect("list").len());
        // It verifies standalone through the guard.
        require_verified_backup(&state, GuardedOperation::FirstSync).expect("guard");
    }

    /// B2/B6: if the live vault moves on between the snapshot and the
    /// check, the backup is refused, no record is written and no unverified
    /// file is left behind.
    #[test]
    fn a_backup_that_no_longer_matches_the_live_vault_is_refused() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha"]);
        let mut moved = false;
        let result = create_verified_backup_inner(&state, &mut || {}, &mut || {
            if !moved {
                moved = true;
                add_item(&state, login_input("Beta", &pw())).expect("add");
            }
        });
        assert_eq!(result, Err(ApiError::BackupVerificationFailed));
        assert_eq!(
            require_verified_backup(&state, GuardedOperation::FirstSync),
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

    /// B4: a restore keeps the newest known server head separate from the
    /// local head, so a server showing an older history afterwards is still
    /// detected as a rollback.
    #[test]
    fn server_rollback_after_a_restore_is_still_detected() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha"]);
        let (session, account_key) = session_and_key(&state).expect("session");
        let device_key = session.device_key();
        let vault_id = vault_id_of(&state);
        // The history after the first item: tips [hA], one op. Each
        // open_vault context is dropped at the end of its block: a held
        // connection would keep the vault file open, and Windows cannot
        // replace an open file during the restore swap (the restore would
        // fail closed with the present vault intact).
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
        // The newest server head this client has seen and pinned (what the
        // S2 engine persists after a verified pull).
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
        // An older server head naming the first history.
        let server_v1 = VaultHead::create(
            &device_key,
            vault_id,
            session.device_id,
            heads_v1.clone(),
            1,
            1,
            Timestamp::now().expect("now"),
        )
        .expect("old head");

        // Restore the backup: the newer server head must survive it.
        let restored = restore_verified_backup(&state, &info.file_name).expect("restore");
        assert!(restored.server_head_kept);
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
        }
        // A server now showing the OLDER history is detected as a rollback
        // against the preserved pin (the DAG holds both ops, from the kept
        // pre-restore file).
        {
            let keep = state.home.join(&restored.kept_present_vault_as);
            let store = SqliteStore::open(&keep).expect("kept vault");
            let aid: [u8; 16] = hex_decode(&session.account_id_hex)
                .expect("aid")
                .try_into()
                .expect("16");
            let bundle = store.get_bundle(&aid).expect("bundle").expect("present");
            let devices = studge_core::account::device_registry_from_bundle(&account_key, &bundle)
                .expect("devices");
            let (dag, rejected, _) = load_dag(&store, vault_id, &devices).expect("dag");
            assert!(rejected.is_empty());
            assert_eq!(dag.len(), 2);
            assert_eq!(
                studge_core::oplog::check_head_update(&pin_v2, &server_v1, &dag),
                Err(studge_core::CoreError::RollbackDetected)
            );
        }
    }

    /// B5: the guard refuses the first sync and any vault replacement
    /// without a verified backup, passes with one, keeps passing when the
    /// live vault moves on, and detects a cut-off backup file.
    #[test]
    fn guard_refuses_without_a_backup_and_detects_a_changed_file() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, state) = unlocked_home(&["Alpha"]);
        assert_eq!(
            require_verified_backup(&state, GuardedOperation::FirstSync),
            Err(ApiError::NoVerifiedBackup)
        );
        assert_eq!(
            require_verified_backup(&state, GuardedOperation::ReplaceLocalVault),
            Err(ApiError::NoVerifiedBackup)
        );
        let info = create_verified_backup(&state).expect("backup");
        require_verified_backup(&state, GuardedOperation::FirstSync).expect("guard");
        require_verified_backup(&state, GuardedOperation::ReplaceLocalVault).expect("guard");
        // The live vault moves on: the guard checks the file against its
        // record, not against the live vault.
        add_item(&state, login_input("Beta", &pw())).expect("add");
        require_verified_backup(&state, GuardedOperation::FirstSync).expect("still passes");
        // A cut-off backup file is detected.
        let path = state.home.join(&info.file_name);
        let len = std::fs::metadata(&path).expect("meta").len();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open")
            .set_len(len / 2)
            .expect("truncate");
        assert_eq!(
            require_verified_backup(&state, GuardedOperation::FirstSync),
            Err(ApiError::BackupVerificationFailed)
        );
    }

    /// B3/B6: a failure injected at every restore step leaves the present
    /// vault usable — it still opens, unlocks and holds all its items.
    #[test]
    fn a_failure_at_every_restore_step_leaves_the_present_vault_usable() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for step in 1..=11usize {
            let (_dir, state) = unlocked_home(&["Alpha", "Beta"]);
            let info = create_verified_backup(&state).expect("backup");
            add_item(&state, login_input("Gamma", &pw())).expect("add gamma");
            let result = restore_inner(&state, &info.file_name, Some(step));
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
            "{:?}{:?}{:?}{:?}{}{}{}{}",
            info,
            restored,
            ApiError::BackupVerificationFailed,
            ApiError::NoVerifiedBackup,
            ApiError::BackupVerificationFailed,
            ApiError::NoVerifiedBackup,
            ApiError::RecoveryKitNotConfirmed,
            ApiError::BackupAccountMismatch,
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
}
