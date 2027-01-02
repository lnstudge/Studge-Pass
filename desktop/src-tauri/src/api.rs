//! The desktop app's core logic, written as plain functions over an explicit
//! `AppState` so they are fully testable without a Tauri runtime.
//!
//! Secrets policy (SPEC §8, THREAT_MODEL R-07xx): the master password and
//! Secret Key live in the OS keyring or in memory only; decrypted item fields
//! are returned to JS only on explicit `reveal`/`copy` and the React state is
//! cleared on lock.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use studge_core::account::{create_account, unlock as unlock_account, UnlockedAccount};
use studge_core::crypto::aead::Envelope;
use studge_core::crypto::keys::AccountKey;
use studge_core::crypto::keys::VaultKey;
use studge_core::crypto::secret_key::SecretKey;
use studge_core::crypto::signing::{SigningKeyPair, Timestamp};
use studge_core::health::breach::{password_in_range, prefix5, BreachLookup};
use studge_core::health::cache::{
    cache_lookup, open_cache, seal_cache, CacheEntry, HIBP_CACHE_META_KEY,
};
use studge_core::health::sites::{verify_dataset, SiteDataset, SITES_SIGNING_PUBLIC_KEY};
use studge_core::oplog::head::VaultHead;
use studge_core::oplog::materialise;
use studge_core::oplog::op::{Op, OpHash, OpKind};
use studge_core::oplog::Dag;
use studge_core::storage::{LocalStore, SqliteStore};
use studge_core::vault::items::{Item, ItemKind, UrlMatch};
use studge_core::vault::templates::template;
use studge_sync_transports::HibpLookup;
use zeroize::Zeroizing;

use crate::keystore;

/// S3 verified local backup (work order 2026-12-30, part B): backend
/// functions and their tests only — no screens, no sync wiring yet.
pub mod backup;

/// Errors surfaced to the frontend. Never contain secret material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApiError {
    #[error("locked")]
    Locked,
    #[error("no account; run init first")]
    NoAccount,
    #[error("already unlocked")]
    AlreadyUnlocked,
    #[error("wrong master password or secret key")]
    WrongCredentials,
    #[error("item not found")]
    NoItem,
    #[error("field not found")]
    NoField,
    /// S2-C.2: an op failed DAG verification — never stored, never silent.
    #[error("an op failed verification and was not stored")]
    OpRejected,
    /// S2-C.3: the item has concurrent versions; a plain edit or delete
    /// must not silently pick one. Only an explicit resolve op (the S7
    /// conflict UI) may end the conflict.
    #[error("item has unresolved conflicting versions")]
    ItemConflicted,
    #[error("internal error")]
    Internal,
    /// K8 (founder): member removal stays off — K6 showed a removed
    /// member's post-removal ops still verify and open (R-0120); the
    /// signed revocation record (R-0107/R-0120, S5/S9) is REQUIRED first.
    #[error("Removing a member is not available yet")]
    RemovalDisabled,
    /// S3 (B1/B2): the recovery kit must be confirmed before a backup.
    #[error("confirm your recovery kit before making a backup")]
    RecoveryKitNotConfirmed,
    /// S3 (B2/B3): a backup file failed verification — integrity, schema,
    /// signatures, keys or the content comparison. Never a reported success.
    #[error("the backup file failed verification")]
    BackupVerificationFailed,
    /// S3 (B3): the backup belongs to a different account or vault.
    #[error("this backup belongs to a different account or vault")]
    BackupAccountMismatch,
    /// S3 (B3): the backup's schema version is not supported by this build.
    #[error("this backup's schema version is not supported by this build")]
    BackupSchemaUnsupported,
    /// S3 (B5): the guarded operation requires a verified backup of this vault.
    #[error("a verified backup of this vault is required first")]
    NoVerifiedBackup,
    /// S3 (B3): the name is not a plain backup file of this vault's folder.
    #[error("not a valid backup file of this vault")]
    BackupFileInvalid,
    /// S3 (B1): the vault is busy — another operation (for example a
    /// restore) holds SQLite's lock. Transient: ask the user to retry.
    #[error("the vault is busy with another operation; try again")]
    VaultBusy,
    /// S3 (B9): the disk is full — a write could not grow the database.
    #[error("the disk is full; free space and try again")]
    StorageFull,
    /// S3 (B3): the config names an account but the vault file is gone.
    /// Unlock must never silently create a new empty database instead.
    /// Names only a way out that really exists (B4: init refuses when the
    /// config already names an account, so "create a new account" is not
    /// one — restoring a backup is).
    #[error("the vault file is missing; restore a backup to recover the vault")]
    VaultFileMissing,
    /// S3 (B4): the recorded backup no longer contains every op now in the
    /// live vault — a new backup is needed before the guarded operation.
    #[error("a new backup is needed: the vault has changed since the last verified backup")]
    NewBackupNeeded,
    /// S3 (B3): the restore failed AND putting the old vault back failed
    /// too. Names the kept file so the user can recover manually.
    #[error("the restore failed and the old vault could not be put back; it is kept as {0}")]
    RollbackFailed(String),
    /// S3 (B2): the present vault could not be opened at all (damaged or a
    /// newer schema), so the restore was refused before touching it. Names
    /// the byte-for-byte copy that was kept.
    #[error("the present vault could not be opened, so the restore was refused; a byte-for-byte copy is kept as {0}")]
    PresentVaultUnreadable(String),
    /// S3 B3 (2026-12-30c): the present vault could not be copied through
    /// its own locked connection (too damaged), so the restore was refused
    /// BEFORE anything was touched. No second-handle copy is attempted while
    /// the lock is held — on POSIX, closing any handle to the file would
    /// drop this process's fcntl locks on it.
    #[error("the present vault is too damaged to copy, so the restore was refused before anything changed")]
    PresentVaultUncopyable,
    /// S3 B4 (2026-12-30c): the no-openable-vault restore path refuses when
    /// the present vault file can still be opened — the normal (unlocked)
    /// restore is the right tool there and keeps stronger guarantees.
    #[error(
        "the present vault file can still be opened; unlock and use the normal restore instead"
    )]
    PresentVaultOpenable,
    /// S3 B4: the present vault file was written by a newer version of Studge
    /// Pass and cannot be opened by this build (no downgrade path).
    #[error("the present vault file was written by a newer version of Studge Pass and cannot be opened by this build")]
    VaultFileNewerSchema,
    /// S3 B4: the vault file exists but is damaged and cannot be opened.
    /// Names only a way out that really exists (the B4 restore path).
    #[error("the vault file is damaged and cannot be opened; restore a backup")]
    VaultFileUnreadable,
    /// B2 (2027-01-02): the vault file is there but this build cannot open
    /// it (permissions, a read-only file, a directory in its place) — not
    /// missing and not damage. Nothing was changed.
    #[error(
        "the vault file exists but cannot be opened (check its permissions); nothing was changed"
    )]
    VaultFileNotOpenable,
    /// S3 B1 (2027-01-01b): the vault file opens but holds no account bundle
    /// for the account the config names — it is empty, replaced or damaged.
    #[error("the vault file does not hold this account's data; it may be empty, replaced or damaged — restore a backup to recover the vault")]
    VaultFileNoAccountBundle,
    /// S3 B1 (2027-01-01b): the vault file opens but its contents cannot be
    /// read or verified (the bundle, the vault keys or the history are
    /// damaged). Never a generic Internal.
    #[error("the vault file is damaged and cannot be read; restore a backup to recover the vault")]
    VaultFileDamaged,
    /// S3 B1 (2027-01-01b): the present vault's account bundle is readable
    /// but the given password does not open it — this can be a healthy vault
    /// with a newer password, so it is never replaced silently.
    #[error("the present vault is readable but this password does not open it (it may have a newer password); nothing was changed — unlock with its password and use the normal restore")]
    PresentVaultPasswordDiffers,
    /// S3 B4: init refuses when the config already names an account —
    /// creating a new account would orphan the existing vault.
    #[error("an account already exists on this computer; unlock it, or restore a backup of it")]
    AccountExists,
    /// S3 (B1): the vault changed while this write was being prepared (for
    /// example a restore replaced it) — the write was refused with a clear
    /// error, not silently lost.
    #[error("the vault changed while this write was being prepared; retry the action")]
    VaultChangedUnderneath,
    /// S3 B5 (2026-12-30c): the restore FINISHED — the overwrite and the
    /// post-verify succeeded, the live vault IS the restored backup — but
    /// refreshing the in-memory session failed. The session is locked; the
    /// user must unlock again against the restored vault. Never a generic
    /// error that reads as "the restore failed".
    #[error(
        "the vault was restored from the backup, but the session could not be refreshed; please unlock again"
    )]
    RestoredUnlockAgain,
}

impl From<studge_core::CoreError> for ApiError {
    fn from(error: studge_core::CoreError) -> Self {
        match error {
            studge_core::CoreError::StorageBusy => ApiError::VaultBusy,
            studge_core::CoreError::StorageFull => ApiError::StorageFull,
            studge_core::CoreError::UnknownParent => ApiError::VaultChangedUnderneath,
            _ => ApiError::Internal,
        }
    }
}

impl From<studge_core::crypto::CryptoError> for ApiError {
    fn from(_: studge_core::crypto::CryptoError) -> Self {
        ApiError::Internal
    }
}

/// Where the app keeps its data. `STUDGE_HOME` overrides for tests.
pub fn home_dir() -> PathBuf {
    if let Ok(v) = std::env::var("STUDGE_HOME") {
        return PathBuf::from(v);
    }
    let base = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    PathBuf::from(base).join(".studge")
}

/// Shared app state: at most one unlocked session, kept in memory only.
pub struct AppState {
    pub home: PathBuf,
    pub session: Mutex<Option<Session>>,
}

/// An unlocked session: account key + decrypted items, zeroized on drop.
pub struct Session {
    pub account_id_hex: String,
    pub items: Vec<Item>,
    pub vault_id: [u8; 16],
    pub device_id: [u8; 16],
    pub vk: VaultKey,
    /// S2-C.2: ops on disk that failed DAG verification at load (surfaced
    /// through Status.rejected_ops).
    pub rejected_ops: usize,
    /// Per-unlock health context (random reuse-hash key, wiped on drop).
    pub health_ctx: studge_core::health::HealthContext,
    account_key_bytes: Zeroizing<[u8; 32]>,
    /// Device signing seed; zeroized on drop. The SigningKeyPair is
    /// reconstructed from it per op.
    device_seed: Zeroizing<[u8; 32]>,
}

impl Drop for Session {
    fn drop(&mut self) {
        // The account key and every item field/url/custom/history/tag string
        // are Zeroizing, so they are zeroized here (R-0704). Parsed CBOR
        // trees in core are wiped by cbor::WipedEntries on drop. Residual
        // copies, documented in THREAT_MODEL.md: the decrypted payload buffer
        // in the AEAD open path, and the plain JS strings the webview holds
        // after reveal/copy until the frontend clears them.
        self.items.clear();
    }
}

impl AppState {
    pub fn new(home: PathBuf) -> Self {
        Self {
            home,
            session: Mutex::new(None),
        }
    }
}

/// Serializable, secret-free status.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Status {
    pub configured: bool,
    pub unlocked: bool,
    pub account_id: Option<String>,
    pub item_count: usize,
    /// S2-C.2: ops on disk that failed DAG verification at load. They stay
    /// on disk and the other items stay readable; this count makes the
    /// problem visible instead of silently dropping the ops.
    pub rejected_ops: usize,
}

/// Serializable, secret-free item summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ItemSummary {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub favourite: bool,
}

/// Serializable init result. The Secret Key is shown exactly once here (the
/// onboarding screen); it is also in the keyring for later unlocks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitInfo {
    pub account_id: String,
    pub secret_key: String,
    pub recovery_kit: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Result<Vec<u8>, ApiError> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::Internal);
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| ApiError::Internal))
        .collect()
}

fn read_config(home: &Path) -> Result<serde_json::Value, ApiError> {
    let path = home.join("config.json");
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| ApiError::Internal),
        Err(_) => Ok(serde_json::json!({})),
    }
}

fn write_config(home: &Path, cfg: &serde_json::Value) -> Result<(), ApiError> {
    std::fs::create_dir_all(home).map_err(|_| ApiError::Internal)?;
    let bytes = serde_json::to_vec(cfg).map_err(|_| ApiError::Internal)?;
    std::fs::write(home.join("config.json"), bytes).map_err(|_| ApiError::Internal)
}

/// S3 (B4): opening the configured vault file must never surface a bare
/// Internal — say what happened and name only ways out that really exist.
fn open_present_vault(db_path: &Path) -> Result<SqliteStore, ApiError> {
    // B1 (2027-01-01b): a zero-byte file is not a vault — refuse before
    // opening it read-write, which would create a schema inside it.
    if std::fs::metadata(db_path).map(|m| m.len()).unwrap_or(0) == 0 {
        return Err(ApiError::VaultFileUnreadable);
    }
    // B3 (2027-01-01b): never create — a missing vault file is data loss,
    // not a new empty database.
    SqliteStore::open_existing(db_path).map_err(|error| match error {
        studge_core::CoreError::VaultFileMissing => ApiError::VaultFileMissing,
        studge_core::CoreError::VaultFileUnreadable => ApiError::VaultFileNotOpenable,
        studge_core::CoreError::UnsupportedSchemaVersion => ApiError::VaultFileNewerSchema,
        studge_core::CoreError::StorageBusy => ApiError::VaultBusy,
        studge_core::CoreError::StorageFull => ApiError::StorageFull,
        _ => ApiError::VaultFileUnreadable,
    })
}

/// B1 (2027-01-01b): a vault-file CONTENT failure while opening or
/// unlocking — a clear error, never a generic Internal. Busy and full keep
/// their own errors.
fn vault_content_error(error: studge_core::CoreError) -> ApiError {
    match error {
        studge_core::CoreError::StorageBusy => ApiError::VaultBusy,
        studge_core::CoreError::StorageFull => ApiError::StorageFull,
        _ => ApiError::VaultFileDamaged,
    }
}

/// Every local account id (hex) that can be found: the config file plus every
/// account record in the local store. Best effort — an unreadable source
/// simply contributes nothing.
pub fn local_account_ids(home: &Path) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    if let Ok(cfg) = read_config(home) {
        if let Some(a) = cfg.get("account_id").and_then(|v| v.as_str()) {
            ids.push(a.to_string());
        }
    }
    // S3 (B3): never create a new empty database as a side effect of
    // listing accounts — only open a vault file that already exists.
    let db_path = home.join("studge.db");
    if db_path.is_file() {
        if let Ok(store) = SqliteStore::open(&db_path) {
            if let Ok(list) = store.list_account_ids() {
                ids.extend(list.iter().map(|id| hex(id)));
            }
        }
    }
    ids.sort();
    ids.dedup();
    ids
}

/// Removes legacy `pw:<account_id>` keyring entries for **every** local
/// account that can be found, not only the one being unlocked. Best effort: a
/// failure (keyring locked, entry already gone) never blocks startup or
/// unlock, is logged without any secret or account id, and is retried on the
/// next start. `sk:` and `dev:` entries are never touched.
pub fn cleanup_legacy_password_entries(home: &Path) {
    for id in local_account_ids(home) {
        if keystore::delete_stored_password(&id).is_err() {
            eprintln!(
                "studge-desktop: legacy keyring password cleanup failed for one local account; will retry on next start"
            );
        }
    }
}

/// `init`: create account + first device + default vault, persist bundle and
/// vault key in the local SQLite store, Secret Key + password in the OS
/// keyring. Returns the one-time Secret Key and recovery kit.
pub fn init(state: &AppState, password: &str) -> Result<InitInfo, ApiError> {
    if password.is_empty() {
        return Err(ApiError::WrongCredentials);
    }
    std::fs::create_dir_all(&state.home).map_err(|_| ApiError::Internal)?;
    // S3 (B4): never create a second account over a configured one — that
    // would orphan the existing vault. Fail-closed: an unreadable config
    // also refuses (read_config errors) rather than assuming no account.
    let existing = read_config(&state.home)?;
    if existing
        .get("account_id")
        .and_then(|v| v.as_str())
        .is_some()
    {
        return Err(ApiError::AccountExists);
    }
    let (mut bundle, secret_key, kit) = create_account(password)?;
    let device_seed: [u8; 32] =
        studge_core::crypto::random::array().map_err(|_| ApiError::Internal)?;
    let device_key = SigningKeyPair::from_seed(device_seed);
    let device_id: [u8; 16] =
        studge_core::crypto::random::array().map_err(|_| ApiError::Internal)?;
    let now = Timestamp::now().map_err(|_| ApiError::Internal)?;
    let mut account: UnlockedAccount =
        unlock_account(password, &secret_key, &bundle).map_err(|_| ApiError::WrongCredentials)?;
    let _cert = account
        .certify_device(device_id, device_key.public_bytes(), &now)
        .map_err(|_| ApiError::Internal)?;
    let (vault_id, vk, vk_env) = account.create_vault()?;
    bundle = account.seal()?;

    let store_path = state.home.join("studge.db");
    let mut store = SqliteStore::open(&store_path).map_err(ApiError::from)?;
    store.put_bundle(&bundle)?;
    store.put_vault_key(
        &vault_id,
        &studge_core::crypto::keys::vault_key_id(&vk, &vault_id),
        &vk_env,
    )?;

    let account_id_hex = hex(bundle.account_id());
    let sk_hex = secret_key.encode();
    keystore::store_secret_key(&account_id_hex, &sk_hex).map_err(|_| ApiError::Internal)?;
    keystore::store_device_seed(&account_id_hex, &hex(&device_seed))
        .map_err(|_| ApiError::Internal)?;

    let cfg = serde_json::json!({
        "account_id": account_id_hex,
        "device_id": hex(&device_id),
        "vault_id": hex(&vault_id),
        "identity_public": hex(account.identity_public()),
    });
    write_config(&state.home, &cfg)?;

    Ok(InitInfo {
        account_id: account_id_hex,
        secret_key: sk_hex,
        recovery_kit: format!(
            "account: {}\nsecret key: {}",
            hex(kit.account_id()),
            kit.secret_key().encode()
        ),
    })
}

/// `unlock`: verify the master password against the stored bundle and load
/// decrypted items into memory.
pub fn unlock(state: &AppState, password: &str) -> Result<Status, ApiError> {
    // Refuse before touching the keyring, config or store: a second unlock
    // must not decrypt anything (regression test:
    // second_unlock_is_refused_without_reading_the_store).
    {
        let guard = state.session.lock().map_err(|_| ApiError::Internal)?;
        if guard.is_some() {
            return Err(ApiError::AlreadyUnlocked);
        }
    }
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

    let sk_hex = keystore::load_secret_key(&account_id_hex)
        .map_err(|_| ApiError::Internal)?
        .ok_or(ApiError::NoAccount)?;
    let secret_key = SecretKey::decode(&sk_hex).map_err(|_| ApiError::WrongCredentials)?;
    let device_seed_hex = keystore::load_device_seed(&account_id_hex)
        .map_err(|_| ApiError::Internal)?
        .ok_or(ApiError::NoAccount)?;
    let device_seed_bytes = hex_decode(&device_seed_hex)?;
    let device_seed: [u8; 32] = device_seed_bytes
        .try_into()
        .map_err(|_| ApiError::Internal)?;

    // Hygiene: sweep legacy pw: keyring entries for every local account that
    // can be found (not only this one). Best effort — a failure never blocks
    // unlock, is logged without secrets or account ids, and is retried on the
    // next start. sk:/dev: entries are untouched.
    cleanup_legacy_password_entries(&state.home);

    // S3 (B3): the config names an account, so a missing vault file is
    // data loss — never silently create a new empty database here (that
    // would turn "vault file missing" into a confusing "no account").
    let db_path = state.home.join("studge.db");
    if !db_path.is_file() {
        return Err(ApiError::VaultFileMissing);
    }
    let mut store = open_present_vault(&db_path)?;
    let bundle = store
        .get_bundle(&aid)
        .map_err(vault_content_error)?
        .ok_or(ApiError::VaultFileNoAccountBundle)?;
    let account =
        unlock_account(password, &secret_key, &bundle).map_err(|_| ApiError::WrongCredentials)?;
    let account_key_bytes = Zeroizing::new(account.account_key_bytes());
    let account_key = AccountKey::from_bytes(*account_key_bytes);

    let devices = studge_core::account::device_registry_from_bundle(&account_key, &bundle)
        .map_err(|_| ApiError::VaultFileDamaged)?;
    // S2-C.2: no silent drops — ops the DAG refuses stay on disk, the other
    // items stay readable, and the count is surfaced through Status.
    let (dag, rejected, newly_accepted) = load_dag(&store, vid, &devices)?;
    mark_newly_accepted(&mut store, vid, &newly_accepted)?;
    // K2: every stored vault key is unwrapped and verified against its key
    // id (legacy rows are re-keyed); each op opens with the key it names.
    let ring = studge_core::oplog::load_vault_keyring(&mut store, &account_key, &vid, &dag)
        .map_err(vault_content_error)?;
    let materialised = materialise(&dag, &ring).map_err(|_| ApiError::VaultFileDamaged)?;
    let items: Vec<Item> = materialised.items().cloned().collect();
    // The session keeps the write key (K2 stopgap until K4); reading goes
    // through the ring loaded in open_vault.
    let vk = VaultKey::from_bytes(
        *ring
            .write_key()
            .map_err(|_| ApiError::VaultFileDamaged)?
            .as_bytes(),
    );

    let status = Status {
        configured: true,
        unlocked: true,
        account_id: Some(account_id_hex.clone()),
        item_count: items.len(),
        rejected_ops: rejected.len(),
    };
    let mut guard = state.session.lock().map_err(|_| ApiError::Internal)?;
    if guard.is_some() {
        // A concurrent unlock won the race; the items loaded above are
        // dropped here and their Zeroizing fields are wiped with them.
        return Err(ApiError::AlreadyUnlocked);
    }
    let device_id_bytes = hex_decode(
        cfg.get("device_id")
            .and_then(|v| v.as_str())
            .ok_or(ApiError::NoAccount)?,
    )?;
    let device_id: [u8; 16] = device_id_bytes.try_into().map_err(|_| ApiError::Internal)?;
    *guard = Some(Session {
        account_id_hex,
        items,
        vault_id: vid,
        device_id,
        vk,
        rejected_ops: rejected.len(),
        health_ctx: studge_core::health::HealthContext::new().map_err(|_| ApiError::Internal)?,
        account_key_bytes,
        device_seed: Zeroizing::new(device_seed),
    });
    Ok(status)
}

/// `lock`: drop the in-memory session (secrets are zeroized on drop).
pub fn lock(state: &AppState) -> Status {
    let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    let account_id = guard.as_ref().map(|s| s.account_id_hex.clone());
    guard.take();
    let configured = account_id.is_some()
        || read_config(&state.home)
            .map(|c| c.get("account_id").is_some())
            .unwrap_or(false);
    Status {
        configured,
        unlocked: false,
        account_id,
        item_count: 0,
        rejected_ops: 0,
    }
}

/// `status`: secret-free.
pub fn status(state: &AppState) -> Status {
    let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    match &*guard {
        Some(s) => Status {
            configured: true,
            unlocked: true,
            account_id: Some(s.account_id_hex.clone()),
            item_count: s.items.len(),
            rejected_ops: s.rejected_ops,
        },
        None => {
            let cfg = read_config(&state.home).unwrap_or(serde_json::json!({}));
            Status {
                configured: cfg.get("account_id").is_some(),
                unlocked: false,
                account_id: cfg
                    .get("account_id")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                item_count: 0,
                rejected_ops: 0,
            }
        }
    }
}

/// `list`: summaries only — never includes field values.
pub fn list(state: &AppState) -> Result<Vec<ItemSummary>, ApiError> {
    let guard = state.session.lock().map_err(|_| ApiError::Internal)?;
    let session = guard.as_ref().ok_or(ApiError::Locked)?;
    Ok(session
        .items
        .iter()
        .map(|item| ItemSummary {
            id: hex(item.id()),
            kind: item.kind().as_str().to_string(),
            title: item.field("title").unwrap_or("(untitled)").to_string(),
            favourite: item.favourite(),
        })
        .collect())
}

/// `reveal`: returns one decrypted field. Called only when the user explicitly
/// reveals a field; the frontend must clear it on lock.
pub fn reveal(state: &AppState, id_hex: &str, field: &str) -> Result<Zeroizing<String>, ApiError> {
    let guard = state.session.lock().map_err(|_| ApiError::Internal)?;
    let session = guard.as_ref().ok_or(ApiError::Locked)?;
    let id_bytes = hex_decode(id_hex)?;
    let id_arr: [u8; 16] = id_bytes.try_into().map_err(|_| ApiError::NoItem)?;
    let item = session
        .items
        .iter()
        .find(|i| *i.id() == id_arr)
        .ok_or(ApiError::NoItem)?;
    let value = item.field(field).ok_or(ApiError::NoField)?;
    Ok(Zeroizing::new(value.to_string()))
}

/// `copy`: same as reveal — the frontend owns the clipboard and its 30 s
/// auto-clear countdown (the webview has no direct clipboard access).
pub fn copy(state: &AppState, id_hex: &str, field: &str) -> Result<Zeroizing<String>, ApiError> {
    reveal(state, id_hex, field)
}

// ---------------------------------------------------------------------------
// Phase 7 flows: item CRUD, generator, import, devices, settings, TOTP view.
// Secrets still cross into JS only via reveal/copy/totp_code/generate.
// ---------------------------------------------------------------------------

/// All item kinds with their field templates, for the editor UI.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FieldView {
    pub name: String,
    pub label: String,
    pub secret: bool,
    pub required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KindView {
    pub kind: String,
    pub fields: Vec<FieldView>,
    pub urls: bool,
    pub custom: bool,
}

pub fn templates() -> Vec<KindView> {
    const KINDS: [ItemKind; 13] = [
        ItemKind::Login,
        ItemKind::Passkey,
        ItemKind::SecureNote,
        ItemKind::Card,
        ItemKind::Identity,
        ItemKind::SshKey,
        ItemKind::Aadhaar,
        ItemKind::Pan,
        ItemKind::Upi,
        ItemKind::Netbanking,
        ItemKind::DigiLocker,
        ItemKind::Passport,
        ItemKind::VoterId,
    ];
    KINDS
        .iter()
        .map(|kind| {
            let t = template(*kind);
            KindView {
                kind: kind.as_str().to_string(),
                fields: t
                    .fields
                    .iter()
                    .map(|f| FieldView {
                        name: f.name.to_string(),
                        label: f.label.to_string(),
                        secret: f.secret,
                        required: f.required,
                    })
                    .collect(),
                urls: t.urls,
                custom: t.custom,
            }
        })
        .collect()
}

/// One field of an item as seen by the UI. Secret values are never included;
/// they are fetched per-field via `reveal`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ItemFieldView {
    pub name: String,
    pub label: String,
    pub secret: bool,
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ItemView {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub favourite: bool,
    pub tags: Vec<String>,
    pub fields: Vec<ItemFieldView>,
    pub urls: Vec<String>,
    pub custom: Vec<ItemFieldView>,
    pub has_totp: bool,
}

/// Shared vault context for commands: store, vault id, vault key, device
/// registry and the current DAG.
struct VaultCtx {
    store: SqliteStore,
    vault_id: [u8; 16],
    ring: studge_core::oplog::VaultKeyRing,
    devices: studge_core::oplog::devices::DeviceRegistry,
    dag: Dag,
    /// S2-C.2: ops on disk that failed DAG verification at load.
    rejected_ops: Vec<OpHash>,
}

fn open_vault(state: &AppState) -> Result<(Session, VaultCtx), ApiError> {
    let session = {
        let guard = state.session.lock().map_err(|_| ApiError::Internal)?;
        guard.as_ref().ok_or(ApiError::Locked)?.clone_shallow()
    };
    let cfg = read_config(&state.home)?;
    let account_id_hex = cfg
        .get("account_id")
        .and_then(|v| v.as_str())
        .ok_or(ApiError::NoAccount)?
        .to_string();
    let aid: [u8; 16] = hex_decode(&account_id_hex)?
        .try_into()
        .map_err(|_| ApiError::Internal)?;
    // S3 (B3): same guard as unlock — a configured account with a missing
    // vault file is data loss, never a fresh empty database.
    let db_path = state.home.join("studge.db");
    if !db_path.is_file() {
        return Err(ApiError::VaultFileMissing);
    }
    let mut store = open_present_vault(&db_path)?;
    let bundle = store
        .get_bundle(&aid)
        .map_err(vault_content_error)?
        .ok_or(ApiError::VaultFileNoAccountBundle)?;
    let account_key_bytes = Zeroizing::new(session.account_key_bytes());
    let account_key = AccountKey::from_bytes(*account_key_bytes);
    let devices = studge_core::account::device_registry_from_bundle(&account_key, &bundle)
        .map_err(|_| ApiError::VaultFileDamaged)?;
    let vault_id = session.vault_id;
    let (dag, rejected_ops, newly_accepted) = load_dag(&store, vault_id, &devices)?;
    mark_newly_accepted(&mut store, vault_id, &newly_accepted)?;
    // K2: load every stored vault key (verified against its key id); each
    // op opens with the key it names.
    let ring = studge_core::oplog::load_vault_keyring(&mut store, &account_key, &vault_id, &dag)
        .map_err(vault_content_error)?;
    Ok((
        session,
        VaultCtx {
            store,
            vault_id,
            ring,
            devices,
            dag,
            rejected_ops,
        },
    ))
}

impl Session {
    /// Clone the session (items included — they are already decrypted in
    /// memory; refresh_items replaces the live list after each commit).
    fn clone_shallow(&self) -> Session {
        Session {
            account_id_hex: self.account_id_hex.clone(),
            items: self.items.clone(),
            vault_id: self.vault_id,
            device_id: self.device_id,
            vk: VaultKey::from_bytes(*self.vk.as_bytes()),
            rejected_ops: self.rejected_ops,
            health_ctx: studge_core::health::HealthContext::new()
                .expect("health context from OsRng"),
            account_key_bytes: Zeroizing::new(*self.account_key_bytes),
            device_seed: Zeroizing::new(*self.device_seed),
        }
    }

    fn account_key_bytes(&self) -> [u8; 32] {
        *self.account_key_bytes
    }

    fn device_key(&self) -> SigningKeyPair {
        SigningKeyPair::from_seed(*self.device_seed)
    }
}

/// Re-materialises the vault and replaces the session's item list.
fn refresh_items(state: &AppState, ctx: &VaultCtx) -> Result<(), ApiError> {
    let materialised = materialise(&ctx.dag, &ctx.ring).map_err(|_| ApiError::Internal)?;
    let items: Vec<Item> = materialised.items().cloned().collect();
    let mut guard = state.session.lock().map_err(|_| ApiError::Internal)?;
    if let Some(session) = guard.as_mut() {
        session.items = items;
        session.rejected_ops = ctx.rejected_ops.len();
    }
    Ok(())
}

/// S2-C.2: loads a vault's DAG from the store. An op the DAG refuses is
/// NOT silently dropped: it stays on disk, the other ops still load, and
/// its hash is returned so the caller can surface a visible, specific
/// error (Status.rejected_ops).
fn load_dag(
    store: &SqliteStore,
    vault_id: [u8; 16],
    devices: &studge_core::oplog::devices::DeviceRegistry,
) -> Result<(Dag, Vec<OpHash>, Vec<OpHash>), ApiError> {
    let mut dag = Dag::new(vault_id);
    let mut rejected = Vec::new();
    let mut newly_accepted = Vec::new();
    // S2-C.6: ops this device has already verified and accepted are never
    // re-judged by revocation time on reopen — a device removed after its
    // ops were accepted does not invalidate this device's own history.
    // Signatures are still checked on both paths.
    let accepted: std::collections::BTreeSet<OpHash> = store
        .list_accepted_ops(&vault_id)
        .map_err(vault_content_error)?
        .into_iter()
        .collect();
    for op in store.list_ops(&vault_id).map_err(vault_content_error)? {
        let hash = op.hash().map_err(vault_content_error)?;
        let result = if accepted.contains(&hash) {
            dag.add_accepted(op, devices)
        } else {
            dag.add(op, devices)
        };
        match result {
            Ok(_) => {
                if !accepted.contains(&hash) {
                    newly_accepted.push(hash);
                }
            }
            Err(_) => rejected.push(hash),
        }
    }
    Ok((dag, rejected, newly_accepted))
}

/// S2-C.6: persists the acceptance of the ops that just loaded or were
/// just committed, so a later reopen never re-judges them by revocation
/// time. Failures here are not fatal to unlock — the ops are still
/// readable this session — but they are surfaced as Internal so the bug
/// is visible in tests.
fn mark_newly_accepted(
    store: &mut SqliteStore,
    vault_id: [u8; 16],
    hashes: &[OpHash],
) -> Result<(), ApiError> {
    for hash in hashes {
        store
            .mark_op_accepted(&vault_id, hash)
            .map_err(ApiError::from)?;
    }
    Ok(())
}

/// S2-C.2: verify first, then store. An op the DAG refuses never reaches
/// the store, and the caller gets a specific error. Test-only since
/// commit_op writes through commit_sync_point.
#[cfg(test)]
fn store_verified_op(
    store: &mut SqliteStore,
    dag: &mut Dag,
    devices: &studge_core::oplog::devices::DeviceRegistry,
    stored: &studge_core::oplog::op::StoredOp,
) -> Result<(), ApiError> {
    dag.add(stored.clone(), devices)
        .map_err(|_| ApiError::OpRejected)?;
    store.put_op(stored).map_err(|_| ApiError::Internal)?;
    // S2-C.6: the op is now accepted by this device — record it.
    let hash = stored.hash().map_err(|_| ApiError::Internal)?;
    store
        .mark_op_accepted(stored.op().vault_id(), &hash)
        .map_err(|_| ApiError::Internal)?;
    Ok(())
}

/// Seals, signs and stores one op, then advances the vault head.
fn commit_op(
    state: &AppState,
    ctx: &mut VaultCtx,
    session: &Session,
    kind: OpKind,
    item_id: [u8; 16],
    payload: &[u8],
) -> Result<(), ApiError> {
    let now = Timestamp::now().map_err(|_| ApiError::Internal)?;
    let parents: Vec<_> = ctx.dag.heads();
    let lamport = ctx.dag.lamport_max() + 1;
    let envelope = Op::seal_payload(
        ctx.ring.write_key().map_err(|_| ApiError::Internal)?,
        &ctx.vault_id,
        &item_id,
        kind,
        payload,
    )
    .map_err(|_| ApiError::Internal)?;
    let op_id: [u8; 16] = studge_core::crypto::random::array().map_err(|_| ApiError::Internal)?;
    let device_key = session.device_key();
    let stored = Op::new(
        ctx.vault_id,
        op_id,
        parents,
        lamport,
        session.device_id,
        now.clone(),
        kind,
        Some(item_id),
        envelope,
        studge_core::crypto::keys::vault_key_id(
            ctx.ring.write_key().map_err(|_| ApiError::Internal)?,
            &ctx.vault_id,
        ),
    )
    .map_err(|_| ApiError::Internal)?
    .sign(&device_key)
    .map_err(|_| ApiError::Internal)?;
    // S2-C.2: verify first, then store — an op the DAG refuses never
    // reaches the store, and the caller gets a specific error.
    ctx.dag
        .add(stored.clone(), &ctx.devices)
        .map_err(|_| ApiError::OpRejected)?;
    let hash = stored.hash().map_err(|_| ApiError::Internal)?;
    let head = VaultHead::create(
        &device_key,
        ctx.vault_id,
        session.device_id,
        ctx.dag.heads(),
        ctx.dag.len() as u64,
        ctx.dag.lamport_max(),
        now,
    )
    .map_err(|_| ApiError::Internal)?;
    // S2-C.1: op, local head and the acceptance record in ONE transaction,
    // so a crash between the writes leaves either all of them or none.
    ctx.store
        .commit_sync_point(&ctx.vault_id, &[stored], Some(&head), None, &[hash])
        .map_err(ApiError::from)?;
    refresh_items(state, ctx)
}

/// `item_view`: full non-secret view of one item.
pub fn item_view(state: &AppState, id_hex: &str) -> Result<ItemView, ApiError> {
    let guard = state.session.lock().map_err(|_| ApiError::Internal)?;
    let session = guard.as_ref().ok_or(ApiError::Locked)?;
    let id_arr: [u8; 16] = hex_decode(id_hex)?
        .try_into()
        .map_err(|_| ApiError::NoItem)?;
    let item = session
        .items
        .iter()
        .find(|i| *i.id() == id_arr)
        .ok_or(ApiError::NoItem)?;
    let t = template(item.kind());
    let fields = t
        .fields
        .iter()
        .map(|spec| ItemFieldView {
            name: spec.name.to_string(),
            label: spec.label.to_string(),
            secret: spec.secret,
            value: if spec.secret {
                None
            } else {
                item.field(spec.name).map(|v| v.to_string())
            },
        })
        .collect();
    let custom = item
        .custom()
        .iter()
        .map(|c| ItemFieldView {
            name: c.label().to_string(),
            label: c.label().to_string(),
            secret: c.hidden(),
            value: if c.hidden() {
                None
            } else {
                Some(c.value().to_string())
            },
        })
        .collect();
    Ok(ItemView {
        id: id_hex.to_string(),
        kind: item.kind().as_str().to_string(),
        title: item.field("title").unwrap_or("").to_string(),
        favourite: item.favourite(),
        tags: item.tags().iter().map(|t| t.to_string()).collect(),
        urls: item.urls().iter().map(|u| u.url().to_string()).collect(),
        fields,
        custom,
        has_totp: item.field("totp").is_some(),
    })
}

/// Input for add/update: field name -> value, urls, tags, favourite.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemInput {
    pub kind: String,
    pub fields: Vec<(String, String)>,
    pub urls: Vec<String>,
    pub tags: Vec<String>,
    pub favourite: bool,
}

fn build_item(input: &ItemInput, vault_id: [u8; 16], id: [u8; 16]) -> Result<Item, ApiError> {
    let now = Timestamp::now().map_err(|_| ApiError::Internal)?;
    let kind = ItemKind::parse(&input.kind).map_err(|_| ApiError::Internal)?;
    let mut item = Item::new(id, vault_id, kind, now.clone()).map_err(|_| ApiError::Internal)?;
    for (name, value) in &input.fields {
        item.set_field(name, value, &now)
            .map_err(|_| ApiError::Internal)?;
    }
    for url in &input.urls {
        item.add_url(url, UrlMatch::ExactHost, &now)
            .map_err(|_| ApiError::Internal)?;
    }
    item.set_tags(input.tags.clone(), &now)
        .map_err(|_| ApiError::Internal)?;
    item.set_favourite(input.favourite, &now);
    Ok(item)
}

/// `add_item`: create an item and commit a Create op.
pub fn add_item(state: &AppState, input: ItemInput) -> Result<ItemSummary, ApiError> {
    let (session, mut ctx) = open_vault(state)?;
    let item_id: [u8; 16] = studge_core::crypto::random::array().map_err(|_| ApiError::Internal)?;
    let item = build_item(&input, ctx.vault_id, item_id)?;
    let payload = item.to_payload_bytes().map_err(|_| ApiError::Internal)?;
    commit_op(state, &mut ctx, &session, OpKind::Create, item_id, &payload)?;
    Ok(ItemSummary {
        id: hex(&item_id),
        kind: item.kind().as_str().to_string(),
        title: item.field("title").unwrap_or("(untitled)").to_string(),
        favourite: item.favourite(),
    })
}

/// `update_item`: apply edits and commit an Update op on the same item id.
pub fn update_item(
    state: &AppState,
    id_hex: &str,
    input: ItemInput,
) -> Result<ItemSummary, ApiError> {
    let (session, mut ctx) = open_vault(state)?;
    let id_arr: [u8; 16] = hex_decode(id_hex)?
        .try_into()
        .map_err(|_| ApiError::NoItem)?;
    // S2-C.3: a plain edit must not silently end an open conflict — only
    // an explicit resolve op may (the conflict UI arrives with S7).
    reject_if_conflicted(&ctx, &id_arr)?;
    let existing = session
        .items
        .iter()
        .find(|i| *i.id() == id_arr)
        .ok_or(ApiError::NoItem)?;
    let mut item = build_item(&input, ctx.vault_id, id_arr)?;
    // S2-C.4: an edit must not drop the item's saved field history.
    item.carry_history_from(existing);
    let payload = item.to_payload_bytes().map_err(|_| ApiError::Internal)?;
    commit_op(state, &mut ctx, &session, OpKind::Update, id_arr, &payload)?;
    Ok(ItemSummary {
        id: id_hex.to_string(),
        kind: item.kind().as_str().to_string(),
        title: item.field("title").unwrap_or("(untitled)").to_string(),
        favourite: item.favourite(),
    })
}

/// `delete_item`: commit a Delete op (empty sealed payload).
pub fn delete_item(state: &AppState, id_hex: &str) -> Result<(), ApiError> {
    let (session, mut ctx) = open_vault(state)?;
    let id_arr: [u8; 16] = hex_decode(id_hex)?
        .try_into()
        .map_err(|_| ApiError::NoItem)?;
    // S2-C.3: same guard as update_item — no silent conflict resolution.
    reject_if_conflicted(&ctx, &id_arr)?;
    if !session.items.iter().any(|i| *i.id() == id_arr) {
        return Err(ApiError::NoItem);
    }
    commit_op(state, &mut ctx, &session, OpKind::Delete, id_arr, &[])?;
    Ok(())
}

/// S2-C.3: refuses a plain edit or delete while the item has concurrent
/// versions. Only an explicit resolve op whose parents are the competing
/// tips may end the conflict.
fn reject_if_conflicted(ctx: &VaultCtx, id_arr: &[u8; 16]) -> Result<(), ApiError> {
    let materialised = materialise(&ctx.dag, &ctx.ring).map_err(|_| ApiError::Internal)?;
    if materialised.is_conflicted(id_arr) {
        return Err(ApiError::ItemConflicted);
    }
    Ok(())
}

/// `generate_password`: a fresh password from core's generator. Returned like
/// a reveal — the caller must clear it when done.
pub fn generate_password(length: usize, symbols: bool) -> Result<Zeroizing<String>, ApiError> {
    let options = studge_core::generate::PasswordOptions {
        length: length.clamp(8, 128),
        lowercase: true,
        uppercase: true,
        digits: true,
        symbols,
        exclude_ambiguous: true,
    };
    studge_core::generate::generate_password(&options).map_err(|_| ApiError::Internal)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportReportView {
    pub imported: usize,
    pub skipped: usize,
}

/// `import_items`: parse an export file (format: csv|bitwarden|1password|
/// chrome|dashlane|proton|apple) supplied as text by the frontend (the
/// webview has no fs permission), and commit one Create op per parsed item.
/// Untrusted input is parsed by core's strict importers only.
pub fn import_items(
    state: &AppState,
    format: &str,
    content: &str,
) -> Result<ImportReportView, ApiError> {
    let (session, mut ctx) = open_vault(state)?;
    let outcome = match format {
        "csv" => {
            let mapping = studge_core::import::generic::ColumnMapping {
                title: Some(0),
                username: Some(1),
                password: Some(2),
                url: Some(3),
                notes: Some(4),
                totp: None,
            };
            studge_core::import::generic::import(content, &mapping)
        }
        "bitwarden" => studge_core::import::bitwarden::import_json(content.as_bytes()),
        "bitwarden-csv" => studge_core::import::bitwarden::import_csv(content),
        "1password" => studge_core::import::onepassword::import(content.as_bytes()),
        "chrome" => studge_core::import::chrome::import(content),
        "dashlane" => studge_core::import::dashlane::import(content),
        "proton" => studge_core::import::proton::import(content.as_bytes()),
        "apple" => studge_core::import::apple::import(content),
        _ => return Err(ApiError::Internal),
    }
    .map_err(|_| ApiError::Internal)?;
    let now = Timestamp::now().map_err(|_| ApiError::Internal)?;
    let mut imported = 0usize;
    for parsed in &outcome.items {
        let item_id: [u8; 16] =
            studge_core::crypto::random::array().map_err(|_| ApiError::Internal)?;
        let item = parsed
            .clone()
            .into_item(ctx.vault_id, item_id, &now)
            .map_err(|_| ApiError::Internal)?;
        let payload = item.to_payload_bytes().map_err(|_| ApiError::Internal)?;
        commit_op(state, &mut ctx, &session, OpKind::Create, item_id, &payload)?;
        imported += 1;
    }
    Ok(ImportReportView {
        imported,
        skipped: outcome.report.skipped_count(),
    })
}

/// `list_devices`: devices certified on this account (secret-free).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceView {
    pub id: String,
    pub created_at: String,
    pub revoked: bool,
    pub current: bool,
}

pub fn list_devices(state: &AppState) -> Result<Vec<DeviceView>, ApiError> {
    let (session, _ctx) = open_vault(state)?;
    let cfg = read_config(&state.home)?;
    let current_hex = cfg.get("device_id").and_then(|v| v.as_str()).unwrap_or("");
    let aid: [u8; 16] = hex_decode(&session.account_id_hex)?
        .try_into()
        .map_err(|_| ApiError::Internal)?;
    let store = SqliteStore::open(&state.home.join("studge.db")).map_err(ApiError::from)?;
    let bundle = store
        .get_bundle(&aid)
        .map_err(ApiError::from)?
        .ok_or(ApiError::NoAccount)?;
    let account_key = AccountKey::from_bytes(session.account_key_bytes());
    let devices = studge_core::account::device_registry_from_bundle(&account_key, &bundle)
        .map_err(|_| ApiError::Internal)?;
    Ok(devices
        .certificates()
        .iter()
        .map(|cert| DeviceView {
            id: hex(cert.device_id()),
            created_at: cert.created_at().as_str().to_string(),
            revoked: devices.revoked_at(cert.device_id()).is_some(),
            current: hex(cert.device_id()) == current_hex,
        })
        .collect())
}

/// `totp_code`: current TOTP code for an item, computed in Rust (the secret
/// never crosses IPC). Returned like a reveal.
pub fn totp_code(state: &AppState, id_hex: &str) -> Result<Option<Zeroizing<String>>, ApiError> {
    let guard = state.session.lock().map_err(|_| ApiError::Internal)?;
    let session = guard.as_ref().ok_or(ApiError::Locked)?;
    let id_arr: [u8; 16] = hex_decode(id_hex)?
        .try_into()
        .map_err(|_| ApiError::NoItem)?;
    let item = session
        .items
        .iter()
        .find(|i| *i.id() == id_arr)
        .ok_or(ApiError::NoItem)?;
    let Some(uri) = item.field("totp") else {
        return Ok(None);
    };
    let totp = studge_core::totp::TotpConfig::from_field(uri).map_err(|_| ApiError::NoField)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| ApiError::Internal)?
        .as_secs();
    let code = totp.code_at(now).map_err(|_| ApiError::Internal)?;
    Ok(Some(code))
}

/// App settings persisted in config.json (never secret).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Settings {
    pub auto_lock_minutes: u32,
    pub clipboard_seconds: u32,
    pub theme: String,
    pub language: String,
    /// Opt-in HIBP breach check (SPEC §8.3, D-1001). OFF by default.
    pub hibp_enabled: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: 10,
            clipboard_seconds: 30,
            theme: "system".to_string(),
            language: "en".to_string(),
            hibp_enabled: false,
        }
    }
}

pub fn get_settings(state: &AppState) -> Settings {
    let cfg = read_config(&state.home).unwrap_or(serde_json::json!({}));
    let get = |key: &str| cfg.get(key).and_then(|v| v.as_str()).map(String::from);
    let num = |key: &str, default: u32| {
        cfg.get(key)
            .and_then(|v| v.as_u64())
            .map(|v| v as u32)
            .unwrap_or(default)
    };
    let mut s = Settings::default();
    if let Some(v) = get("theme") {
        s.theme = v;
    }
    if let Some(v) = get("language") {
        s.language = v;
    }
    s.auto_lock_minutes = num("auto_lock_minutes", s.auto_lock_minutes);
    s.clipboard_seconds = num("clipboard_seconds", s.clipboard_seconds);
    if let Some(v) = cfg.get("hibp_enabled").and_then(|v| v.as_bool()) {
        s.hibp_enabled = v;
    }
    s
}

pub fn set_settings(state: &AppState, settings: Settings) -> Result<Settings, ApiError> {
    let mut cfg = read_config(&state.home)?;
    for (key, value) in [
        (
            "auto_lock_minutes",
            serde_json::json!(settings.auto_lock_minutes),
        ),
        (
            "clipboard_seconds",
            serde_json::json!(settings.clipboard_seconds),
        ),
        ("theme", serde_json::json!(settings.theme)),
        ("language", serde_json::json!(settings.language)),
        ("hibp_enabled", serde_json::json!(settings.hibp_enabled)),
    ] {
        cfg[key] = value;
    }
    // Switching the breach check off wipes the encrypted cache (D-1001).
    let was_enabled = read_config(&state.home)
        .ok()
        .and_then(|c| c.get("hibp_enabled").and_then(|v| v.as_bool()))
        .unwrap_or(false);
    if was_enabled && !settings.hibp_enabled {
        let mut store = SqliteStore::open(&state.home.join("studge.db")).map_err(ApiError::from)?;
        store
            .delete_meta(HIBP_CACHE_META_KEY)
            .map_err(|_| ApiError::Internal)?;
    }
    write_config(&state.home, &cfg)?;
    Ok(settings)
}

/// Health dashboard view (Phase 10, SPEC §8). Secret-free: scores, findings,
/// item ids/titles/urls only — never passwords or hashes.
#[derive(Debug, Clone, Serialize)]
pub struct HealthView {
    pub report: studge_core::health::HealthReport,
    /// "off" | "ran" | "error" — whether the opt-in HIBP check ran.
    pub hibp: String,
}

/// The signed site-capability dataset embedded in the binary, verified on
/// load against the project public key. Hard error on tamper.
fn embedded_sites() -> Result<SiteDataset, ApiError> {
    let bytes = include_bytes!("../../../core/data/sites-v1.json");
    verify_dataset(bytes, &SITES_SIGNING_PUBLIC_KEY).map_err(|_| ApiError::Internal)
}

/// Opt-in breach check (D-1001): one HIBP range request per unique 5-char
/// prefix, at most one in flight, results cached encrypted in the vault store
/// for 7 days. A network error does not fail the report; it is reported as
/// hibp="error" and only cached results are used.
fn run_breach_check(
    session: &Session,
    store: &mut SqliteStore,
    now_unix: u64,
) -> Result<(std::collections::BTreeSet<[u8; 16]>, bool), ApiError> {
    let lookup = HibpLookup::new().map_err(|_| ApiError::Internal)?;
    let vid = session.vault_id;
    let vk = &session.vk;
    // Load the encrypted cache; tamper is a hard error (never "repair").
    let mut entries: Vec<CacheEntry> = match store
        .get_meta(HIBP_CACHE_META_KEY)
        .map_err(|_| ApiError::Internal)?
    {
        None => Vec::new(),
        Some(bytes) => {
            let env = Envelope::from_cbor(&bytes).map_err(|_| ApiError::Internal)?;
            open_cache(vk, &vid, &env, now_unix)
                .map_err(|_| ApiError::Internal)?
                .0
        }
    };
    let mut breached = std::collections::BTreeSet::new();
    let mut network_ok = true;
    for item in &session.items {
        let value = item
            .field(studge_core::vault::items::field_cred())
            .unwrap_or("");
        if value.is_empty() {
            continue;
        }
        let prefix = prefix5(value);
        if let Some(suffixes) = cache_lookup(&entries, &prefix) {
            if password_in_range(suffixes, value) {
                breached.insert(*item.id());
            }
            continue;
        }
        match lookup.range(&prefix) {
            Ok(suffixes) => {
                if password_in_range(&suffixes, value) {
                    breached.insert(*item.id());
                }
                entries.push(CacheEntry {
                    prefix,
                    suffixes,
                    fetched_at_unix: now_unix,
                });
            }
            Err(_) => {
                network_ok = false;
            }
        }
    }
    // Persist the (possibly extended) cache, encrypted.
    let env = seal_cache(vk, &vid, &entries).map_err(|_| ApiError::Internal)?;
    let bytes = env.to_cbor().map_err(|_| ApiError::Internal)?;
    store
        .put_meta(HIBP_CACHE_META_KEY, &bytes)
        .map_err(|_| ApiError::Internal)?;
    Ok((breached, network_ok))
}

/// `health_report`: compute the SPEC §8 report on-device. When the opt-in
/// HIBP setting is on, the breach check runs first (network, k-anonymity).
pub fn health_report(state: &AppState) -> Result<HealthView, ApiError> {
    let guard = state.session.lock().map_err(|_| ApiError::Internal)?;
    let session = guard.as_ref().ok_or(ApiError::Locked)?;
    let now = studge_core::crypto::signing::Timestamp::now().map_err(|_| ApiError::Internal)?;
    let now_unix = now.unix_seconds() as u64;
    let sites = embedded_sites().ok();
    let settings = get_settings(state);
    let (breached, hibp) = if settings.hibp_enabled {
        let mut store = SqliteStore::open(&state.home.join("studge.db")).map_err(ApiError::from)?;
        match run_breach_check(session, &mut store, now_unix) {
            Ok((ids, ok)) => (ids, if ok { "ran" } else { "error" }.to_string()),
            Err(_) => (Default::default(), "error".to_string()),
        }
    } else {
        (Default::default(), "off".to_string())
    };
    let report = studge_core::health::report(
        &session.health_ctx,
        &session.items,
        &now,
        sites.as_ref(),
        &breached,
    )
    .map_err(ApiError::from)?;
    Ok(HealthView { report, hibp })
}

// ── Phase 11: sharing (SPEC §9) ─────────────────────────────────────────────
//
// Client-side flows only: relay submission of these payloads is follow-up
// issue #80 (desktop has no relay session yet). Codes and links are not
// vault secret material (the code authenticates the invitee to the owner only,
// §9.6); the VK itself never crosses IPC.

use studge_core::account::{
    identity_encryption_public_from_secret, identity_secrets_from_bundle,
    identity_signing_from_bundle, kem_public_from_seed,
};
use studge_core::crypto::hpke::XwingRecipient;
use studge_core::crypto::keys::{derive_xwing_seed, wrap_vault_key};
use studge_core::kt::KtEntry;
use studge_core::share::capability::{Capability, Role, SignedCapability};
use studge_core::share::invite::{verify_acceptance, Acceptance, Invite, InviteCode};
use studge_core::share::ops::{apply_membership_op, build_membership_op, build_removal_ops};
use studge_core::share::rotate::VkShareWrap;
use studge_core::share::safety::{safety_code, IdentityPair};
use studge_core::share::state::MembershipView;

/// `POST /v1/keys` payload: hex(CBOR entry) + hex(sig) (SPEC §9.3).
#[derive(Serialize, Deserialize)]
pub struct KtEntryView {
    pub entry: String,
    pub sig: String,
}

/// A freshly created invite (SPEC §9.6): link (channel 1) and code
/// (channel 2) are returned separately; the UI never encodes them together.
#[derive(Serialize, Deserialize)]
pub struct InviteView {
    pub link: String,
    pub code: String,
    pub role: String,
    pub expires_at: String,
}

/// What the invitee builds from a link + code, plus the invite fields to show.
#[derive(Serialize, Deserialize)]
pub struct AcceptanceView {
    pub acceptance: String,
    pub owner_key_fingerprint: String,
    pub vault_id: String,
    pub role: String,
    pub expires_at: String,
}

/// The owner-side verification result (SPEC §9.6): who is asking to join.
#[derive(Serialize, Deserialize)]
pub struct VerifiedAcceptanceView {
    pub invitee_account_id: String,
    pub invitee_key_fingerprint: String,
}

#[derive(Serialize, Deserialize)]
pub struct MemberView {
    pub account_id: String,
    pub role: String,
    pub key_fingerprint: String,
}

#[derive(Serialize, Deserialize)]
pub struct ShareOverview {
    pub key_epoch: u64,
    pub members: Vec<MemberView>,
}

struct ShareCtx {
    account_id: [u8; 16],
    identity: SigningKeyPair,
    kem_seed: Zeroizing<[u8; 64]>,
    enc_secret: Zeroizing<[u8; 32]>,
    /// Account key bytes (Copy); needed by the Phase 12 recovery setup,
    /// which seals the AK into the k_rec envelope.
    account_key_bytes: [u8; 32],
}

impl ShareCtx {
    fn identity_pair(&self) -> Result<IdentityPair, ApiError> {
        let xwing_seed =
            derive_xwing_seed(&self.kem_seed, &self.account_id).map_err(|_| ApiError::Internal)?;
        Ok(IdentityPair {
            account_id: self.account_id,
            ed25519: self.identity.public_bytes(),
            x25519: identity_encryption_public_from_secret(&self.enc_secret),
            mlkem768: kem_public_from_seed(&self.kem_seed).map_err(|_| ApiError::Internal)?,
            xwing: XwingRecipient::from_seed(*xwing_seed)
                .public_bytes()
                .map_err(|_| ApiError::Internal)?,
        })
    }
}

fn with_share<R>(
    state: &AppState,
    f: impl FnOnce(&Session, &mut SqliteStore, &ShareCtx) -> Result<R, ApiError>,
) -> Result<R, ApiError> {
    let guard = state.session.lock().map_err(|_| ApiError::Internal)?;
    let session = guard.as_ref().ok_or(ApiError::Locked)?;
    let mut store = SqliteStore::open(&state.home.join("studge.db")).map_err(ApiError::from)?;
    let account_id: [u8; 16] = hex_decode(&session.account_id_hex)?
        .try_into()
        .map_err(|_| ApiError::Internal)?;
    let bundle = store
        .get_bundle(&account_id)
        .map_err(|_| ApiError::Internal)?
        .ok_or(ApiError::NoAccount)?;
    let ak = AccountKey::from_bytes(session.account_key_bytes());
    let identity = identity_signing_from_bundle(&ak, &bundle)?;
    let (kem_seed, enc_secret) = identity_secrets_from_bundle(&ak, &bundle)?;
    let ctx = ShareCtx {
        account_id,
        identity,
        kem_seed,
        enc_secret,
        account_key_bytes: *ak.as_bytes(),
    };
    f(session, &mut store, &ctx)
}

/// The current membership view, rebuilt from the signed ops (D-1102).
fn load_membership_view(
    session: &Session,
    store: &mut SqliteStore,
    ctx: &ShareCtx,
) -> Result<MembershipView, ApiError> {
    let owner_fp = KtEntry::key_fingerprint(&ctx.identity.public_bytes());
    let now = Timestamp::now().map_err(|_| ApiError::Internal)?;
    let mut view = MembershipView::genesis(session.vault_id, ctx.account_id, owner_fp, &now);
    // F1: replay ONLY DAG-verified ops, in DAG order, each opened with the
    // key it names - the one shared core function the CLI also uses. The old
    // code replayed raw stored ops with the single current key. A rejected op
    // fails loudly instead of being silently skipped.
    let ak = AccountKey::from_bytes(session.account_key_bytes());
    let bundle = store
        .get_bundle(&ctx.account_id)
        .map_err(|_| ApiError::Internal)?
        .ok_or(ApiError::NoAccount)?;
    let devices = studge_core::account::device_registry_from_bundle(&ak, &bundle)
        .map_err(|_| ApiError::Internal)?;
    let (dag, rejected, _newly) = load_dag(store, session.vault_id, &devices)?;
    if !rejected.is_empty() {
        return Err(ApiError::OpRejected);
    }
    let ring = studge_core::oplog::load_vault_keyring(store, &ak, &session.vault_id, &dag)?;
    studge_core::share::ops::replay_membership_ops(
        &mut view,
        &dag,
        &ring,
        &ctx.identity.public_bytes(),
    )?;
    Ok(view)
}

fn overview(view: &MembershipView) -> ShareOverview {
    ShareOverview {
        key_epoch: view.key_epoch(),
        members: view
            .members()
            .iter()
            .map(|(account, entry)| MemberView {
                account_id: hex(account),
                role: entry.role.as_str().to_string(),
                key_fingerprint: hex(&entry.key_fingerprint),
            })
            .collect(),
    }
}

/// `share_kt_entry`: the signed KT entry payload for the relay (SPEC §9.3).
pub fn share_kt_entry(state: &AppState) -> Result<KtEntryView, ApiError> {
    with_share(state, |_session, _store, ctx| {
        let pair = ctx.identity_pair()?;
        let entry = KtEntry {
            account_id: pair.account_id,
            ed25519: pair.ed25519,
            x25519: pair.x25519,
            mlkem768: pair.mlkem768,
            xwing: pair.xwing,
            epoch: 1,
        };
        let sig = entry.sign(&ctx.identity)?;
        Ok(KtEntryView {
            entry: hex(&entry.to_cbor()?),
            sig: hex(&sig),
        })
    })
}

/// `share_invite_create`: link + code for a new invite (SPEC §9.6).
pub fn share_invite_create(state: &AppState, role: String) -> Result<InviteView, ApiError> {
    let role = Role::parse(&role)?;
    with_share(state, |session, _store, ctx| {
        let now = Timestamp::now().map_err(|_| ApiError::Internal)?;
        let (invite, sig) = Invite::create(
            &ctx.identity,
            ctx.account_id,
            session.vault_id,
            role,
            1,
            &now,
        )?;
        let link = invite.to_link(&sig)?;
        let code = InviteCode::generate()?;
        Ok(InviteView {
            link,
            code: code.to_display(),
            role: role.as_str().to_string(),
            expires_at: invite.expires_at.as_str().to_string(),
        })
    })
}

/// `share_build_acceptance`: the invitee builds the acceptance payload from a
/// link + code. The code never leaves this device for the relay (§9.6).
pub fn share_build_acceptance(
    state: &AppState,
    link: String,
    code: String,
) -> Result<AcceptanceView, ApiError> {
    with_share(state, |_session, _store, ctx| {
        let (invite, _sig) = Invite::from_link(&link)?;
        let code = InviteCode::from_display(&code)?;
        let acc = Acceptance::create(
            &invite.invite_id,
            &code,
            ctx.account_id,
            KtEntry::key_fingerprint(&ctx.identity.public_bytes()),
        )?;
        Ok(AcceptanceView {
            acceptance: hex(&acc.to_cbor()?),
            owner_key_fingerprint: hex(&invite.owner_key_fingerprint),
            vault_id: hex(&invite.vault_id),
            role: invite.role.as_str().to_string(),
            expires_at: invite.expires_at.as_str().to_string(),
        })
    })
}

/// `share_verify_acceptance`: the owner checks the MAC (constant time) and sees
/// who is asking. Never auto-accepts; the UI requires the safety code first.
pub fn share_verify_acceptance(
    state: &AppState,
    link: String,
    code: String,
    acceptance_hex: String,
) -> Result<VerifiedAcceptanceView, ApiError> {
    with_share(state, |_session, _store, ctx| {
        let (invite, sig) = Invite::from_link(&link)?;
        invite.verify(&ctx.identity.public_bytes(), &sig)?;
        let code = InviteCode::from_display(&code)?;
        let acc_bytes = hex_decode(&acceptance_hex)?;
        let acc = Acceptance::from_cbor(&acc_bytes)?;
        verify_acceptance(&acc, &code)?;
        Ok(VerifiedAcceptanceView {
            invitee_account_id: hex(&acc.invitee_account_id),
            invitee_key_fingerprint: hex(&acc.invitee_key_fingerprint),
        })
    })
}

/// `share_safety_code`: the 60-digit code against another account's KT entry
/// (hex CBOR), for in-person verification (SPEC §9.4).
pub fn share_safety_code(state: &AppState, other_entry_hex: String) -> Result<String, ApiError> {
    with_share(state, |_session, _store, ctx| {
        let other_bytes = hex_decode(&other_entry_hex)?;
        let other = KtEntry::from_cbor(&other_bytes)?;
        let other_pair = IdentityPair {
            account_id: other.account_id,
            ed25519: other.ed25519,
            x25519: other.x25519,
            mlkem768: other.mlkem768,
            xwing: other.xwing,
        };
        safety_code(&ctx.identity_pair()?, &other_pair).map_err(ApiError::from)
    })
}

/// `share_overview`: current members and key epoch.
pub fn share_overview(state: &AppState) -> Result<ShareOverview, ApiError> {
    with_share(state, |session, store, ctx| {
        let view = load_membership_view(session, store, ctx)?;
        Ok(overview(&view))
    })
}

/// `share_add_member`: owner-signed membership op at the next epoch (SPEC §9.1).
/// `member_fingerprint_hex` is the invitee's KT key fingerprint.
pub fn share_add_member(
    state: &AppState,
    member_hex: String,
    role: String,
    member_fingerprint_hex: String,
) -> Result<ShareOverview, ApiError> {
    share_add_member_inner(state, member_hex, role, member_fingerprint_hex, &mut || {})
}

/// The share-add write with a hook that runs after the op is prepared and
/// before it is written. Production passes a no-op; the B1 stale-write race
/// test uses the hook to replace the vault's history in exactly that window
/// (the window the store's compare-and-swap guard exists for). The hook is
/// the same test pattern as the restore's `on_critical_point`.
#[allow(clippy::too_many_arguments)]
fn share_add_member_inner(
    state: &AppState,
    member_hex: String,
    role: String,
    member_fingerprint_hex: String,
    before_write: &mut dyn FnMut(),
) -> Result<ShareOverview, ApiError> {
    let member_id: [u8; 16] = hex_decode(&member_hex)?
        .try_into()
        .map_err(|_| ApiError::Internal)?;
    let role = Role::parse(&role)?;
    if role == Role::Owner {
        return Err(ApiError::Internal);
    }
    let fp_bytes = hex_decode(&member_fingerprint_hex)?;
    let fp: [u8; 32] = fp_bytes.try_into().map_err(|_| ApiError::Internal)?;
    with_share(state, |session, store, ctx| {
        let mut view = load_membership_view(session, store, ctx)?;
        if view.member(&member_id).is_some() {
            return Err(ApiError::Internal);
        }
        let now = Timestamp::now().map_err(|_| ApiError::Internal)?;
        let new_epoch = view.key_epoch() + 1;
        let mut caps: Vec<SignedCapability> = view
            .members()
            .iter()
            .map(|(account, entry)| {
                let c = Capability {
                    vault_id: session.vault_id,
                    member_account_id: *account,
                    member_key_fingerprint: entry.key_fingerprint,
                    role: entry.role,
                    key_epoch: new_epoch,
                    issued_at: now.clone(),
                };
                let signature = c.sign(&ctx.identity)?;
                Ok(SignedCapability {
                    capability: c,
                    signature,
                })
            })
            .collect::<Result<Vec<_>, ApiError>>()?;
        let c = Capability {
            vault_id: session.vault_id,
            member_account_id: member_id,
            member_key_fingerprint: fp,
            role,
            key_epoch: new_epoch,
            issued_at: now.clone(),
        };
        let signature = c.sign(&ctx.identity)?;
        caps.push(SignedCapability {
            capability: c,
            signature,
        });
        let heads_lamport = dag_heads_and_lamport(store, session, ctx)?;
        let op_id: [u8; 16] =
            studge_core::crypto::random::array().map_err(|_| ApiError::Internal)?;
        let op = build_membership_op(
            session.vault_id,
            op_id,
            heads_lamport.0,
            heads_lamport.1 + 1,
            session.device_id,
            &now,
            &session.vk,
            caps,
            new_epoch,
            &session.device_key(),
        )?;
        before_write();
        // S3 B1 (2026-12-30c): the guarded one-transaction commit — a write
        // prepared from replaced history is refused (UnknownParent maps to
        // VaultChangedUnderneath) and writes nothing.
        store
            .commit_sync_point(
                &session.vault_id,
                std::slice::from_ref(&op),
                None,
                None,
                &[],
            )
            .map_err(ApiError::from)?;
        // Apply the op we just built so the returned overview is current.
        apply_membership_op(&mut view, &op, &session.vk, &ctx.identity.public_bytes())?;
        Ok(overview(&view))
    })
}

/// `share_remove_member`: membership op without the member + key_rotation op
/// wrapping the new VK to each remaining member (SPEC §9.5). `wraps` are
/// `MEMBER_HEX=XWING_PUBKEY_HEX` for every remaining member (from their KT
/// entries). The removed member cannot read ops sealed after this (R-0105:
/// they keep what they already had).
pub fn share_remove_member(
    state: &AppState,
    member_hex: String,
    wraps: Vec<String>,
) -> Result<ShareOverview, ApiError> {
    // K8 (founder): member removal is OFF — K6 showed a removed member's
    // post-removal ops still verify and open (R-0120); the signed
    // revocation record (R-0107/R-0120, S5/S9) is REQUIRED before removal
    // ships. Refuse before any state is read or written (see
    // share_remove_member_impl for the K3 body).
    let _ = (state, member_hex, wraps);
    Err(ApiError::RemovalDisabled)
}

/// The K3 removal implementation (build_removal_ops + commit_removal,
/// one transaction). Dead code while removal is off (K8): it goes live
/// only when the signed revocation record (R-0107/R-0120) lands.
#[allow(dead_code)]
fn share_remove_member_impl(
    state: &AppState,
    member_hex: String,
    wraps: Vec<String>,
) -> Result<ShareOverview, ApiError> {
    let member_id: [u8; 16] = hex_decode(&member_hex)?
        .try_into()
        .map_err(|_| ApiError::Internal)?;
    with_share(state, |session, store, ctx| {
        let mut view = load_membership_view(session, store, ctx)?;
        if view.member(&member_id).is_none() || member_id == ctx.account_id {
            return Err(ApiError::Internal);
        }
        let now = Timestamp::now().map_err(|_| ApiError::Internal)?;
        let new_epoch = view.key_epoch() + 1;
        let new_vk = VaultKey::generate().map_err(|_| ApiError::Internal)?;
        let mut wrap_list = Vec::new();
        for spec in &wraps {
            let (m, pk) = spec.split_once('=').ok_or(ApiError::Internal)?;
            let mid: [u8; 16] = hex_decode(m)?.try_into().map_err(|_| ApiError::Internal)?;
            let pk_bytes = hex_decode(pk)?;
            let entry = view.member(&mid).ok_or(ApiError::Internal)?;
            let wrap = VkShareWrap::wrap(
                &session.vault_id,
                mid,
                entry.key_fingerprint,
                &pk_bytes,
                new_epoch,
                &new_vk,
            )?;
            wrap_list.push(wrap);
        }
        let caps: Vec<SignedCapability> = view
            .members()
            .iter()
            .filter(|(account, _)| **account != member_id)
            .map(|(account, entry)| {
                let c = Capability {
                    vault_id: session.vault_id,
                    member_account_id: *account,
                    member_key_fingerprint: entry.key_fingerprint,
                    role: entry.role,
                    key_epoch: new_epoch,
                    issued_at: now.clone(),
                };
                let signature = c.sign(&ctx.identity)?;
                Ok(SignedCapability {
                    capability: c,
                    signature,
                })
            })
            .collect::<Result<Vec<_>, ApiError>>()?;
        // K3: load the DAG + device registry, build the removal pair in the
        // approved order (the rotation op's only parent is the membership
        // op, lamport + 1), verify both against the DAG, then persist ops +
        // accepted marks + head + new key in ONE transaction.
        let ak = AccountKey::from_bytes(session.account_key_bytes());
        let bundle = store
            .get_bundle(&ctx.account_id)
            .map_err(|_| ApiError::Internal)?
            .ok_or(ApiError::NoAccount)?;
        let devices = studge_core::account::device_registry_from_bundle(&ak, &bundle)
            .map_err(|_| ApiError::Internal)?;
        let (dag, rejected, _newly) = load_dag(store, session.vault_id, &devices)?;
        if !rejected.is_empty() {
            // Writing new ops on a vault whose history cannot be fully
            // verified would fork it silently — fail loudly (S2-C.2).
            return Err(ApiError::OpRejected);
        }
        let (mop, rop, head) = build_removal_ops(
            &dag,
            &devices,
            session.vault_id,
            session.device_id,
            &now,
            &session.vk,
            caps,
            new_epoch,
            wrap_list,
            &session.device_key(),
        )
        .map_err(|_| ApiError::Internal)?;
        // Persist the new VK for the owner (the removed member has no wrap).
        let env =
            wrap_vault_key(&ak, &session.vault_id, &new_vk).map_err(|_| ApiError::Internal)?;
        let key_id = studge_core::crypto::keys::vault_key_id(&new_vk, &session.vault_id);
        store
            .commit_removal(
                &session.vault_id,
                &[mop.clone(), rop.clone()],
                &head,
                (&key_id, &env),
            )
            .map_err(|_| ApiError::Internal)?;
        // Apply the membership op so the returned overview drops the member.
        apply_membership_op(&mut view, &mop, &session.vk, &ctx.identity.public_bytes())?;
        Ok(overview(&view))
    })
}

/// Current DAG heads and lamport max over the vault's ops.
fn dag_heads_and_lamport(
    store: &SqliteStore,
    session: &Session,
    ctx: &ShareCtx,
) -> Result<(Vec<studge_core::oplog::op::OpHash>, u64), ApiError> {
    let ak = AccountKey::from_bytes(session.account_key_bytes());
    let bundle = store
        .get_bundle(&ctx.account_id)
        .map_err(|_| ApiError::Internal)?
        .ok_or(ApiError::NoAccount)?;
    let devices = studge_core::account::device_registry_from_bundle(&ak, &bundle)?;
    let (dag, rejected, _newly_accepted) = load_dag(store, session.vault_id, &devices)?;
    if !rejected.is_empty() {
        // Writing new ops on a vault whose history cannot be fully verified
        // would fork it silently — fail loudly instead (S2-C.2).
        return Err(ApiError::OpRejected);
    }
    Ok((dag.heads(), dag.lamport_max()))
}

// ── Phase 12: recovery + emergency access (SPEC §10, D-1201..D-1208) ──
// Client-side flows; relay submission is follow-up issue #80 (same as the
// Phase 11 share commands). The confirmation code is derived locally and
// never sent anywhere by these functions (R-1201). The new Secret Key
// produced by `recovery_finish` is stored straight into the OS keyring and
// never crosses IPC (unlike the one-time onboarding Secret Key).

use studge_core::crypto::hpke::HybridSealedKey;
use studge_core::emergency::EmergencyGrant;
use studge_core::recovery::approval::{
    finish_recovery, Approval, Cancellation, RecoveryCompletion,
};
use studge_core::recovery::flow::{lockout_guard, open_own_share, setup_guardians, LockoutState};
use studge_core::recovery::policy::GuardianRef;
use studge_core::recovery::request::{confirmation_code, RecoveryRequest, RequestKeyPair};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryStatusView {
    pub guardian_set_armed: bool,
    pub recovery_epoch: u64,
    pub window_seconds: u64,
    pub emergency_grants: usize,
    pub kit_confirmed: bool,
    pub lockout_ways: usize,
    pub lockout_warn: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverySetupView {
    pub policy: String,
    pub policy_sig: String,
    pub envelope: String,
    pub shares: Vec<String>,
    pub epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryRequestView {
    pub request: String,
    pub request_id: String,
    pub request_seed: String,
    pub confirmation_code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryFinishView {
    pub recovery_proof: String,
    /// True when the new Secret Key was stored in the OS keyring here.
    pub new_key_stored: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KitDataView {
    pub account_id: String,
    pub secret_key: String,
    pub relay_url: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KitWriteView {
    pub cloud_warning: bool,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmergencyGrantView {
    pub grant: String,
    pub grant_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmergencyGrantRowView {
    pub grant_id: String,
    pub contact_id: String,
    pub vault_id: String,
    pub key_epoch: u64,
    pub wait_seconds: u64,
    pub revoked: bool,
}

fn cfg_account_id_hex(cfg: &serde_json::Value) -> Result<String, ApiError> {
    cfg.get("account_id")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or(ApiError::NoAccount)
}

fn id16(bytes: Vec<u8>) -> Result<[u8; 16], ApiError> {
    bytes.try_into().map_err(|_| ApiError::Internal)
}

fn cfg_u64(cfg: &serde_json::Value, key: &str, default: u64) -> u64 {
    cfg.get(key).and_then(|v| v.as_u64()).unwrap_or(default)
}

fn cfg_grants(cfg: &serde_json::Value) -> Vec<serde_json::Value> {
    cfg.get("emergency_grants")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
}

/// `recovery_kit_data`: password-gated kit contents (SPEC §4.2/§10.1). The
/// Secret Key crosses IPC once, in the same residual-copy class as the
/// one-time onboarding key (R-0702); the frontend must build the kit
/// immediately and clear its copy.
pub fn recovery_kit_data(state: &AppState, password: &str) -> Result<KitDataView, ApiError> {
    if password.is_empty() {
        return Err(ApiError::WrongCredentials);
    }
    let cfg = read_config(&state.home)?;
    let account_id_hex = cfg_account_id_hex(&cfg)?;
    let sk_hex = keystore::load_secret_key(&account_id_hex)
        .map_err(|_| ApiError::Internal)?
        .ok_or(ApiError::NoAccount)?;
    let secret_key = SecretKey::decode(&sk_hex).map_err(|_| ApiError::WrongCredentials)?;
    let aid = id16(hex_decode(&account_id_hex)?)?;
    let store = SqliteStore::open(&state.home.join("studge.db")).map_err(ApiError::from)?;
    let bundle = store
        .get_bundle(&aid)
        .map_err(ApiError::from)?
        .ok_or(ApiError::NoAccount)?;
    // Verify the password before revealing anything (hard error on failure).
    let _ =
        unlock_account(password, &secret_key, &bundle).map_err(|_| ApiError::WrongCredentials)?;
    let relay_url = cfg
        .get("relay_url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let created_at = Timestamp::now()
        .map_err(|_| ApiError::Internal)?
        .as_str()
        .to_string();
    Ok(KitDataView {
        account_id: account_id_hex,
        secret_key: secret_key.encode(),
        relay_url,
        created_at,
    })
}

/// True when the path looks like a cloud-synced folder (OneDrive/Dropbox/
/// Google Drive/iCloud/Box/MEGAsync) — the kit holds the Secret Key and must
/// not land in a synced folder (R-1208).
fn looks_cloud_synced(path: &str) -> bool {
    let lower = path.to_lowercase();
    [
        "onedrive",
        "dropbox",
        "google drive",
        "googledrive",
        "icloud",
        "box sync",
        "megasync",
    ]
    .iter()
    .any(|k| lower.contains(k))
}

/// `recovery_kit_write`'s testable core: write the self-contained HTML kit to
/// `path`. The path is chosen by the user in the OS save dialog on the Rust
/// side (see `commands::recovery_kit_write`) — the frontend never supplies
/// it, which closes the arbitrary-path write found in the Phase 12b
/// self-attack review (THREAT_MODEL item 5). Keeps the 256 KiB cap and the
/// DOCTYPE check; returns `cloud_warning` for cloud-synced folders, which the
/// UI surfaces as a critical warning banner (R-1208, D-1207).
pub fn write_kit_file(path: &Path, html: &str) -> Result<KitWriteView, ApiError> {
    if html.len() > 256 * 1024 || !html.contains("<!DOCTYPE html>") {
        return Err(ApiError::Internal);
    }
    if !path.is_absolute() {
        return Err(ApiError::Internal);
    }
    let cloud = looks_cloud_synced(&path.to_string_lossy());
    std::fs::write(path, html).map_err(|_| ApiError::Internal)?;
    Ok(KitWriteView {
        cloud_warning: cloud,
        path: path.to_string_lossy().into_owned(),
    })
}

/// `recovery_kit_confirm`: record that the user confirmed saving the kit
/// (feeds the lockout guard, SPEC §10.10).
pub fn recovery_kit_confirm(state: &AppState) -> Result<(), ApiError> {
    let mut cfg = read_config(&state.home)?;
    cfg["recovery_kit_confirmed"] = serde_json::json!(true);
    write_config(&state.home, &cfg)
}

/// `recovery_guardians_setup`: arm/re-arm the 2-of-3 guardian set
/// (SPEC §10.6). `entries_json` is a JSON array of exactly three guardian KT
/// entries (hex CBOR). Returns the blobs to submit to the relay.
pub fn recovery_guardians_setup(
    state: &AppState,
    entries_json: &str,
    window_hours: u64,
) -> Result<RecoverySetupView, ApiError> {
    with_share(state, |_session, _store, ctx| {
        let entries: Vec<String> =
            serde_json::from_str(entries_json).map_err(|_| ApiError::Internal)?;
        if entries.len() != 3 {
            return Err(ApiError::Internal);
        }
        let mut parsed = Vec::with_capacity(3);
        for e in &entries {
            parsed.push(KtEntry::from_cbor(&hex_decode(e)?)?);
        }
        let kt_entries: [KtEntry; 3] = [parsed[0].clone(), parsed[1].clone(), parsed[2].clone()];
        let cfg = read_config(&state.home)?;
        let current_epoch = cfg_u64(&cfg, "recovery_epoch", 0);
        let window_seconds = window_hours.checked_mul(3600).ok_or(ApiError::Internal)?;
        let now = Timestamp::now().map_err(|_| ApiError::Internal)?;
        let setup = setup_guardians(
            &ctx.identity,
            ctx.account_id,
            &ctx.account_key_bytes,
            &kt_entries,
            current_epoch,
            window_seconds,
            &now,
        )?;
        let mut cfg = read_config(&state.home)?;
        cfg["recovery_epoch"] = serde_json::json!(setup.policy.recovery_epoch);
        cfg["recovery_window_seconds"] = serde_json::json!(setup.policy.window_seconds);
        write_config(&state.home, &cfg)?;
        let mut shares = Vec::with_capacity(3);
        for s in &setup.sealed_shares {
            shares.push(hex(&s.to_cbor()?));
        }
        Ok(RecoverySetupView {
            policy: hex(&setup.policy.to_cbor()?),
            policy_sig: hex(&setup.policy_sig),
            envelope: hex(&setup.k_rec_envelope.to_cbor()?),
            shares,
            epoch: setup.policy.recovery_epoch,
        })
    })
}

/// `recovery_status`: armed state + lockout guard (SPEC §10.10, D-1208).
pub fn recovery_status(state: &AppState) -> Result<RecoveryStatusView, ApiError> {
    let cfg = read_config(&state.home)?;
    let epoch = cfg_u64(&cfg, "recovery_epoch", 0);
    let armed = epoch > 0;
    let window_seconds = cfg_u64(&cfg, "recovery_window_seconds", 72 * 3600);
    let kit_confirmed = cfg
        .get("recovery_kit_confirmed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let active_grants = cfg_grants(&cfg)
        .iter()
        .filter(|g| !g.get("revoked").and_then(|v| v.as_bool()).unwrap_or(false))
        .count();
    // A keystore device counts only when the Secret Key is actually there.
    let has_keystore_device = cfg_account_id_hex(&cfg)
        .ok()
        .and_then(|id| keystore::load_secret_key(&id).ok().flatten())
        .is_some();
    let guard = lockout_guard(&LockoutState {
        has_keystore_device,
        has_confirmed_kit: kit_confirmed,
        guardian_set_armed: armed,
        emergency_grants: active_grants,
    });
    Ok(RecoveryStatusView {
        guardian_set_armed: armed,
        recovery_epoch: epoch,
        window_seconds,
        emergency_grants: active_grants,
        kit_confirmed,
        lockout_ways: guard.ways,
        lockout_warn: guard.warn,
    })
}

/// `recovery_request_create`: new-device side (SPEC §10.7). No session
/// needed. The confirmation code is returned for the user to read to the
/// guardians out of band; it is never sent to the relay (R-1201).
pub fn recovery_request_create(
    account_hex: &str,
    device_name: &str,
    epoch: u64,
) -> Result<RecoveryRequestView, ApiError> {
    let account_id = id16(hex_decode(account_hex)?)?;
    let key = RequestKeyPair::generate()?;
    let now = Timestamp::now().map_err(|_| ApiError::Internal)?;
    let req = RecoveryRequest::create(account_id, &key, device_name, epoch, &now)?;
    let code = confirmation_code(&req)?;
    Ok(RecoveryRequestView {
        request: hex(&req.to_cbor()?),
        request_id: hex(&req.request_id),
        request_seed: hex(&key.recipient().to_seed()),
        confirmation_code: code,
    })
}

/// `recovery_approve`: guardian side. The code gate runs first inside
/// `Approval::build` (R-1201); a wrong code returns an error and no approval
/// exists. Never auto-approves: the code must be typed.
pub fn recovery_approve(
    state: &AppState,
    request_hex: &str,
    code: &str,
    share_hex: &str,
    share_index: u8,
) -> Result<String, ApiError> {
    with_share(state, |_session, _store, ctx| {
        let request = RecoveryRequest::from_cbor(&hex_decode(request_hex)?)?;
        let sealed = HybridSealedKey::from_cbor(&hex_decode(share_hex)?)?;
        let gref = GuardianRef {
            account_id: ctx.account_id,
            key_fingerprint: KtEntry::key_fingerprint(&ctx.identity.public_bytes()),
        };
        let xwing_seed =
            derive_xwing_seed(&ctx.kem_seed, &ctx.account_id).map_err(|_| ApiError::Internal)?;
        let share = open_own_share(
            &XwingRecipient::from_seed(*xwing_seed),
            &request.account_id,
            &gref,
            share_index,
            request.recovery_epoch,
            &sealed,
        )?;
        let approval = Approval::build(
            &ctx.identity,
            ctx.account_id,
            gref.key_fingerprint,
            &share,
            share_index,
            &request,
            code,
        )?;
        Ok(hex(&approval.to_cbor()?))
    })
}

/// `recovery_cancel`: owner side; signed cancellation the relay must honour.
pub fn recovery_cancel(state: &AppState, request_hex: &str) -> Result<String, ApiError> {
    with_share(state, |_session, _store, ctx| {
        let request_id = id16(hex_decode(request_hex)?)?;
        let now = Timestamp::now().map_err(|_| ApiError::Internal)?;
        let c = Cancellation::create(&ctx.identity, ctx.account_id, request_id, &now)?;
        Ok(hex(&c.to_cbor()?))
    })
}

/// `recovery_finish`: finishing device (no session needed). Combines two
/// approvals, unwraps the AK, and produces the signed recovery proof for
/// OPAQUE re-registration (R-1210). The new Secret Key (D-1204) is generated
/// here and stored straight into the OS keyring when this app holds the
/// account — it never crosses IPC.
#[allow(clippy::too_many_arguments)]
pub fn recovery_finish(
    state: &AppState,
    request_hex: &str,
    envelope_hex: &str,
    bundle_hex: &str,
    approvals_json: &str,
    request_seed_hex: &str,
    policy_hex: &str,
    kt_entries_json: &str,
) -> Result<RecoveryFinishView, ApiError> {
    let request = RecoveryRequest::from_cbor(&hex_decode(request_hex)?)?;
    let seed: [u8; 32] = hex_decode(request_seed_hex)?
        .try_into()
        .map_err(|_| ApiError::Internal)?;
    let request_key = RequestKeyPair::from_seed(seed)?;
    let envelope = Envelope::from_cbor(&hex_decode(envelope_hex)?)?;
    let bundle = studge_core::account::AccountBundle::from_cbor(&hex_decode(bundle_hex)?)?;
    let policy =
        studge_core::recovery::policy::RecoveryPolicy::from_cbor(&hex_decode(policy_hex)?)?;
    let entries: Vec<String> =
        serde_json::from_str(kt_entries_json).map_err(|_| ApiError::Internal)?;
    let mut guardians = Vec::with_capacity(entries.len());
    for e in &entries {
        guardians.push(KtEntry::from_cbor(&hex_decode(e)?)?);
    }
    let approval_hexes: Vec<String> =
        serde_json::from_str(approvals_json).map_err(|_| ApiError::Internal)?;
    let mut approvals = Vec::with_capacity(approval_hexes.len());
    for a in &approval_hexes {
        let (approval, _sig) = Approval::from_cbor(&hex_decode(a)?)?;
        approvals.push(approval);
    }
    let ak = finish_recovery(
        &request,
        &request_key,
        &policy,
        &envelope,
        &approvals,
        &guardians,
    )?;
    let account_key = AccountKey::from_bytes(*ak);
    let identity = identity_signing_from_bundle(&account_key, &bundle)?;
    let now = Timestamp::now().map_err(|_| ApiError::Internal)?;
    let completion =
        RecoveryCompletion::create(&identity, request.account_id, request.request_id, &now)?;
    // New Secret Key (D-1204): store locally when this app holds the account.
    let new_sk = SecretKey::generate()?;
    let cfg = read_config(&state.home)?;
    let local_account = cfg_account_id_hex(&cfg).unwrap_or_default();
    let new_key_stored = if local_account == hex(&request.account_id) {
        keystore::store_secret_key(&local_account, &new_sk.encode())
            .map_err(|_| ApiError::Internal)?;
        true
    } else {
        false
    };
    Ok(RecoveryFinishView {
        recovery_proof: hex(&completion.to_cbor()?),
        new_key_stored,
    })
}

/// `emergency_grant`: pre-wrap the current vault key for a contact
/// (SPEC §10.4, D-1205). The desktop tracks one vault, so the grant must
/// name the session vault.
pub fn emergency_grant(
    state: &AppState,
    contact_entry_hex: &str,
    vault_id_hex: &str,
    wait_days: u64,
) -> Result<EmergencyGrantView, ApiError> {
    with_share(state, |session, _store, ctx| {
        let contact = KtEntry::from_cbor(&hex_decode(contact_entry_hex)?)?;
        let vault_id = id16(hex_decode(vault_id_hex)?)?;
        if vault_id != session.vault_id {
            return Err(ApiError::Internal);
        }
        let wait_seconds = wait_days.checked_mul(24 * 3600).ok_or(ApiError::Internal)?;
        let now = Timestamp::now().map_err(|_| ApiError::Internal)?;
        let grant = EmergencyGrant::create(
            &ctx.identity,
            ctx.account_id,
            &contact,
            vault_id,
            1,
            session.vk.as_bytes(),
            wait_seconds,
            &now,
        )?;
        let mut cfg = read_config(&state.home)?;
        let mut rows = cfg_grants(&cfg);
        rows.push(serde_json::json!({
            "grant_id": hex(&grant.grant_id),
            "contact_id": hex(&grant.contact_id),
            "vault_id": hex(&grant.vault_id),
            "key_epoch": grant.key_epoch,
            "wait_seconds": grant.wait_seconds,
            "revoked": false,
        }));
        cfg["emergency_grants"] = serde_json::Value::Array(rows);
        write_config(&state.home, &cfg)?;
        Ok(EmergencyGrantView {
            grant: hex(&grant.to_cbor()?),
            grant_id: hex(&grant.grant_id),
        })
    })
}

/// `emergency_list`: local grant markers (relay list is follow-up #80).
pub fn emergency_list(state: &AppState) -> Result<Vec<EmergencyGrantRowView>, ApiError> {
    let cfg = read_config(&state.home)?;
    let mut out = Vec::new();
    for r in cfg_grants(&cfg) {
        out.push(EmergencyGrantRowView {
            grant_id: r
                .get("grant_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            contact_id: r
                .get("contact_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            vault_id: r
                .get("vault_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            key_epoch: r.get("key_epoch").and_then(|v| v.as_u64()).unwrap_or(0),
            wait_seconds: r.get("wait_seconds").and_then(|v| v.as_u64()).unwrap_or(0),
            revoked: r.get("revoked").and_then(|v| v.as_bool()).unwrap_or(false),
        });
    }
    Ok(out)
}

/// `emergency_revoke`: mark a grant revoked locally (relay DELETE is
/// follow-up #80).
pub fn emergency_revoke(state: &AppState, grant_hex: &str) -> Result<(), ApiError> {
    let mut cfg = read_config(&state.home)?;
    let mut rows = cfg_grants(&cfg);
    let mut found = false;
    for r in rows.iter_mut() {
        if r.get("grant_id").and_then(|v| v.as_str()) == Some(grant_hex) {
            r["revoked"] = serde_json::json!(true);
            found = true;
        }
    }
    if !found {
        return Err(ApiError::Internal);
    }
    cfg["emergency_grants"] = serde_json::Value::Array(rows);
    write_config(&state.home, &cfg)
}

/// Process-global `STUDGE_HOME` is read by the test keystore at call time,
/// so every test in this binary that sets it must take this ONE lock.
/// Per-module locks raced with each other and failed CI on ubuntu
/// (`restore_upgrades_an_older_schema_and_refuses_a_newer_one` re-unlocked
/// into another test's keystore home). The S3 backup tests in
/// `api::backup::tests` take this same lock. Integration-test binaries are
/// separate processes and keep their own locks.
#[cfg(test)]
pub(crate) static TEST_ENV_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    /// B1 (work order 2026-12-30c): the stale-write race on the desktop
    /// share-add path. An op prepared before a restore replaced the vault's
    /// history must not be written afterwards: refused with a clear error,
    /// nothing written — never an orphan op that is in neither the active
    /// vault nor any kept copy. Needs the test-keystore feature (CI runs
    /// `cargo test -p studge-desktop --features test-keystore`).
    #[cfg(feature = "test-keystore")]
    mod b1_stale_write {
        use super::super::TEST_ENV_LOCK as ENV_LOCK;
        use super::*;

        /// Run-time-built test password (CodeQL: no credential literals).
        fn pw() -> String {
            ["pw"; 6].join("-")
        }

        fn demo_pw(n: u32) -> String {
            [pw(), n.to_string()].join("-")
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

        #[test]
        fn share_add_refuses_a_write_based_on_replaced_history() {
            let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let dir = tempfile::tempdir().expect("tempdir");
            let home = dir.path().join("home");
            std::env::set_var("STUDGE_HOME", &home);
            let state = AppState::new(home.clone());
            init(&state, &pw()).expect("init");
            unlock(&state, &pw()).expect("unlock");
            add_item(&state, login_input("A", &demo_pw(1))).expect("add");
            let (session, _) = open_vault(&state).expect("open vault");
            let vault_id = session.vault_id;

            let member_id = [0x61u8; 16];
            let fingerprint = [0x62u8; 32];
            let db_path = home.join("studge.db");
            let result = share_add_member_inner(
                &state,
                hex(&member_id),
                "viewer".to_string(),
                hex(&fingerprint),
                &mut || {
                    // The restore, in the exact window between the op's
                    // preparation and its write: the history the op was
                    // based on is replaced (ops and heads gone).
                    let conn = rusqlite::Connection::open(&db_path).expect("open");
                    conn.execute_batch("DELETE FROM ops; DELETE FROM heads;")
                        .expect("replace history");
                },
            );
            assert!(
                matches!(result, Err(ApiError::VaultChangedUnderneath)),
                "a write based on replaced history must be refused with VaultChangedUnderneath"
            );
            let store = SqliteStore::open(&db_path).expect("open store");
            assert_eq!(
                store.count_ops(&vault_id).expect("count"),
                0,
                "the refused write must not leave an op behind"
            );
            assert!(
                store.get_head(&vault_id).expect("head").is_none(),
                "the refused write must not leave a head behind"
            );
        }
    }

    /// A2 (founder): guard tests for update/delete on a conflicted item.
    /// The guards themselves date from 1.5; these are their first
    /// client-level tests. Needs the test-keystore feature (CI runs
    /// `cargo test -p studge-desktop --features test-keystore`).
    #[cfg(feature = "test-keystore")]
    mod conflict_guard {
        use super::super::TEST_ENV_LOCK as ENV_LOCK;
        use super::*;

        /// Run-time-built test password (CodeQL: no credential literals).
        fn pw() -> String {
            ["pw"; 6].join("-")
        }

        fn demo_pw(n: u32) -> String {
            [pw(), n.to_string()].join("-")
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

        /// Fork `item_id` into two sibling Update ops (an open conflict),
        /// the way two devices editing offline would: same parents, same
        /// Lamport clock, both signed by this device and stored.
        fn fork_item(
            state: &AppState,
            item_id: [u8; 16],
            title_a: &str,
            title_b: &str,
        ) -> Result<(), ApiError> {
            let (session, mut ctx) = open_vault(state)?;
            let parents = ctx.dag.heads();
            let lamport = ctx.dag.lamport_max() + 1;
            let now = Timestamp::now().map_err(|_| ApiError::Internal)?;
            let existing = session
                .items
                .iter()
                .find(|i| *i.id() == item_id)
                .ok_or(ApiError::NoItem)?
                .clone();
            for title in [title_a, title_b] {
                let mut item = existing.clone();
                item.set_field("title", title, &now)
                    .map_err(|_| ApiError::Internal)?;
                let payload = item.to_payload_bytes().map_err(|_| ApiError::Internal)?;
                let envelope = Op::seal_payload(
                    ctx.ring.write_key().map_err(|_| ApiError::Internal)?,
                    &ctx.vault_id,
                    &item_id,
                    OpKind::Update,
                    &payload,
                )
                .map_err(|_| ApiError::Internal)?;
                let op_id: [u8; 16] =
                    studge_core::crypto::random::array().map_err(|_| ApiError::Internal)?;
                let stored = Op::new(
                    ctx.vault_id,
                    op_id,
                    parents.clone(),
                    lamport,
                    session.device_id,
                    now.clone(),
                    OpKind::Update,
                    Some(item_id),
                    envelope,
                    studge_core::crypto::keys::vault_key_id(
                        ctx.ring.write_key().map_err(|_| ApiError::Internal)?,
                        &ctx.vault_id,
                    ),
                )
                .map_err(|_| ApiError::Internal)?
                .sign(&session.device_key())
                .map_err(|_| ApiError::Internal)?;
                ctx.dag
                    .add(stored.clone(), &ctx.devices)
                    .map_err(|_| ApiError::OpRejected)?;
                ctx.store.put_op(&stored).map_err(|_| ApiError::Internal)?;
            }
            Ok(())
        }

        /// B1 (founder): member removal is off — the command refuses with
        /// the clear message and the vault is untouched. (Placed here for
        /// the test-keystore helpers; it belongs to Part B, not A2.)
        #[test]
        fn removal_is_off_and_writes_nothing() {
            let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let dir = tempfile::tempdir().expect("tempdir");
            let home = dir.path().join("home");
            std::env::set_var("STUDGE_HOME", &home);
            let state = AppState::new(home);
            init(&state, &pw()).expect("init");
            unlock(&state, &pw()).expect("unlock");
            let summary = add_item(&state, login_input("A", &demo_pw(1))).expect("add");
            match share_remove_member(&state, summary.id.clone(), vec![]) {
                Err(ApiError::RemovalDisabled) => {}
                Err(_) => panic!("removal refused with a different error"),
                Ok(_) => panic!("removal must refuse while it is off, got Ok"),
            }
            // Nothing was written: the item is still there and readable.
            assert_eq!(list(&state).expect("list").len(), 1);
        }

        #[test]
        fn update_and_delete_refuse_a_conflicted_item() {
            let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let dir = tempfile::tempdir().expect("tempdir");
            let home = dir.path().join("home");
            std::env::set_var("STUDGE_HOME", &home);
            let state = AppState::new(home);
            init(&state, &pw()).expect("init");
            unlock(&state, &pw()).expect("unlock");
            let summary = add_item(&state, login_input("A", &demo_pw(1))).expect("add");
            let login_id: [u8; 16] = hex_decode(&summary.id)
                .expect("hex")
                .try_into()
                .expect("id");
            fork_item(&state, login_id, "B", "C").expect("fork");

            match update_item(&state, &summary.id, login_input("D", &demo_pw(2))) {
                Err(ApiError::ItemConflicted) => {}
                Err(_) => panic!("update refused with a different error"),
                Ok(_) => panic!("update must refuse a conflicted item, got Ok"),
            }
            match delete_item(&state, &summary.id) {
                Err(ApiError::ItemConflicted) => {}
                Err(_) => panic!("delete refused with a different error"),
                Ok(_) => panic!("delete must refuse a conflicted item, got Ok"),
            }
            // Both competing versions are still there and the item is readable.
            let (_, ctx) = open_vault(&state).expect("open");
            let materialised = materialise(&ctx.dag, &ctx.ring).expect("materialise");
            let conflict = materialised
                .conflicts()
                .iter()
                .find(|c| c.item_id == login_id)
                .expect("conflict still open");
            assert_eq!(conflict.versions.len(), 2);
        }
    }

    const KIT_HTML: &str = "<!DOCTYPE html><html><body>kit</body></html>";

    #[test]
    fn kit_write_rejects_oversized_html() {
        let big = format!("<!DOCTYPE html>{}", "x".repeat(256 * 1024));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kit.html");
        assert_eq!(write_kit_file(&path, &big).unwrap_err(), ApiError::Internal);
        assert!(!path.exists());
    }

    #[test]
    fn kit_write_rejects_non_doctype_html() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kit.html");
        assert_eq!(
            write_kit_file(&path, "<html>no doctype</html>").unwrap_err(),
            ApiError::Internal
        );
        assert!(!path.exists());
    }

    #[test]
    fn kit_write_rejects_relative_paths() {
        assert_eq!(
            write_kit_file(Path::new("kit.html"), KIT_HTML).unwrap_err(),
            ApiError::Internal
        );
    }

    #[test]
    fn cloud_detection_flags_synced_folders_only() {
        assert!(looks_cloud_synced("C:/Users/you/OneDrive/kit.html"));
        assert!(looks_cloud_synced("/home/you/Dropbox/kit.html"));
        assert!(looks_cloud_synced("/home/you/Google Drive/kit.html"));
        assert!(looks_cloud_synced("/home/you/iCloud/kit.html"));
        assert!(!looks_cloud_synced("C:/Users/you/Desktop/kit.html"));
        assert!(!looks_cloud_synced("/home/you/Documents/kit.html"));
    }

    #[test]
    fn kit_write_writes_and_reports_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kit.html");
        let view = write_kit_file(&path, KIT_HTML).unwrap();
        assert!(!view.cloud_warning);
        assert!(view.path.ends_with("kit.html"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), KIT_HTML);
    }

    /// S2-C.2 fixture: one certified device, a vault key, and an op builder
    /// that can sign with the certified key or a stranger's.
    struct OpFixture {
        registry: studge_core::oplog::devices::DeviceRegistry,
        vk: VaultKey,
        device_key: SigningKeyPair,
        device_id: [u8; 16],
        vault_id: [u8; 16],
    }

    impl OpFixture {
        fn new() -> Self {
            let identity = SigningKeyPair::from_seed([1u8; 32]);
            let device_key = SigningKeyPair::from_seed([2u8; 32]);
            let device_id = [0xD1u8; 16];
            let vault_id = [0x22u8; 16];
            let account_id = [0xA1u8; 16];
            let mut registry = studge_core::oplog::devices::DeviceRegistry::new(
                account_id,
                identity.public_bytes(),
            );
            let cert = studge_core::crypto::signing::DeviceCertificate::create(
                &identity,
                account_id,
                device_id,
                device_key.public_bytes(),
                Timestamp::parse("2026-11-05T09:00:00Z").unwrap(),
            )
            .unwrap();
            registry
                .certify(&cert, &Timestamp::parse("2026-11-05T09:30:00Z").unwrap())
                .unwrap();
            Self {
                registry,
                vk: VaultKey::from_bytes([3u8; 32]),
                device_key,
                device_id,
                vault_id,
            }
        }

        fn op(
            &self,
            lamport: u64,
            parents: Vec<OpHash>,
            key: &SigningKeyPair,
        ) -> studge_core::oplog::op::StoredOp {
            let item_id = [0x33u8; 16];
            let envelope =
                Op::seal_payload(&self.vk, &self.vault_id, &item_id, OpKind::Create, b"x").unwrap();
            Op::new(
                self.vault_id,
                [lamport as u8; 16],
                parents,
                lamport,
                self.device_id,
                Timestamp::parse("2026-11-05T10:00:00Z").unwrap(),
                OpKind::Create,
                Some(item_id),
                envelope,
                studge_core::crypto::keys::vault_key_id(&self.vk, &self.vault_id),
            )
            .unwrap()
            .sign(key)
            .unwrap()
        }
    }

    #[test]
    fn load_dag_reports_rejected_ops_and_keeps_the_rest_readable() {
        // S2-C.2: a corrupt op beside healthy ones — the healthy ops load,
        // the corrupt one is reported by hash and stays on disk.
        let fix = OpFixture::new();
        let dir = tempfile::tempdir().unwrap();
        let mut store = SqliteStore::open(&dir.path().join("t.db")).unwrap();
        let good1 = fix.op(1, vec![], &fix.device_key);
        let good1_hash = good1.hash().unwrap();
        let good2 = fix.op(2, vec![good1_hash], &fix.device_key);
        let good2_hash = good2.hash().unwrap();
        // Signed by a stranger but claiming the certified device id: the
        // signature check must reject it.
        let stranger = SigningKeyPair::from_seed([9u8; 32]);
        let bad = fix.op(3, vec![good2_hash], &stranger);
        let bad_hash = bad.hash().unwrap();
        for op in [&good1, &good2, &bad] {
            store.put_op(op).unwrap();
        }
        let (dag, rejected, _newly) = load_dag(&store, fix.vault_id, &fix.registry).unwrap();
        assert!(
            dag.has(&good1_hash) && dag.has(&good2_hash),
            "healthy ops load"
        );
        assert_eq!(rejected, vec![bad_hash], "the corrupt op is reported");
        assert_eq!(
            store.count_ops(&fix.vault_id).unwrap(),
            3,
            "nothing is deleted from disk"
        );
    }

    #[test]
    fn store_verified_op_verifies_before_storing() {
        // S2-C.2: an op that fails verification is never stored and never
        // enters the DAG; a valid op is stored and added.
        let fix = OpFixture::new();
        let dir = tempfile::tempdir().unwrap();
        let mut store = SqliteStore::open(&dir.path().join("t.db")).unwrap();
        let mut dag = Dag::new(fix.vault_id);
        let stranger = SigningKeyPair::from_seed([9u8; 32]);
        let bad = fix.op(1, vec![], &stranger);
        assert_eq!(
            store_verified_op(&mut store, &mut dag, &fix.registry, &bad).unwrap_err(),
            ApiError::OpRejected
        );
        assert_eq!(store.count_ops(&fix.vault_id).unwrap(), 0, "not stored");
        assert!(dag.is_empty(), "not added to the DAG");
        let good = fix.op(1, vec![], &fix.device_key);
        let good_hash = good.hash().unwrap();
        store_verified_op(&mut store, &mut dag, &fix.registry, &good).unwrap();
        assert_eq!(store.count_ops(&fix.vault_id).unwrap(), 1);
        assert!(dag.has(&good_hash));
    }

    #[test]
    fn update_item_flow_preserves_field_history() {
        // S2-C.4: the desktop edit flow (build fresh + carry) keeps the
        // item's saved field history instead of dropping it.
        let vault_id = [0x22u8; 16];
        let id = [0x33u8; 16];
        let input = |password: &str| ItemInput {
            kind: "login".to_string(),
            fields: vec![
                ("title".to_string(), "Demo bank".to_string()),
                ("username".to_string(), "demo.user".to_string()),
                ("password".to_string(), password.to_string()),
            ],
            urls: vec![],
            tags: vec![],
            favourite: false,
        };
        // Version 1, then one natural edit so it has history of its own.
        let mut v1 = build_item(&input("pw1"), vault_id, id).unwrap();
        v1.set_field("password", "pw2", &Timestamp::now().unwrap())
            .unwrap();
        assert_eq!(v1.history("password")[0].value(), "pw1");

        // The edit: fresh build (no history of its own) + carry.
        let mut v2 = build_item(&input("pw3"), vault_id, id).unwrap();
        assert!(
            v2.history("password").is_empty(),
            "a fresh build has no history of its own"
        );
        v2.carry_history_from(&v1);
        let values: Vec<&str> = v2.history("password").iter().map(|e| e.value()).collect();
        assert_eq!(values, vec!["pw2", "pw1"], "earlier values preserved");
        // Unchanged fields are not history.
        assert!(v2.history("username").is_empty());
        assert!(v2.history("title").is_empty());
    }

    #[test]
    fn kit_write_flags_cloud_warning_for_synced_paths() {
        // A synced folder that actually exists: tempdir inside a folder whose
        // name contains a cloud marker.
        let base = tempfile::tempdir().unwrap();
        let synced = base.path().join("OneDrive");
        std::fs::create_dir_all(&synced).unwrap();
        let path = synced.join("kit.html");
        let view = write_kit_file(&path, KIT_HTML).unwrap();
        assert!(view.cloud_warning);
    }
    #[test]
    fn reopen_after_device_removal_keeps_previously_accepted_ops() {
        // S2-C.6, desktop level: the founder's honest-case repro. Device
        // B's op is accepted and recorded on disk; device A builds on it;
        // device B is then removed. Reopening (load_dag with the updated
        // registry) must keep ALL ops — the accepted ones load through the
        // acceptance set with their signatures still checked — where a
        // full re-judgment would drop them.
        let fix = OpFixture::new();
        let dir = tempfile::tempdir().unwrap();
        let mut store = SqliteStore::open(&dir.path().join("t.db")).unwrap();

        // Second device, certified inline (same identity/account seeds as
        // OpFixture::new).
        let identity = SigningKeyPair::from_seed([1u8; 32]);
        let account_id = [0xA1u8; 16];
        let device_b = SigningKeyPair::from_seed([7u8; 32]);
        let id_b = [0xD2u8; 16];
        let at = |text: &str| Timestamp::parse(text).unwrap();
        let cert_b = studge_core::crypto::signing::DeviceCertificate::create(
            &identity,
            account_id,
            id_b,
            device_b.public_bytes(),
            at("2026-11-05T09:00:00Z"),
        )
        .unwrap();
        let mut registry = fix.registry.clone();
        registry
            .certify(&cert_b, &at("2026-11-05T09:30:00Z"))
            .unwrap();

        // Genesis from device A, device B's op (dated 10:00), device A's
        // child — each stored and marked accepted, as commit_op does.
        let item_id = [0x33u8; 16];
        let make =
            |lamport: u64, parents: Vec<OpHash>, device_id: [u8; 16], key: &SigningKeyPair| {
                let envelope =
                    Op::seal_payload(&fix.vk, &fix.vault_id, &item_id, OpKind::Create, b"x")
                        .unwrap();
                Op::new(
                    fix.vault_id,
                    [lamport as u8; 16],
                    parents,
                    lamport,
                    device_id,
                    at("2026-11-05T10:00:00Z"),
                    OpKind::Create,
                    Some(item_id),
                    envelope,
                    studge_core::crypto::keys::vault_key_id(&fix.vk, &fix.vault_id),
                )
                .unwrap()
                .sign(key)
                .unwrap()
            };
        let genesis = make(1, vec![], fix.device_id, &fix.device_key);
        let genesis_hash = genesis.hash().unwrap();
        let op_b = make(2, vec![genesis_hash], id_b, &device_b);
        let op_b_hash = op_b.hash().unwrap();
        let child = make(3, vec![op_b_hash], fix.device_id, &fix.device_key);
        for op in [&genesis, &op_b, &child] {
            store.put_op(op).unwrap();
            store
                .mark_op_accepted(&fix.vault_id, &op.hash().unwrap())
                .unwrap();
        }

        // Device B is removed (revoked 09:45 — before its op's 10:00 date:
        // the fast-clock honest case).
        let revocation = studge_core::crypto::signing::DeviceRevocation::create(
            &identity,
            account_id,
            id_b,
            at("2026-11-05T09:45:00Z"),
            "removed",
        )
        .unwrap();
        registry.revoke(&revocation).unwrap();

        // Reopen with the updated registry: every op loads, none rejected.
        let (dag, rejected, _newly) = load_dag(&store, fix.vault_id, &registry).unwrap();
        assert!(
            rejected.is_empty(),
            "no op may be dropped after the removal: {rejected:?}"
        );
        assert_eq!(dag.len(), 3, "genesis + accepted op + child all load");
        assert!(dag.has(&op_b_hash));

        // Without the acceptance records the same reopen WOULD drop the
        // accepted op — and its child with it (UnknownParent), which is
        // exactly the founder's "kept 1 op and silently dropped 2".
        let dir2 = tempfile::tempdir().unwrap();
        let mut store2 = SqliteStore::open(&dir2.path().join("t.db")).unwrap();
        for op in [&genesis, &op_b, &child] {
            store2.put_op(op).unwrap();
        }
        let child_hash = child.hash().unwrap();
        let (dag2, rejected2, _) = load_dag(&store2, fix.vault_id, &registry).unwrap();
        assert!(
            rejected2.contains(&op_b_hash),
            "without acceptance records the removed device's op is refused"
        );
        assert!(
            rejected2.contains(&child_hash),
            "its child is orphaned too (UnknownParent)"
        );
        assert_eq!(dag2.len(), 1, "only the genesis loads without records");
    }
}
