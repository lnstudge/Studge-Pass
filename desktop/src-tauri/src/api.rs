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
use studge_core::crypto::keys::{unwrap_vault_key, AccountKey};
use studge_core::crypto::secret_key::SecretKey;
use studge_core::crypto::signing::{SigningKeyPair, Timestamp};
use studge_core::oplog::materialise;
use studge_core::storage::{LocalStore, SqliteStore};
use studge_core::vault::items::Item;
use zeroize::Zeroizing;

use crate::keystore;

/// Errors surfaced to the frontend. Never contain secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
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
    #[error("internal error")]
    Internal,
}

impl From<studge_core::CoreError> for ApiError {
    fn from(_: studge_core::CoreError) -> Self {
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
    #[allow(dead_code)]
    account_key_bytes: Zeroizing<[u8; 32]>,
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
}

/// Serializable, secret-free item summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ItemSummary {
    pub id: String,
    pub kind: String,
    pub title: String,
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

/// `init`: create account + first device + default vault, persist bundle and
/// vault key in the local SQLite store, Secret Key + password in the OS
/// keyring. Returns the one-time Secret Key and recovery kit.
pub fn init(state: &AppState, password: &str) -> Result<InitInfo, ApiError> {
    if password.is_empty() {
        return Err(ApiError::WrongCredentials);
    }
    std::fs::create_dir_all(&state.home).map_err(|_| ApiError::Internal)?;
    let (mut bundle, secret_key, kit) = create_account(password)?;
    let device_key = SigningKeyPair::generate().map_err(|_| ApiError::Internal)?;
    let device_id: [u8; 16] =
        studge_core::crypto::random::array().map_err(|_| ApiError::Internal)?;
    let now = Timestamp::now().map_err(|_| ApiError::Internal)?;
    let mut account: UnlockedAccount =
        unlock_account(password, &secret_key, &bundle).map_err(|_| ApiError::WrongCredentials)?;
    let _cert = account
        .certify_device(device_id, device_key.public_bytes(), &now)
        .map_err(|_| ApiError::Internal)?;
    let (vault_id, _vk, vk_env) = account.create_vault()?;
    bundle = account.seal()?;

    let store_path = state.home.join("studge.db");
    let mut store = SqliteStore::open(&store_path).map_err(|_| ApiError::Internal)?;
    store.put_bundle(&bundle)?;
    store.put_vault_key(&vault_id, &vk_env)?;

    let account_id_hex = hex(bundle.account_id());
    let sk_hex = secret_key.encode();
    keystore::store_secret_key(&account_id_hex, &sk_hex).map_err(|_| ApiError::Internal)?;
    keystore::store_password(&account_id_hex, password).map_err(|_| ApiError::Internal)?;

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

    let store = SqliteStore::open(&state.home.join("studge.db")).map_err(|_| ApiError::Internal)?;
    let bundle = store
        .get_bundle(&aid)
        .map_err(|_| ApiError::Internal)?
        .ok_or(ApiError::NoAccount)?;
    let account =
        unlock_account(password, &secret_key, &bundle).map_err(|_| ApiError::WrongCredentials)?;
    let account_key_bytes = Zeroizing::new(account.account_key_bytes());
    let account_key = AccountKey::from_bytes(*account_key_bytes);

    let vk_env = store
        .get_vault_key(&vid)
        .map_err(|_| ApiError::Internal)?
        .ok_or(ApiError::NoAccount)?;
    let vk = unwrap_vault_key(&account_key, &vid, &vk_env).map_err(|_| ApiError::Internal)?;
    let devices = studge_core::account::device_registry_from_bundle(&account_key, &bundle)
        .map_err(|_| ApiError::Internal)?;
    let mut dag = studge_core::oplog::Dag::new(vid);
    for op in store.list_ops(&vid).map_err(|_| ApiError::Internal)? {
        let _ = dag.add(op, &devices);
    }
    let materialised = materialise(&dag, &vk).map_err(|_| ApiError::Internal)?;
    let items: Vec<Item> = materialised.items().cloned().collect();

    let status = Status {
        configured: true,
        unlocked: true,
        account_id: Some(account_id_hex.clone()),
        item_count: items.len(),
    };
    let mut guard = state.session.lock().map_err(|_| ApiError::Internal)?;
    if guard.is_some() {
        // A concurrent unlock won the race; the items loaded above are
        // dropped here and their Zeroizing fields are wiped with them.
        return Err(ApiError::AlreadyUnlocked);
    }
    *guard = Some(Session {
        account_id_hex,
        items,
        vault_id: vid,
        account_key_bytes,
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
