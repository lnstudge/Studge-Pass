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
use studge_core::crypto::keys::VaultKey;
use studge_core::crypto::keys::{unwrap_vault_key, AccountKey};
use studge_core::crypto::secret_key::SecretKey;
use studge_core::crypto::signing::{SigningKeyPair, Timestamp};
use studge_core::health::breach::{password_in_range, prefix5, BreachLookup};
use studge_core::health::cache::{
    cache_lookup, open_cache, seal_cache, CacheEntry, HIBP_CACHE_META_KEY,
};
use studge_core::health::sites::{verify_dataset, SiteDataset, SITES_SIGNING_PUBLIC_KEY};
use studge_core::oplog::head::VaultHead;
use studge_core::oplog::materialise;
use studge_core::oplog::op::{Op, OpKind};
use studge_core::oplog::Dag;
use studge_core::storage::{LocalStore, SqliteStore};
use studge_core::vault::items::{Item, ItemKind, UrlMatch};
use studge_core::vault::templates::template;
use studge_sync_transports::HibpLookup;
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
    pub device_id: [u8; 16],
    pub vk: VaultKey,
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
    vk: studge_core::crypto::keys::VaultKey,
    devices: studge_core::oplog::devices::DeviceRegistry,
    dag: Dag,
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
    let store = SqliteStore::open(&state.home.join("studge.db")).map_err(|_| ApiError::Internal)?;
    let bundle = store
        .get_bundle(&aid)
        .map_err(|_| ApiError::Internal)?
        .ok_or(ApiError::NoAccount)?;
    let account_key_bytes = Zeroizing::new(session.account_key_bytes());
    let account_key = AccountKey::from_bytes(*account_key_bytes);
    let vk_env = store
        .get_vault_key(&session.vault_id)
        .map_err(|_| ApiError::Internal)?
        .ok_or(ApiError::NoAccount)?;
    let vk = unwrap_vault_key(&account_key, &session.vault_id, &vk_env)
        .map_err(|_| ApiError::Internal)?;
    let devices = studge_core::account::device_registry_from_bundle(&account_key, &bundle)
        .map_err(|_| ApiError::Internal)?;
    let vault_id = session.vault_id;
    let mut dag = Dag::new(vault_id);
    for op in store.list_ops(&vault_id).map_err(|_| ApiError::Internal)? {
        let _ = dag.add(op, &devices);
    }
    Ok((
        session,
        VaultCtx {
            store,
            vault_id,
            vk,
            devices,
            dag,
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
    let materialised = materialise(&ctx.dag, &ctx.vk).map_err(|_| ApiError::Internal)?;
    let items: Vec<Item> = materialised.items().cloned().collect();
    let mut guard = state.session.lock().map_err(|_| ApiError::Internal)?;
    if let Some(session) = guard.as_mut() {
        session.items = items;
    }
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
    let envelope = Op::seal_payload(&ctx.vk, &ctx.vault_id, &item_id, kind, payload)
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
    )
    .map_err(|_| ApiError::Internal)?
    .sign(&device_key)
    .map_err(|_| ApiError::Internal)?;
    ctx.store.put_op(&stored).map_err(|_| ApiError::Internal)?;
    let _ = ctx.dag.add(stored, &ctx.devices);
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
    ctx.store.put_head(&head).map_err(|_| ApiError::Internal)?;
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
    if !session.items.iter().any(|i| *i.id() == id_arr) {
        return Err(ApiError::NoItem);
    }
    let item = build_item(&input, ctx.vault_id, id_arr)?;
    let payload = item.to_payload_bytes().map_err(|_| ApiError::Internal)?;
    commit_op(state, &mut ctx, &session, OpKind::Update, id_arr, &payload)?;
    Ok(ItemSummary {
        id: id_hex.to_string(),
        kind: item.kind().as_str().to_string(),
        title: item.field("title").unwrap_or("(untitled)").to_string(),
    })
}

/// `delete_item`: commit a Delete op (empty sealed payload).
pub fn delete_item(state: &AppState, id_hex: &str) -> Result<(), ApiError> {
    let (session, mut ctx) = open_vault(state)?;
    let id_arr: [u8; 16] = hex_decode(id_hex)?
        .try_into()
        .map_err(|_| ApiError::NoItem)?;
    if !session.items.iter().any(|i| *i.id() == id_arr) {
        return Err(ApiError::NoItem);
    }
    commit_op(state, &mut ctx, &session, OpKind::Delete, id_arr, &[])?;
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
    let store = SqliteStore::open(&state.home.join("studge.db")).map_err(|_| ApiError::Internal)?;
    let bundle = store
        .get_bundle(&aid)
        .map_err(|_| ApiError::Internal)?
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
        let mut store =
            SqliteStore::open(&state.home.join("studge.db")).map_err(|_| ApiError::Internal)?;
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
        let mut store =
            SqliteStore::open(&state.home.join("studge.db")).map_err(|_| ApiError::Internal)?;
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
