#![forbid(unsafe_code)]
// On native builds the `#[wasm_bindgen]` wrappers are compiled out, so
// "unused" session internals are an artifact of the target, not dead code;
// on wasm32 every wrapper keeps them live, so the lint stays on there.
#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

//! WebAssembly bindings of studge-core for the browser extension (Phase 8).
//!
//! The background service worker owns one app state (thread-local below) with
//! the encrypted [`MemoryStore`] plus the unlocked session. Secrets policy
//! (SPEC §8, THREAT_MODEL R-08xx): the master password is never stored; the
//! Secret Key and device seed are supplied by the JS side from
//! `chrome.storage.local` (the browser's extension-storage trust boundary,
//! same class as the desktop's OS keyring); decrypted item fields cross into
//! JS only on explicit `reveal_field`/`totp_code`. Everything secret is
//! Zeroizing in Rust and wiped on `lock`.
//!
//! Structure: every operation has a native-testable `*_inner` function over
//! plain serde types; the `#[wasm_bindgen]` wrappers (wasm target only) are
//! thin JsValue adapters, because `serde_wasm_bindgen` panics on non-wasm
//! targets and the native unit tests exercise the inner functions.
//!
//! Persistence: the store is serialised with `export_store` and the JS side
//! writes it to `chrome.storage.local`; `import_store` restores it on worker
//! start. All records are ciphertext or non-secret metadata.

use std::cell::RefCell;

use serde::{Deserialize, Serialize};
use studge_core::account::{create_account, unlock as unlock_account, UnlockedAccount};
use studge_core::codec::{base64url_decode, base64url_encode};
use studge_core::crypto::keys::{AccountKey, VaultKey};
use studge_core::crypto::secret_key::SecretKey;
use studge_core::crypto::signing::{SigningKeyPair, Timestamp};
use studge_core::oplog::head::VaultHead;
use studge_core::oplog::materialise;
use studge_core::oplog::op::{Op, OpKind, StoredOp};
use studge_core::oplog::Dag;
use studge_core::storage::{LocalStore, MemoryStore};
use studge_core::sync::SyncStateRecord;
use studge_core::vault::items::{Item, ItemKind, UrlMatch};
use studge_core::vault::matching;
use studge_core::vault::templates::template;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> WResult<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err(WasmError::Internal);
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| WasmError::Internal))
        .collect()
}

/// Wall clock: JS `Date.now()` on wasm (the only time source on
/// wasm32-unknown-unknown; core's `Timestamp::now` would panic there), the
/// system clock natively.
#[cfg(target_arch = "wasm32")]
fn now_unix_seconds() -> u64 {
    (js_sys::Date::now() as i64).div_euclid(1000) as u64
}

#[cfg(not(target_arch = "wasm32"))]
fn now_unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_ts() -> WResult<Timestamp> {
    Timestamp::from_unix_seconds(now_unix_seconds() as i64).map_err(WasmError::from)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WasmError {
    Locked,
    NoAccount,
    AlreadyUnlocked,
    WrongCredentials,
    NoItem,
    NoField,
    InvalidRequest,
    /// 1.5: the item has unresolved conflicting versions.
    ItemConflicted,
    /// 1.7: an op failed DAG verification — never stored, never silent.
    OpRejected,
    /// S3 B1 (2026-12-30c): the write was prepared from history that has
    /// since been replaced (a restore) — the store guard refused it and
    /// wrote nothing.
    VaultChangedUnderneath,
    Internal,
    InternalWith(String),
}

impl From<WasmError> for JsError {
    fn from(e: WasmError) -> Self {
        // Static messages only; never echo input or secret material.
        JsError::new(match e {
            WasmError::Locked => "locked",
            WasmError::NoAccount => "no account; run init first",
            WasmError::AlreadyUnlocked => "already unlocked",
            WasmError::WrongCredentials => "wrong master password or secret key",
            WasmError::NoItem => "item not found",
            WasmError::NoField => "field not found",
            WasmError::InvalidRequest => "request rejected (origin/rpId/credential mismatch)",
            WasmError::ItemConflicted => {
                "item has unresolved conflicting versions; resolve the conflict first"
            }
            WasmError::OpRejected => "an op failed verification and was not stored",
            WasmError::VaultChangedUnderneath => {
                "the vault changed while this write was being prepared; retry the action"
            }
            WasmError::Internal => "internal error",
            WasmError::InternalWith(m) => return JsError::new(&format!("internal error: {m}")),
        })
    }
}

impl From<studge_core::CoreError> for WasmError {
    fn from(e: studge_core::CoreError) -> Self {
        // CoreError's Display never contains secret material; it is safe
        // (and useful) to surface for debugging in the extension console.
        match e {
            studge_core::CoreError::UnknownParent => WasmError::VaultChangedUnderneath,
            other => WasmError::InternalWith(format!("{other}")),
        }
    }
}

impl From<studge_core::crypto::CryptoError> for WasmError {
    fn from(_: studge_core::crypto::CryptoError) -> Self {
        WasmError::Internal
    }
}

type WResult<T> = Result<T, WasmError>;

#[cfg(target_arch = "wasm32")]
fn to_js<T: Serialize>(v: &T) -> Result<JsValue, JsError> {
    serde_wasm_bindgen::to_value(v).map_err(|_| JsError::new("serialise error"))
}

/// The unlocked session. All secret material is Zeroizing and wiped on
/// drop / lock.
struct Session {
    account_id_hex: String,
    items: Vec<Item>,
    /// 1.7: ops on disk that failed verification on load. They stay on
    /// disk; the count is surfaced via StatusView so it is never silent.
    rejected_ops: usize,
    vault_id: [u8; 16],
    device_id: [u8; 16],
    account_key_bytes: Zeroizing<[u8; 32]>,
    device_seed: Zeroizing<[u8; 32]>,
    hpke_secret: Zeroizing<[u8; 32]>,
    kem_seed: Zeroizing<[u8; 64]>,
    health_ctx: studge_core::health::HealthContext,
}

impl Session {
    fn account_key(&self) -> AccountKey {
        AccountKey::from_bytes(*self.account_key_bytes)
    }

    fn device_key(&self) -> SigningKeyPair {
        SigningKeyPair::from_seed(*self.device_seed)
    }
}

struct App {
    store: MemoryStore,
    session: Option<Session>,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

fn with_app<R>(f: impl FnOnce(&mut App) -> WResult<R>) -> WResult<R> {
    APP.with(|cell| {
        let mut borrow = cell.borrow_mut();
        if borrow.is_none() {
            *borrow = Some(App {
                store: MemoryStore::new(),
                session: None,
            });
        }
        match borrow.as_mut() {
            Some(app) => f(app),
            None => Err(WasmError::Internal),
        }
    })
}

fn with_session<R>(f: impl FnOnce(&Session) -> WResult<R>) -> WResult<R> {
    with_app(|app| {
        let session = app.session.as_ref().ok_or(WasmError::Locked)?;
        f(session)
    })
}

// ----- views -----

#[derive(Serialize, Deserialize)]
struct StatusView {
    configured: bool,
    unlocked: bool,
    account_id: Option<String>,
    /// The active vault id (hex); needed by the Phase 11 share flows.
    vault_id: Option<String>,
    item_count: usize,
    /// 1.7: ops that failed verification on load (kept on disk).
    rejected_ops: usize,
}

#[derive(Serialize, Deserialize)]
struct ItemSummary {
    id: String,
    kind: String,
    title: String,
    username: String,
    favourite: bool,
    has_totp: bool,
    urls: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct ItemFieldView {
    name: String,
    label: String,
    secret: bool,
    value: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct ItemView {
    id: String,
    kind: String,
    title: String,
    favourite: bool,
    tags: Vec<String>,
    urls: Vec<String>,
    fields: Vec<ItemFieldView>,
    custom: Vec<ItemFieldView>,
    has_totp: bool,
}

#[derive(Serialize, Deserialize)]
struct ItemInput {
    kind: String,
    fields: Vec<(String, String)>,
    urls: Vec<String>,
    tags: Vec<String>,
    favourite: bool,
}

#[derive(Serialize, Deserialize)]
struct InitView {
    account_id: String,
    secret_key: String,
    device_seed: String,
    recovery_kit: String,
}

#[derive(Serialize, Deserialize)]
struct TotpView {
    code: String,
    remaining_seconds: u64,
}

#[derive(Serialize, Deserialize)]
struct ImportReportView {
    imported: usize,
    skipped: usize,
}

#[derive(Serialize, Deserialize)]
struct MatchesView {
    host: String,
    items: Vec<ItemSummary>,
}

fn summary_of(item: &Item) -> ItemSummary {
    ItemSummary {
        id: hex(item.id()),
        kind: item.kind().as_str().to_string(),
        title: item.field("title").unwrap_or("").to_string(),
        username: item.field("username").unwrap_or("").to_string(),
        favourite: item.favourite(),
        has_totp: item.field("totp").is_some(),
        urls: item.urls().iter().map(|u| u.url().to_string()).collect(),
    }
}

// ----- persistence -----

/// One vault-key row in a persistence snapshot (K2). The untagged enum
/// keeps snapshots written before K2 opening: the two-string form carries
/// no key id and imports under `LEGACY_VAULT_KEY_ID`, re-keyed at first
/// unlock.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum VaultKeyEntry {
    Legacy(String, String),
    Keyed(String, String, String),
}

#[derive(Serialize, Deserialize)]
struct StoreSnapshot {
    ops: Vec<(String, String)>,     // vault_id hex, op cbor hex
    heads: Vec<(String, String)>,   // vault_id hex, head cbor hex
    bundles: Vec<(String, String)>, // account_id hex, bundle cbor hex
    /// Wrapped vault keys (K2): see [`VaultKeyEntry`].
    #[serde(default)]
    vault_keys: Vec<VaultKeyEntry>,
    meta: Vec<(String, String)>, // key, value hex
    /// Accepted-op marks (S2-C.6): (vault_id hex, op hash hex). Absent in
    /// snapshots written before A3; the serde default keeps them opening.
    #[serde(default)]
    accepted: Vec<(String, String)>,
    /// Per-vault sync state records (S2-C.1): (vault_id hex, record cbor
    /// hex). Absent in snapshots written before A3; the serde default keeps
    /// them opening.
    #[serde(default)]
    sync_states: Vec<(String, String)>,
}

fn vault_ids(app: &App) -> WResult<Vec<String>> {
    match app.store.get_meta("vault_ids").map_err(WasmError::from)? {
        Some(bytes) => serde_json::from_slice(&bytes).map_err(|_| WasmError::Internal),
        None => Ok(Vec::new()),
    }
}

/// Serialise the whole store (ciphertext + non-secret meta only) for the
/// JS side to persist in `chrome.storage.local`.
fn export_store_inner() -> WResult<String> {
    with_app(|app| {
        let store = &app.store;
        let mut ops = Vec::new();
        let mut heads = Vec::new();
        let mut vault_keys = Vec::new();
        let mut accepted = Vec::new();
        let mut sync_states = Vec::new();
        for vid_hex in vault_ids(app)? {
            let vid: [u8; 16] = hex_decode(&vid_hex)?
                .try_into()
                .map_err(|_| WasmError::Internal)?;
            for op in store.list_ops(&vid).map_err(WasmError::from)? {
                ops.push((
                    vid_hex.clone(),
                    hex(&op.to_cbor().map_err(WasmError::from)?),
                ));
            }
            if let Some(head) = store.get_head(&vid).map_err(WasmError::from)? {
                heads.push((
                    vid_hex.clone(),
                    hex(&head.to_cbor().map_err(WasmError::from)?),
                ));
            }
            for hash in store.list_accepted_ops(&vid).map_err(WasmError::from)? {
                accepted.push((vid_hex.clone(), hex(&hash)));
            }
            if let Some(record) = store.get_sync_state(&vid).map_err(WasmError::from)? {
                sync_states.push((
                    vid_hex.clone(),
                    hex(&record.to_cbor().map_err(WasmError::from)?),
                ));
            }
            for (key_id, env) in store.list_vault_keys(&vid).map_err(WasmError::from)? {
                vault_keys.push(VaultKeyEntry::Keyed(
                    vid_hex.clone(),
                    hex(&key_id),
                    hex(&env.to_cbor().map_err(WasmError::from)?),
                ));
            }
        }
        let mut bundles = Vec::new();
        if let Some(cfg) = get_config(app)? {
            let aid: [u8; 16] = hex_decode(&cfg.account_id)?
                .try_into()
                .map_err(|_| WasmError::Internal)?;
            if let Some(bundle) = store.get_bundle(&aid).map_err(WasmError::from)? {
                bundles.push((
                    cfg.account_id,
                    hex(&bundle.to_cbor().map_err(WasmError::from)?),
                ));
            }
        }
        let mut meta = Vec::new();
        for key in ["config", "vault_ids"] {
            if let Some(v) = store.get_meta(key).map_err(WasmError::from)? {
                meta.push((key.to_string(), hex(&v)));
            }
        }
        serde_json::to_string(&StoreSnapshot {
            ops,
            heads,
            bundles,
            vault_keys,
            meta,
            accepted,
            sync_states,
        })
        .map_err(|_| WasmError::Internal)
    })
}

/// Restore a store snapshot written by a previous export.
fn import_store_inner(json: &str) -> WResult<()> {
    with_app(|app| import_store_into_app(app, json))
}

/// The import into an already-held app (the test-only race driver calls
/// this directly, the way core-ffi's import_store_into works).
fn import_store_into_app(app: &mut App, json: &str) -> WResult<()> {
    let snap: StoreSnapshot = serde_json::from_str(json).map_err(|_| WasmError::Internal)?;
    {
        let mut store = MemoryStore::new();
        // S3 B1 (2026-12-30c): ops and heads are written per vault through
        // the guarded one-transaction commit — a snapshot whose ops
        // reference missing parents (an orphan) or whose head names missing
        // ops is refused with UnknownParent, and the live store is only
        // swapped on success, so a refused import changes nothing.
        let mut ops_by_vault: std::collections::BTreeMap<[u8; 16], Vec<StoredOp>> =
            std::collections::BTreeMap::new();
        for (_vid_hex, cbor_hex) in &snap.ops {
            let op = StoredOp::from_cbor(&hex_decode(cbor_hex)?).map_err(WasmError::from)?;
            ops_by_vault
                .entry(*op.op().vault_id())
                .or_default()
                .push(op);
        }
        let mut heads_by_vault: std::collections::BTreeMap<[u8; 16], VaultHead> =
            std::collections::BTreeMap::new();
        for (_vid_hex, cbor_hex) in &snap.heads {
            let head = VaultHead::from_cbor(&hex_decode(cbor_hex)?).map_err(WasmError::from)?;
            heads_by_vault.insert(*head.vault_id(), head);
        }
        for (vault_id, ops) in &ops_by_vault {
            store
                .commit_sync_point(vault_id, ops, heads_by_vault.get(vault_id), None, &[])
                .map_err(WasmError::from)?;
        }
        // A head whose vault has no ops in the snapshot still needs its row
        // — put_head's own guard refuses it if its ops are missing.
        for (vault_id, head) in &heads_by_vault {
            if !ops_by_vault.contains_key(vault_id) {
                store.put_head(head).map_err(WasmError::from)?;
            }
        }
        for (vid_hex, hash_hex) in &snap.accepted {
            let vid: [u8; 16] = hex_decode(vid_hex)?
                .try_into()
                .map_err(|_| WasmError::Internal)?;
            let hash: [u8; 32] = hex_decode(hash_hex)?
                .try_into()
                .map_err(|_| WasmError::Internal)?;
            store
                .mark_op_accepted(&vid, &hash)
                .map_err(WasmError::from)?;
        }
        for (vid_hex, cbor_hex) in &snap.sync_states {
            let vid: [u8; 16] = hex_decode(vid_hex)?
                .try_into()
                .map_err(|_| WasmError::Internal)?;
            let record =
                SyncStateRecord::from_cbor(&hex_decode(cbor_hex)?).map_err(WasmError::from)?;
            store
                .put_sync_state(&vid, &record)
                .map_err(WasmError::from)?;
        }
        for (_aid_hex, cbor_hex) in &snap.bundles {
            let bundle = studge_core::account::AccountBundle::from_cbor(&hex_decode(cbor_hex)?)
                .map_err(WasmError::from)?;
            store.put_bundle(&bundle).map_err(WasmError::from)?;
        }
        for entry in &snap.vault_keys {
            let (vid_hex, key_id_hex, cbor_hex) = match entry {
                VaultKeyEntry::Legacy(vid_hex, cbor_hex) => (vid_hex, None, cbor_hex),
                VaultKeyEntry::Keyed(vid_hex, kid_hex, cbor_hex) => {
                    (vid_hex, Some(kid_hex), cbor_hex)
                }
            };
            let vid: [u8; 16] = hex_decode(vid_hex)?
                .try_into()
                .map_err(|_| WasmError::Internal)?;
            let key_id: [u8; 16] = match key_id_hex {
                Some(kid_hex) => hex_decode(kid_hex)?
                    .try_into()
                    .map_err(|_| WasmError::Internal)?,
                None => studge_core::storage::LEGACY_VAULT_KEY_ID,
            };
            let env = studge_core::crypto::aead::Envelope::from_cbor(&hex_decode(cbor_hex)?)
                .map_err(WasmError::from)?;
            store
                .put_vault_key(&vid, &key_id, &env)
                .map_err(WasmError::from)?;
        }
        for (key, value_hex) in &snap.meta {
            if key == studge_core::storage::META_SCHEMA_VERSION {
                continue; // MemoryStore::new already records the current schema.
            }
            store
                .put_meta(key, &hex_decode(value_hex)?)
                .map_err(WasmError::from)?;
        }
        app.store = store;
        app.session = None;
        Ok(())
    }
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn export_store() -> Result<String, JsError> {
    export_store_inner().map_err(JsError::from)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn import_store(json: &str) -> Result<(), JsError> {
    import_store_inner(json).map_err(JsError::from)
}

#[derive(Serialize, Deserialize, Clone)]
struct ConfigView {
    account_id: String,
    device_id: String,
    vault_id: String,
    identity_public: String,
}

fn get_config(app: &App) -> WResult<Option<ConfigView>> {
    match app.store.get_meta("config").map_err(WasmError::from)? {
        Some(bytes) => {
            let text = String::from_utf8(bytes).map_err(|_| WasmError::Internal)?;
            serde_json::from_str(&text)
                .map_err(|_| WasmError::Internal)
                .map(Some)
        }
        None => Ok(None),
    }
}

fn put_config(app: &mut App, cfg: &ConfigView) -> WResult<()> {
    let text = serde_json::to_string(cfg).map_err(|_| WasmError::Internal)?;
    app.store
        .put_meta("config", text.as_bytes())
        .map_err(WasmError::from)?;
    let mut ids = vault_ids(app)?;
    if !ids.contains(&cfg.vault_id) {
        ids.push(cfg.vault_id.clone());
        let bytes = serde_json::to_vec(&ids).map_err(|_| WasmError::Internal)?;
        app.store
            .put_meta("vault_ids", &bytes)
            .map_err(WasmError::from)?;
    }
    Ok(())
}

// ----- account lifecycle -----

fn has_account_inner() -> bool {
    with_app(|app| Ok(get_config(app)?.is_some())).unwrap_or(false)
}

/// Is an account configured (encrypted bundle present)?
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn has_account() -> bool {
    has_account_inner()
}

/// Create the account, device and vault. Returns the Secret Key once — the
/// JS side decides whether to persist it in `chrome.storage.local`.
fn init_inner(password: &str) -> WResult<InitView> {
    if password.is_empty() {
        return Err(WasmError::WrongCredentials);
    }
    with_app(|app| {
        if get_config(app)?.is_some() {
            return Err(WasmError::Internal);
        }
        let (mut bundle, secret_key, kit) = create_account(password).map_err(WasmError::from)?;
        let device_seed: [u8; 32] =
            studge_core::crypto::random::array().map_err(WasmError::from)?;
        let device_key = SigningKeyPair::from_seed(device_seed);
        let device_id: [u8; 16] = studge_core::crypto::random::array().map_err(WasmError::from)?;
        let now = now_ts()?;
        let mut account: UnlockedAccount = unlock_account(password, &secret_key, &bundle)
            .map_err(|_| WasmError::WrongCredentials)?;
        let _cert = account
            .certify_device(device_id, device_key.public_bytes(), &now)
            .map_err(WasmError::from)?;
        let (vault_id, vk, vk_env) = account.create_vault().map_err(WasmError::from)?;
        bundle = account.seal().map_err(WasmError::from)?;

        app.store.put_bundle(&bundle).map_err(WasmError::from)?;
        app.store
            .put_vault_key(
                &vault_id,
                &studge_core::crypto::keys::vault_key_id(&vk, &vault_id),
                &vk_env,
            )
            .map_err(WasmError::from)?;
        let account_id_hex = hex(bundle.account_id());
        // The device seed is returned once; the JS side keeps it in
        // extension storage and passes it back via `set_device_seed`.
        put_config(
            app,
            &ConfigView {
                account_id: account_id_hex.clone(),
                device_id: hex(&device_id),
                vault_id: hex(&vault_id),
                identity_public: hex(account.identity_public()),
            },
        )?;
        Ok(InitView {
            account_id: account_id_hex,
            secret_key: secret_key.encode(),
            device_seed: hex(&device_seed),
            recovery_kit: format!(
                "account: {}\nsecret key: {}",
                hex(kit.account_id()),
                kit.secret_key().encode()
            ),
        })
    })
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn init(password: &str) -> Result<JsValue, JsError> {
    to_js(&init_inner(password)?)
}

/// Unlock with the master password and the Secret Key (supplied by JS from
/// extension storage). Loads and decrypts the vault into memory.
fn unlock_inner(password: &str, secret_key_hex: &str) -> WResult<StatusView> {
    with_app(|app| {
        if app.session.is_some() {
            return Err(WasmError::AlreadyUnlocked);
        }
        let cfg = get_config(app)?.ok_or(WasmError::NoAccount)?;
        let aid: [u8; 16] = hex_decode(&cfg.account_id)?
            .try_into()
            .map_err(|_| WasmError::Internal)?;
        let vid: [u8; 16] = hex_decode(&cfg.vault_id)?
            .try_into()
            .map_err(|_| WasmError::Internal)?;
        let device_id: [u8; 16] = hex_decode(&cfg.device_id)?
            .try_into()
            .map_err(|_| WasmError::Internal)?;
        let bundle = app
            .store
            .get_bundle(&aid)
            .map_err(WasmError::from)?
            .ok_or(WasmError::NoAccount)?;
        let secret_key =
            SecretKey::decode(secret_key_hex).map_err(|_| WasmError::WrongCredentials)?;
        let account = unlock_account(password, &secret_key, &bundle)
            .map_err(|_| WasmError::WrongCredentials)?;
        let account_key = AccountKey::from_bytes(account.account_key_bytes());
        let account_key_bytes = Zeroizing::new(account.account_key_bytes());
        let devices = studge_core::account::device_registry_from_bundle(&account_key, &bundle)
            .map_err(WasmError::from)?;
        let (dag, rejected_ops) = load_dag(&mut app.store, vid, &devices)?;
        // K2: load every stored vault key (verified against its key id).
        let ring = studge_core::oplog::load_vault_keyring(&mut app.store, &account_key, &vid, &dag)
            .map_err(WasmError::from)?;
        let materialised = materialise(&dag, &ring).map_err(WasmError::from)?;
        let items: Vec<Item> = materialised.items().cloned().collect();
        let account_id_hex = cfg.account_id.clone();
        app.session = Some(Session {
            account_id_hex: account_id_hex.clone(),
            items,
            rejected_ops,
            vault_id: vid,
            device_id,
            account_key_bytes,
            device_seed: Zeroizing::new([0u8; 32]), // replaced by set_device_seed
            hpke_secret: Zeroizing::new(account.hpke_recipient().to_secret_bytes()),
            kem_seed: Zeroizing::new(*account.kem_seed()),
            health_ctx: studge_core::health::HealthContext::new().map_err(WasmError::from)?,
        });
        Ok(StatusView {
            configured: true,
            unlocked: true,
            account_id: Some(account_id_hex),
            vault_id: Some(hex(&vid)),
            item_count: app.session.as_ref().map(|s| s.items.len()).unwrap_or(0),
            rejected_ops: app.session.as_ref().map(|s| s.rejected_ops).unwrap_or(0),
        })
    })
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn unlock(password: &str, secret_key_hex: &str) -> Result<JsValue, JsError> {
    to_js(&unlock_inner(password, secret_key_hex)?)
}

/// Supply the per-device signing seed (hex) kept in extension storage.
/// Must be called right after `unlock` before committing ops.
fn set_device_seed_inner(seed_hex: &str) -> WResult<()> {
    with_app(|app| {
        let session = app.session.as_mut().ok_or(WasmError::Locked)?;
        let bytes = hex_decode(seed_hex)?;
        let seed: [u8; 32] = bytes.try_into().map_err(|_| WasmError::Internal)?;
        session.device_seed = Zeroizing::new(seed);
        Ok(())
    })
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn set_device_seed(seed_hex: &str) -> Result<(), JsError> {
    set_device_seed_inner(seed_hex).map_err(JsError::from)
}

/// Lock: drop the session; Zeroizing fields are wiped.
fn lock_inner() -> WResult<StatusView> {
    with_app(|app| {
        let account_id = app.session.as_ref().map(|s| s.account_id_hex.clone());
        app.session = None;
        Ok(StatusView {
            configured: account_id.is_some(),
            unlocked: false,
            account_id,
            vault_id: None,
            item_count: 0,
            rejected_ops: 0,
        })
    })
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn lock() -> Result<JsValue, JsError> {
    to_js(&lock_inner()?)
}

fn status_inner() -> WResult<StatusView> {
    with_app(|app| {
        let configured = get_config(app)?.is_some();
        let (unlocked, account_id, vault_id, item_count) = match &app.session {
            Some(s) => (
                true,
                Some(s.account_id_hex.clone()),
                Some(hex(&s.vault_id)),
                s.items.len(),
            ),
            None => (false, None, None, 0),
        };
        Ok(StatusView {
            configured,
            unlocked,
            account_id,
            vault_id,
            item_count,
            rejected_ops: app.session.as_ref().map(|s| s.rejected_ops).unwrap_or(0),
        })
    })
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn status() -> Result<JsValue, JsError> {
    to_js(&status_inner()?)
}

// ----- vault context -----

struct VaultCtx {
    vault_id: [u8; 16],
    ring: studge_core::oplog::VaultKeyRing,
    devices: studge_core::oplog::devices::DeviceRegistry,
    dag: Dag,
}

/// 1.7: load the DAG from the store. Ops this device already verified and
/// accepted (S2-C.6 marks) are never re-judged by revocation time on reopen;
/// signatures are still checked on both paths. A rejected op is NOT silently
/// dropped: it stays on disk, the other ops still load, and the count is
/// returned so the caller surfaces it (StatusView.rejected_ops).
fn load_dag(
    store: &mut MemoryStore,
    vault_id: [u8; 16],
    devices: &studge_core::oplog::devices::DeviceRegistry,
) -> WResult<(Dag, usize)> {
    let accepted: std::collections::BTreeSet<studge_core::oplog::op::OpHash> = store
        .list_accepted_ops(&vault_id)
        .map_err(WasmError::from)?
        .into_iter()
        .collect();
    let mut dag = Dag::new(vault_id);
    let mut rejected = 0usize;
    let ops = store.list_ops(&vault_id).map_err(WasmError::from)?;
    for op in ops {
        let hash = op.hash().map_err(WasmError::from)?;
        let result = if accepted.contains(&hash) {
            dag.add_accepted(op, devices)
        } else {
            dag.add(op, devices)
        };
        match result {
            Ok(_) => {
                if !accepted.contains(&hash) {
                    // Persist the acceptance so a later reopen never
                    // re-judges this op by revocation time.
                    store
                        .mark_op_accepted(&vault_id, &hash)
                        .map_err(WasmError::from)?;
                }
            }
            Err(_) => rejected += 1,
        }
    }
    Ok((dag, rejected))
}

fn open_vault(app: &mut App) -> WResult<(Session, VaultCtx)> {
    let session = app.session.as_ref().ok_or(WasmError::Locked)?;
    let cfg = get_config(app)?.ok_or(WasmError::NoAccount)?;
    let aid: [u8; 16] = hex_decode(&cfg.account_id)?
        .try_into()
        .map_err(|_| WasmError::Internal)?;
    let bundle = app
        .store
        .get_bundle(&aid)
        .map_err(WasmError::from)?
        .ok_or(WasmError::NoAccount)?;
    let account_key = session.account_key();
    let devices = studge_core::account::device_registry_from_bundle(&account_key, &bundle)
        .map_err(WasmError::from)?;
    let vault_id = session.vault_id;
    let (dag, rejected_ops) = load_dag(&mut app.store, vault_id, &devices)?;
    // K2: load every stored vault key (verified against its key id); each
    // op opens with the key it names.
    let ring =
        studge_core::oplog::load_vault_keyring(&mut app.store, &account_key, &vault_id, &dag)
            .map_err(WasmError::from)?;
    let session = Session {
        account_id_hex: session.account_id_hex.clone(),
        items: session.items.clone(),
        rejected_ops,
        vault_id: session.vault_id,
        device_id: session.device_id,
        account_key_bytes: Zeroizing::new(*session.account_key_bytes),
        device_seed: Zeroizing::new(*session.device_seed),
        hpke_secret: Zeroizing::new(*session.hpke_secret),
        kem_seed: Zeroizing::new(*session.kem_seed),
        health_ctx: studge_core::health::HealthContext::new().map_err(WasmError::from)?,
    };
    Ok((
        session,
        VaultCtx {
            vault_id,
            ring,
            devices,
            dag,
        },
    ))
}

fn refresh_items(app: &mut App, ctx: &VaultCtx) -> WResult<()> {
    let materialised = materialise(&ctx.dag, &ctx.ring).map_err(WasmError::from)?;
    let items: Vec<Item> = materialised.items().cloned().collect();
    if let Some(session) = app.session.as_mut() {
        session.items = items;
    }
    Ok(())
}

fn commit_op(
    app: &mut App,
    ctx: &mut VaultCtx,
    session: &Session,
    kind: OpKind,
    item_id: [u8; 16],
    payload: &[u8],
) -> WResult<()> {
    let now = now_ts()?;
    let parents = ctx.dag.heads();
    let lamport = ctx.dag.lamport_max() + 1;
    let envelope = Op::seal_payload(
        ctx.ring.write_key().map_err(WasmError::from)?,
        &ctx.vault_id,
        &item_id,
        kind,
        payload,
    )
    .map_err(WasmError::from)?;
    let op_id: [u8; 16] = studge_core::crypto::random::array().map_err(WasmError::from)?;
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
            ctx.ring.write_key().map_err(WasmError::from)?,
            &ctx.vault_id,
        ),
    )
    .map_err(WasmError::from)?
    .sign(&device_key)
    .map_err(WasmError::from)?;
    // 1.7: verify first, then store — an op the DAG refuses never reaches
    // the store, and the caller gets a specific error.
    ctx.dag
        .add(stored.clone(), &ctx.devices)
        .map_err(|_| WasmError::OpRejected)?;
    let hash = stored.hash().map_err(WasmError::from)?;
    let head = VaultHead::create(
        &device_key,
        ctx.vault_id,
        session.device_id,
        ctx.dag.heads(),
        ctx.dag.len() as u64,
        ctx.dag.lamport_max(),
        now,
    )
    .map_err(WasmError::from)?;
    // S3 B1 (2026-12-30c): op, acceptance mark and head in ONE guarded
    // transaction — a write prepared from replaced history is refused with
    // a clear error and writes nothing.
    app.store
        .commit_sync_point(&ctx.vault_id, &[stored], Some(&head), None, &[hash])
        .map_err(WasmError::from)?;
    refresh_items(app, ctx)
}

// ----- item operations -----

fn list_items_inner() -> WResult<Vec<ItemSummary>> {
    with_session(|s| Ok(s.items.iter().map(summary_of).collect()))
}

/// All item summaries (no secret values).
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn list_items() -> Result<JsValue, JsError> {
    to_js(&list_items_inner()?)
}

/// Items whose URL entries match `page_url` (PSL-aware, exact-host default),
/// plus the page host for display. Phishing rule: a frame only ever gets
/// items for its own origin.
fn matches_for_url_inner(page_url: &str) -> WResult<MatchesView> {
    with_session(|s| {
        let matched = matching::matching_items(&s.items, page_url).map_err(WasmError::from)?;
        let host = matching::host_of(page_url).unwrap_or_default();
        Ok(MatchesView {
            host,
            items: matched.iter().map(|i| summary_of(i)).collect(),
        })
    })
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn matches_for_url(page_url: &str) -> Result<JsValue, JsError> {
    to_js(&matches_for_url_inner(page_url)?)
}

fn search_items_inner(query: &str) -> WResult<Vec<ItemSummary>> {
    with_session(|s| {
        let q = query.to_ascii_lowercase();
        let hits: Vec<ItemSummary> = s
            .items
            .iter()
            .filter(|i| {
                if q.is_empty() {
                    return true;
                }
                let hay = format!(
                    "{} {} {} {}",
                    i.field("title").unwrap_or(""),
                    i.field("username").unwrap_or(""),
                    i.urls()
                        .iter()
                        .map(|u| u.url())
                        .collect::<Vec<_>>()
                        .join(" "),
                    i.tags().join(" "),
                )
                .to_ascii_lowercase();
                hay.contains(&q)
            })
            .map(summary_of)
            .collect();
        Ok(hits)
    })
}

/// Case-insensitive substring search over title/username/urls/tags.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn search_items(query: &str) -> Result<JsValue, JsError> {
    to_js(&search_items_inner(query)?)
}

fn item_view_inner(id_hex: &str) -> WResult<ItemView> {
    with_session(|s| {
        let id: [u8; 16] = hex_decode(id_hex)?
            .try_into()
            .map_err(|_| WasmError::NoItem)?;
        let item = s
            .items
            .iter()
            .find(|i| *i.id() == id)
            .ok_or(WasmError::NoItem)?;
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
    })
}

/// Full non-secret view of one item.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn item_view(id_hex: &str) -> Result<JsValue, JsError> {
    to_js(&item_view_inner(id_hex)?)
}

/// One-shot secret reveal. The value crosses into JS only here (and in
/// `totp_code`); the caller must clear it from JS state promptly.
fn reveal_field_inner(id_hex: &str, field: &str) -> WResult<String> {
    with_session(|s| {
        let id: [u8; 16] = hex_decode(id_hex)?
            .try_into()
            .map_err(|_| WasmError::NoItem)?;
        let item = s
            .items
            .iter()
            .find(|i| *i.id() == id)
            .ok_or(WasmError::NoItem)?;
        item.field(field)
            .map(|v| v.to_string())
            .ok_or(WasmError::NoField)
    })
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn reveal_field(id_hex: &str, field: &str) -> Result<String, JsError> {
    reveal_field_inner(id_hex, field).map_err(JsError::from)
}

fn build_item(input: &ItemInput, vault_id: [u8; 16], id: [u8; 16]) -> WResult<Item> {
    let now = now_ts()?;
    let kind = ItemKind::parse(&input.kind).map_err(WasmError::from)?;
    let mut item = Item::new(id, vault_id, kind, now.clone()).map_err(WasmError::from)?;
    for (name, value) in &input.fields {
        item.set_field(name, value, &now).map_err(WasmError::from)?;
    }
    for url in &input.urls {
        item.add_url(url, UrlMatch::ExactHost, &now)
            .map_err(WasmError::from)?;
    }
    item.set_tags(input.tags.clone(), &now)
        .map_err(WasmError::from)?;
    item.set_favourite(input.favourite, &now);
    Ok(item)
}

fn add_item_inner(input: &ItemInput) -> WResult<ItemSummary> {
    with_app(|app| {
        let (session, mut ctx) = open_vault(app)?;
        let item_id: [u8; 16] = studge_core::crypto::random::array().map_err(WasmError::from)?;
        let item = build_item(input, ctx.vault_id, item_id)?;
        let payload = item.to_payload_bytes().map_err(WasmError::from)?;
        commit_op(app, &mut ctx, &session, OpKind::Create, item_id, &payload)?;
        app.session
            .as_ref()
            .and_then(|s| s.items.iter().find(|i| *i.id() == item_id).map(summary_of))
            .ok_or(WasmError::Internal)
    })
}

/// Create an item and commit a Create op.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn add_item(input: JsValue) -> Result<JsValue, JsError> {
    let input: ItemInput =
        serde_wasm_bindgen::from_value(input).map_err(|_| JsError::new("bad item input"))?;
    to_js(&add_item_inner(&input)?)
}

/// 1.5: only an explicit resolve op may end a conflict (SPEC 6.6). A plain
/// update or delete on a conflicted item would silently pick a side, so every
/// client refuses it with a clear error.
fn reject_if_conflicted(ctx: &VaultCtx, id: &[u8; 16]) -> WResult<()> {
    let materialised = materialise(&ctx.dag, &ctx.ring).map_err(WasmError::from)?;
    if materialised.is_conflicted(id) {
        return Err(WasmError::ItemConflicted);
    }
    Ok(())
}

fn update_item_inner(id_hex: &str, input: &ItemInput) -> WResult<ItemSummary> {
    with_app(|app| {
        let id: [u8; 16] = hex_decode(id_hex)?
            .try_into()
            .map_err(|_| WasmError::NoItem)?;
        let (session, mut ctx) = open_vault(app)?;
        if !session.items.iter().any(|i| *i.id() == id) {
            return Err(WasmError::NoItem);
        }
        reject_if_conflicted(&ctx, &id)?;
        let item = build_item(input, ctx.vault_id, id)?;
        let payload = item.to_payload_bytes().map_err(WasmError::from)?;
        commit_op(app, &mut ctx, &session, OpKind::Update, id, &payload)?;
        app.session
            .as_ref()
            .and_then(|s| s.items.iter().find(|i| *i.id() == id).map(summary_of))
            .ok_or(WasmError::Internal)
    })
}

/// Update an item and commit an Update op.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn update_item(id_hex: &str, input: JsValue) -> Result<JsValue, JsError> {
    let input: ItemInput =
        serde_wasm_bindgen::from_value(input).map_err(|_| JsError::new("bad item input"))?;
    to_js(&update_item_inner(id_hex, &input)?)
}

fn delete_item_inner(id_hex: &str) -> WResult<()> {
    with_app(|app| {
        let id: [u8; 16] = hex_decode(id_hex)?
            .try_into()
            .map_err(|_| WasmError::NoItem)?;
        let (session, mut ctx) = open_vault(app)?;
        if !session.items.iter().any(|i| *i.id() == id) {
            return Err(WasmError::NoItem);
        }
        reject_if_conflicted(&ctx, &id)?;
        commit_op(app, &mut ctx, &session, OpKind::Delete, id, &[])
    })
}

/// Delete an item and commit a Delete op.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn delete_item(id_hex: &str) -> Result<(), JsError> {
    delete_item_inner(id_hex).map_err(JsError::from)
}

fn generate_password_inner(length: usize, symbols: bool) -> WResult<String> {
    let options = studge_core::generate::PasswordOptions {
        length: length.clamp(8, 128),
        lowercase: true,
        uppercase: true,
        digits: true,
        symbols,
        exclude_ambiguous: true,
    };
    Ok(studge_core::generate::generate_password(&options)
        .map_err(WasmError::from)?
        .to_string())
}

/// Password generator.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn generate_password(length: usize, symbols: bool) -> Result<String, JsError> {
    generate_password_inner(length, symbols).map_err(JsError::from)
}

/// Current TOTP code for an item, computed in Rust; the secret never leaves
/// the vault.
fn totp_code_inner(id_hex: &str) -> WResult<TotpView> {
    with_session(|s| {
        let id: [u8; 16] = hex_decode(id_hex)?
            .try_into()
            .map_err(|_| WasmError::NoItem)?;
        let item = s
            .items
            .iter()
            .find(|i| *i.id() == id)
            .ok_or(WasmError::NoItem)?;
        let Some(uri) = item.field("totp") else {
            return Err(WasmError::NoField);
        };
        let totp = studge_core::totp::TotpConfig::from_field(uri).map_err(WasmError::from)?;
        let now = now_unix_seconds();
        let code = totp.code_at(now).map_err(WasmError::from)?;
        Ok(TotpView {
            code: code.to_string(),
            remaining_seconds: totp.step() - (now % totp.step()),
        })
    })
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn totp_code(id_hex: &str) -> Result<JsValue, JsError> {
    to_js(&totp_code_inner(id_hex)?)
}

/// Parse an untrusted import (text supplied by JS — the extension has no
/// fs permission) with core's strict importers and commit one Create op per
/// item.
fn import_items_inner(format: &str, content: &str) -> WResult<ImportReportView> {
    with_app(|app| {
        let (session, mut ctx) = open_vault(app)?;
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
            _ => return Err(WasmError::Internal),
        }
        .map_err(WasmError::from)?;
        let now = now_ts()?;
        let mut imported = 0usize;
        for parsed in &outcome.items {
            let item_id: [u8; 16] =
                studge_core::crypto::random::array().map_err(WasmError::from)?;
            let item = parsed
                .clone()
                .into_item(ctx.vault_id, item_id, &now)
                .map_err(WasmError::from)?;
            let payload = item.to_payload_bytes().map_err(WasmError::from)?;
            commit_op(app, &mut ctx, &session, OpKind::Create, item_id, &payload)?;
            imported += 1;
        }
        Ok(ImportReportView {
            imported,
            skipped: outcome.report.skipped_count(),
        })
    })
}

/// Parse an untrusted import and commit one Create op per item.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn import_items(format: &str, content: &str) -> Result<JsValue, JsError> {
    to_js(&import_items_inner(format, content)?)
}

// ----- passkeys (Phase 9, WebAuthn) -----
//
// SECURITY: the extension background builds clientDataJSON itself from the
// browser-reported tab origin and passes it here; core re-validates that the
// requested rpId is allowed for that origin (webauthn::rp_id_allowed) before
// any key is used. Private keys and PRF secrets never leave this module as
// anything but base64url inside the returned views; the vault fields stay
// encrypted at rest.

#[derive(Serialize, Deserialize)]
struct PasskeySummary {
    id: String,
    title: String,
    rp_id: String,
    user_name: String,
    credential_id: String,
}

#[derive(Serialize, Deserialize)]
struct CreatedPasskeyView {
    item_id: String,
    credential_id: String,
    attestation_object: String,
    rp_id: String,
    user_handle: String,
}

#[derive(Serialize, Deserialize)]
struct AssertionView {
    credential_id: String,
    user_handle: String,
    authenticator_data: String,
    signature: String,
    prf: Option<String>,
}

/// Is `rp_id` an allowed WebAuthn relying-party id for `origin_url`? The
/// origin must come from the browser's sender info, never from page data.
fn rp_id_allowed_inner(origin_url: &str, rp_id: &str) -> bool {
    studge_core::webauthn::rp_id_allowed(origin_url, rp_id)
}

/// All passkeys stored for exactly this rpId.
fn passkeys_for_rp_inner(rp_id: &str) -> WResult<Vec<PasskeySummary>> {
    with_session(|s| {
        Ok(s.items
            .iter()
            .filter(|i| i.kind() == ItemKind::Passkey && i.field("rp_id") == Some(rp_id))
            .map(|i| PasskeySummary {
                id: hex(i.id()),
                title: i.field("title").unwrap_or("").to_string(),
                rp_id: rp_id.to_string(),
                user_name: i.field("user_name").unwrap_or("").to_string(),
                credential_id: i.field("credential_id").unwrap_or("").to_string(),
            })
            .collect())
    })
}

/// Create a passkey for `rp_id` (validated against `origin_url`), store it as
/// an encrypted Passkey item and optionally link it to a Login item.
fn create_passkey_inner(
    origin_url: &str,
    rp_id: &str,
    user_handle_b64: &str,
    user_name: &str,
    display_name: &str,
    link_login_id_hex: Option<String>,
) -> WResult<CreatedPasskeyView> {
    if !rp_id_allowed_inner(origin_url, rp_id) {
        return Err(WasmError::InvalidRequest);
    }
    with_app(|app| {
        let (session, mut ctx) = open_vault(app)?;
        let user_handle = if user_handle_b64.is_empty() {
            let bytes: [u8; 32] = studge_core::crypto::random::array().map_err(WasmError::from)?;
            base64url_encode(&bytes)
        } else {
            let bytes = base64url_decode(user_handle_b64).map_err(WasmError::from)?;
            if bytes.is_empty() || bytes.len() > 64 {
                return Err(WasmError::InvalidRequest);
            }
            user_handle_b64.to_string()
        };
        let user_handle_bytes = base64url_decode(&user_handle).map_err(WasmError::from)?;
        let created = studge_core::webauthn::create_passkey(rp_id, &user_handle_bytes)
            .map_err(WasmError::from)?;
        let prf_secret: [u8; 32] = studge_core::crypto::random::array().map_err(WasmError::from)?;
        let now = now_ts()?;
        let item_id: [u8; 16] = studge_core::crypto::random::array().map_err(WasmError::from)?;
        let mut item = Item::new(item_id, ctx.vault_id, ItemKind::Passkey, now.clone())
            .map_err(WasmError::from)?;
        let title = if user_name.is_empty() {
            rp_id.to_string()
        } else {
            user_name.to_string()
        };
        item.set_field("title", &title, &now)
            .map_err(WasmError::from)?;
        item.set_field(
            "credential_id",
            &base64url_encode(&created.credential_id),
            &now,
        )
        .map_err(WasmError::from)?;
        item.set_field("rp_id", rp_id, &now)
            .map_err(WasmError::from)?;
        item.set_field("user_handle", &user_handle, &now)
            .map_err(WasmError::from)?;
        item.set_field("user_name", user_name, &now)
            .map_err(WasmError::from)?;
        item.set_field("display_name", display_name, &now)
            .map_err(WasmError::from)?;
        item.set_field(
            "private_key_pkcs8",
            &base64url_encode(&created.private_key_pkcs8),
            &now,
        )
        .map_err(WasmError::from)?;
        item.set_field("prf_secret", &base64url_encode(&prf_secret), &now)
            .map_err(WasmError::from)?;
        item.set_field("sign_count", "0", &now)
            .map_err(WasmError::from)?;
        item.set_field("backup_eligible", "true", &now)
            .map_err(WasmError::from)?;
        item.set_field("backup_state", "true", &now)
            .map_err(WasmError::from)?;
        item.set_field("created_at", now.as_str(), &now)
            .map_err(WasmError::from)?;
        let payload = item.to_payload_bytes().map_err(WasmError::from)?;
        // A2 (founder): validate the link target BEFORE the passkey item is
        // committed, so a refusal leaves nothing half done. A plain update
        // on a conflicted login would silently pick a side (SPEC 6.6), so
        // the same guard as update_item/delete_item applies here.
        let link_login: Option<([u8; 16], Item)> = match link_login_id_hex {
            Some(login_hex) => {
                let login_id: [u8; 16] = hex_decode(&login_hex)?
                    .try_into()
                    .map_err(|_| WasmError::NoItem)?;
                let login = app
                    .session
                    .as_ref()
                    .ok_or(WasmError::Locked)?
                    .items
                    .iter()
                    .find(|i| *i.id() == login_id && i.kind() == ItemKind::Login)
                    .ok_or(WasmError::NoItem)?
                    .clone();
                reject_if_conflicted(&ctx, &login_id)?;
                Some((login_id, login))
            }
            None => None,
        };
        commit_op(app, &mut ctx, &session, OpKind::Create, item_id, &payload)?;
        if let Some((login_id, mut login)) = link_login {
            login
                .add_passkey(&created.credential_id, &now)
                .map_err(WasmError::from)?;
            let login_payload = login.to_payload_bytes().map_err(WasmError::from)?;
            commit_op(
                app,
                &mut ctx,
                &session,
                OpKind::Update,
                login_id,
                &login_payload,
            )?;
        }
        Ok(CreatedPasskeyView {
            item_id: hex(&item_id),
            credential_id: base64url_encode(&created.credential_id),
            attestation_object: base64url_encode(&created.attestation_object),
            rp_id: rp_id.to_string(),
            user_handle,
        })
    })
}

/// Sign a WebAuthn assertion with the stored passkey. `client_data_json` is
/// the exact JSON the background built from the browser-reported origin.
fn sign_assertion_inner(
    item_id_hex: &str,
    rp_id: &str,
    origin_url: &str,
    client_data_json: &str,
    user_verification: bool,
    want_prf: bool,
    prf_salt_b64: Option<String>,
) -> WResult<AssertionView> {
    if !rp_id_allowed_inner(origin_url, rp_id) {
        return Err(WasmError::InvalidRequest);
    }
    with_session(|s| {
        let id: [u8; 16] = hex_decode(item_id_hex)?
            .try_into()
            .map_err(|_| WasmError::NoItem)?;
        let item = s
            .items
            .iter()
            .find(|i| *i.id() == id && i.kind() == ItemKind::Passkey)
            .ok_or(WasmError::NoItem)?;
        // The stored rpId must equal the requested one exactly; suffix matching
        // is only for choosing which credentials to offer.
        if item.field("rp_id") != Some(rp_id) {
            return Err(WasmError::InvalidRequest);
        }
        let der = base64url_decode(item.field("private_key_pkcs8").ok_or(WasmError::NoField)?)
            .map_err(WasmError::from)?;
        let key =
            studge_core::webauthn::PasskeyKeyPair::from_pkcs8_der(&der).map_err(WasmError::from)?;
        let sign_count = item
            .field("sign_count")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        let mut assertion = studge_core::webauthn::sign_assertion(
            &key,
            rp_id,
            client_data_json.as_bytes(),
            user_verification,
            sign_count,
        )
        .map_err(WasmError::from)?;
        assertion.user_handle =
            base64url_decode(item.field("user_handle").unwrap_or("")).map_err(WasmError::from)?;
        let prf = if want_prf {
            let secret_b64 = item.field("prf_secret").ok_or(WasmError::NoField)?;
            let secret_bytes = base64url_decode(secret_b64).map_err(WasmError::from)?;
            let secret: [u8; 32] = secret_bytes
                .try_into()
                .map_err(|_| WasmError::InvalidRequest)?;
            let salt: Option<[u8; 32]> = match &prf_salt_b64 {
                Some(b64) => Some(
                    base64url_decode(b64)
                        .map_err(WasmError::from)?
                        .try_into()
                        .map_err(|_| WasmError::InvalidRequest)?,
                ),
                None => None,
            };
            let out = studge_core::webauthn::prf_eval(
                &secret,
                client_data_json.as_bytes(),
                salt.as_ref(),
            );
            Some(base64url_encode(&out))
        } else {
            None
        };
        Ok(AssertionView {
            credential_id: base64url_encode(&id_to_credential_id(item)),
            user_handle: base64url_encode(&assertion.user_handle),
            authenticator_data: base64url_encode(&assertion.authenticator_data),
            signature: base64url_encode(&assertion.signature),
            prf,
        })
    })
}

fn id_to_credential_id(item: &Item) -> Vec<u8> {
    base64url_decode(item.field("credential_id").unwrap_or("")).unwrap_or_default()
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn rp_id_allowed(origin_url: &str, rp_id: &str) -> bool {
    rp_id_allowed_inner(origin_url, rp_id)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn passkeys_for_rp(rp_id: &str) -> Result<JsValue, JsError> {
    to_js(&passkeys_for_rp_inner(rp_id)?)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn create_passkey(
    origin_url: &str,
    rp_id: &str,
    user_handle_b64: &str,
    user_name: &str,
    display_name: &str,
    link_login_id_hex: JsValue,
) -> Result<JsValue, JsError> {
    let link: Option<String> = serde_wasm_bindgen::from_value(link_login_id_hex)
        .map_err(|_| JsError::new("bad link id"))?;
    to_js(&create_passkey_inner(
        origin_url,
        rp_id,
        user_handle_b64,
        user_name,
        display_name,
        link,
    )?)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn sign_assertion(
    item_id_hex: &str,
    rp_id: &str,
    origin_url: &str,
    client_data_json: &str,
    user_verification: bool,
    want_prf: bool,
    prf_salt_b64: JsValue,
) -> Result<JsValue, JsError> {
    let salt: Option<String> =
        serde_wasm_bindgen::from_value(prf_salt_b64).map_err(|_| JsError::new("bad prf salt"))?;
    to_js(&sign_assertion_inner(
        item_id_hex,
        rp_id,
        origin_url,
        client_data_json,
        user_verification,
        want_prf,
        salt,
    )?)
}

// ----- CXF export/import (Phase 9, D-0905) -----
//
// The CXF v1.0 document is HPKE-sealed to the account's identity encryption
// key; the envelope binds suite + record type + account id. Export needs the
// unlocked session (decrypted items); import opens the envelope with the
// session's recipient key and commits one Create op per parsed item.

/// Sealed CXF envelope (base64url) of the whole vault. Requires unlock.
fn export_cxf_inner() -> WResult<String> {
    with_session(|s| {
        let recipient = studge_core::crypto::hpke::HpkeRecipient::from_bytes(*s.hpke_secret);
        let aid: [u8; 16] = hex_decode(&s.account_id_hex)?
            .try_into()
            .map_err(|_| WasmError::Internal)?;
        let now = now_ts()?;
        let envelope = studge_core::export::cxf::export_cxf_envelope(
            &s.items,
            &aid,
            &recipient.public_bytes(),
            &now,
        )
        .map_err(WasmError::from)?;
        Ok(base64url_encode(&envelope))
    })
}

/// Import a sealed CXF envelope (base64url). Requires unlock; the envelope
/// must be sealed to THIS account's identity key.
fn import_cxf_inner(envelope_b64: &str) -> WResult<ImportReportView> {
    with_app(|app| {
        let (session, mut ctx) = open_vault(app)?;
        let aid: [u8; 16] = hex_decode(&session.account_id_hex)?
            .try_into()
            .map_err(|_| WasmError::Internal)?;
        let recipient = studge_core::crypto::hpke::HpkeRecipient::from_bytes(*session.hpke_secret);
        let outcome = studge_core::import::cxf::import_cxf_envelope(&recipient, &aid, envelope_b64)
            .map_err(WasmError::from)?;
        let now = now_ts()?;
        let mut imported = 0usize;
        for parsed in &outcome.items {
            let item_id: [u8; 16] =
                studge_core::crypto::random::array().map_err(WasmError::from)?;
            let item = parsed
                .clone()
                .into_item(ctx.vault_id, item_id, &now)
                .map_err(WasmError::from)?;
            let payload = item.to_payload_bytes().map_err(WasmError::from)?;
            commit_op(app, &mut ctx, &session, OpKind::Create, item_id, &payload)?;
            imported += 1;
        }
        Ok(ImportReportView {
            imported,
            skipped: outcome.report.skipped_count(),
        })
    })
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn export_cxf() -> Result<String, JsError> {
    export_cxf_inner().map_err(JsError::from)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn import_cxf(envelope_b64: &str) -> Result<JsValue, JsError> {
    to_js(&import_cxf_inner(envelope_b64)?)
}

// ----- health report (Phase 10, SPEC §8) -----
//
// The report contains scores, counts, findings, item ids/titles/URLs only —
// never passwords or hashes. The reuse key lives in the session's
// HealthContext (per-unlock random, wiped on lock). Breach (HIBP) is opt-in
// and off by default; with it off, only the offline dictionary check runs and
// `breached_ids` is empty.

/// `breached_ids_json`: JSON array of hex item ids the opt-in HIBP check flagged
/// ("[]" when the check is off). The dataset is embedded when present.
fn health_report_inner(breached_ids_json: &str) -> WResult<studge_core::health::HealthReport> {
    with_session(|s| {
        let now = now_ts()?;
        let ids: Vec<String> =
            serde_json::from_str(breached_ids_json).map_err(|_| WasmError::InvalidRequest)?;
        let mut breached: std::collections::BTreeSet<[u8; 16]> = Default::default();
        for id in &ids {
            let bytes = hex_decode(id).map_err(|_| WasmError::InvalidRequest)?;
            let arr: [u8; 16] = bytes.try_into().map_err(|_| WasmError::InvalidRequest)?;
            breached.insert(arr);
        }
        let sites = embedded_sites_dataset();
        studge_core::health::report(&s.health_ctx, &s.items, &now, sites.as_ref(), &breached)
            .map_err(WasmError::from)
    })
}

/// The signed site-capability dataset embedded at build time, verified with
/// the project public key. None (with findings skipped) until the real dataset
/// ships; a tampered embedded blob is a hard error, never silently ignored.
fn embedded_sites_dataset() -> Option<studge_core::health::sites::SiteDataset> {
    #[cfg(target_arch = "wasm32")]
    {
        let bytes = include_bytes!("../../core/data/sites-v1.json");
        match studge_core::health::sites::verify_dataset(
            bytes,
            &studge_core::health::sites::SITES_SIGNING_PUBLIC_KEY,
        ) {
            Ok(ds) => Some(ds),
            Err(_) => None, // dev builds before the real key/dataset ships
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../core/data/sites-v1.json");
        match std::fs::read(path) {
            Ok(bytes) => studge_core::health::sites::verify_dataset(
                &bytes,
                &studge_core::health::sites::SITES_SIGNING_PUBLIC_KEY,
            )
            .ok(),
            Err(_) => None,
        }
    }
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn health_report(breached_ids_json: &str) -> Result<JsValue, JsError> {
    to_js(&health_report_inner(breached_ids_json)?)
}

/// Strictly parse a raw HIBP range body in core (128 KiB cap, 35-char
/// uppercase hex `SUFFIX:COUNT` lines, padding dropped) and return the
/// suffixes as JSON for [`hibp_match`]. The extension fetches the body; all
/// parsing/validation stays in Rust.
fn hibp_parse_range_inner(body: &str) -> WResult<String> {
    let suffixes = studge_core::health::breach::parse_range_response(body.as_bytes())
        .map_err(|_| WasmError::InvalidRequest)?;
    serde_json::to_string(&suffixes).map_err(|_| WasmError::Internal)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn hibp_parse_range(body: &str) -> Result<String, JsError> {
    hibp_parse_range_inner(body).map_err(JsError::from)
}

/// Pure helper for the extension's HIBP flow: the 5-hex-char prefix for a
/// password. Only these 5 chars ever leave the device (D-1001 / R-1001).
fn hibp_prefix_inner(value: &str) -> String {
    studge_core::health::breach::prefix5(value)
}

/// Match a password against an already-fetched suffix list (the extension did
/// the fetch). Constant-time compare; the full digest stays in core.
fn hibp_match_inner(suffixes: &str, value: &str) -> WResult<bool> {
    // suffixes: JSON array of ["SUFFIX", count]
    let parsed: Vec<(String, u64)> =
        serde_json::from_str(suffixes).map_err(|_| WasmError::InvalidRequest)?;
    Ok(studge_core::health::breach::password_in_range(
        &parsed, value,
    ))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn hibp_prefix(value: &str) -> String {
    hibp_prefix_inner(value)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn hibp_match(suffixes_json: &str, value: &str) -> Result<bool, JsError> {
    hibp_match_inner(suffixes_json, value).map_err(JsError::from)
}

// ----- encrypted HIBP cache (SPEC §8.3, D-1001) -----
//
// One AEAD envelope (record type `hibp-cache`, vault-scoped) in the local
// store's meta. Only 5-hex prefixes and public suffix lists are inside; the
// password and full SHA-1 never touch the cache. Entries expire after 7
// days; `hibp_cache_clear` wipes the blob (called when the user disables the
// setting).

fn hibp_cache_ctx(app: &mut App) -> WResult<([u8; 16], VaultKey)> {
    let session = app.session.as_ref().ok_or(WasmError::Locked)?;
    let account_key = session.account_key();
    let vault_id = session.vault_id;
    // K2: the cache is written with the ring's write key; no DAG is needed.
    let dag = Dag::new(vault_id);
    let ring =
        studge_core::oplog::load_vault_keyring(&mut app.store, &account_key, &vault_id, &dag)
            .map_err(WasmError::from)?;
    let vk = VaultKey::from_bytes(*ring.write_key().map_err(WasmError::from)?.as_bytes());
    Ok((vault_id, vk))
}

/// Store cache entries: JSON array of {prefix, suffixes: [["SUFFIX", n]..],
/// fetched_at_unix}. Replaces the whole cache.
fn hibp_cache_put_inner(entries_json: &str) -> WResult<()> {
    use studge_core::health::cache::{seal_cache, CacheEntry, HIBP_CACHE_META_KEY};
    with_app(|app| {
        let (vid, vk) = hibp_cache_ctx(app)?;
        let entries: Vec<CacheEntry> =
            serde_json::from_str(entries_json).map_err(|_| WasmError::InvalidRequest)?;
        let env = seal_cache(&vk, &vid, &entries).map_err(WasmError::from)?;
        let bytes = env.to_cbor().map_err(WasmError::from)?;
        app.store
            .put_meta(HIBP_CACHE_META_KEY, &bytes)
            .map_err(WasmError::from)
    })
}

/// Load live (non-expired) cache entries as the same JSON shape.
/// Expired entries are pruned and the pruned cache is re-sealed.
fn hibp_cache_get_inner(now_unix: u64) -> WResult<String> {
    use studge_core::health::cache::{open_cache, seal_cache, HIBP_CACHE_META_KEY};
    with_app(|app| {
        let (vid, vk) = hibp_cache_ctx(app)?;
        let Some(bytes) = app
            .store
            .get_meta(HIBP_CACHE_META_KEY)
            .map_err(WasmError::from)?
        else {
            return Ok("[]".to_string());
        };
        let env =
            studge_core::crypto::aead::Envelope::from_cbor(&bytes).map_err(WasmError::from)?;
        let (fresh, pruned) = open_cache(&vk, &vid, &env, now_unix).map_err(WasmError::from)?;
        if pruned {
            let env2 = seal_cache(&vk, &vid, &fresh).map_err(WasmError::from)?;
            let bytes2 = env2.to_cbor().map_err(WasmError::from)?;
            app.store
                .put_meta(HIBP_CACHE_META_KEY, &bytes2)
                .map_err(WasmError::from)?;
        }
        serde_json::to_string(&fresh).map_err(|_| WasmError::Internal)
    })
}

/// Wipe the cache entirely (HIBP disabled).
fn hibp_cache_clear_inner() -> WResult<()> {
    use studge_core::health::cache::HIBP_CACHE_META_KEY;
    with_app(|app| {
        let _ = hibp_cache_ctx(app)?; // must be unlocked
        app.store
            .delete_meta(HIBP_CACHE_META_KEY)
            .map_err(WasmError::from)
    })
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn hibp_cache_put(entries_json: &str) -> Result<(), JsError> {
    hibp_cache_put_inner(entries_json).map_err(JsError::from)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn hibp_cache_get(now_unix: u64) -> Result<String, JsError> {
    hibp_cache_get_inner(now_unix).map_err(JsError::from)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn hibp_cache_clear() -> Result<(), JsError> {
    hibp_cache_clear_inner().map_err(JsError::from)
}

// ----- Phase 11: sharing + key transparency (SPEC §9) -----

use studge_core::crypto::hpke::XwingRecipient;
use studge_core::kt::{KtEntry, Sth, KT_LOG_PUBLIC_KEY};
use studge_core::share::capability::Role;
use studge_core::share::invite::{Acceptance, Invite, InviteCode};
use studge_core::share::safety::{safety_code, IdentityPair};

/// Owned copy of the session secrets the Phase 11 helpers need, so they can
/// drop the session borrow before taking the app borrow (thread-local
/// RefCell: never borrow twice).
struct SessionSecrets {
    account_id_hex: String,
    account_key_bytes: [u8; 32],
    kem_seed: [u8; 64],
    hpke_secret: [u8; 32],
}

fn session_snapshot() -> WResult<SessionSecrets> {
    with_session(|s| {
        Ok(SessionSecrets {
            account_id_hex: s.account_id_hex.clone(),
            account_key_bytes: *s.account_key_bytes,
            kem_seed: *s.kem_seed,
            hpke_secret: *s.hpke_secret,
        })
    })
}

fn account_id_of(snap: &SessionSecrets) -> WResult<[u8; 16]> {
    hex_decode(&snap.account_id_hex)?
        .try_into()
        .map_err(|_| WasmError::Internal)
}

/// The session account's published identity keys (SPEC §9.3).
fn identity_pair_with_app(app: &mut App, snap: &SessionSecrets) -> WResult<IdentityPair> {
    let account_id = account_id_of(snap)?;
    let cfg = get_config(app)?.ok_or(WasmError::NoAccount)?;
    let ed_bytes = hex_decode(&cfg.identity_public)?;
    let ed25519: [u8; 32] = ed_bytes.try_into().map_err(|_| WasmError::Internal)?;
    let x25519 = studge_core::account::identity_encryption_public_from_secret(&snap.hpke_secret);
    let mlkem768 =
        studge_core::account::kem_public_from_seed(&snap.kem_seed).map_err(WasmError::from)?;
    let xwing_seed = studge_core::crypto::keys::derive_xwing_seed(&snap.kem_seed, &account_id)
        .map_err(WasmError::from)?;
    let xwing = XwingRecipient::from_seed(*xwing_seed)
        .public_bytes()
        .map_err(WasmError::from)?;
    Ok(IdentityPair {
        account_id,
        ed25519,
        x25519,
        mlkem768,
        xwing,
    })
}

fn identity_signing_with_app(app: &mut App, snap: &SessionSecrets) -> WResult<SigningKeyPair> {
    let aid = account_id_of(snap)?;
    let bundle = app
        .store
        .get_bundle(&aid)
        .map_err(WasmError::from)?
        .ok_or(WasmError::NoAccount)?;
    studge_core::account::identity_signing_from_bundle(
        &AccountKey::from_bytes(snap.account_key_bytes),
        &bundle,
    )
    .map_err(WasmError::from)
}

/// The account's own KT entry (epoch 1), signed by the identity key.
/// Returns (hex(CBOR entry), hex(sig)) for `POST /v1/keys` (SPEC §9.3).
fn share_kt_entry_publish_inner() -> WResult<(String, String)> {
    let snap = session_snapshot()?;
    with_app(|app| {
        let identity = identity_signing_with_app(app, &snap)?;
        let pair = identity_pair_with_app(app, &snap)?;
        let entry = KtEntry {
            account_id: pair.account_id,
            ed25519: pair.ed25519,
            x25519: pair.x25519,
            mlkem768: pair.mlkem768,
            xwing: pair.xwing,
            epoch: 1,
        };
        let entry_bytes = entry.to_cbor().map_err(WasmError::from)?;
        let sig = entry.sign(&identity).map_err(WasmError::from)?;
        Ok((hex(&entry_bytes), hex(&sig)))
    })
}

/// Safety code against another account's KT entry (hex CBOR) (SPEC §9.4).
fn share_safety_code_inner(other_entry_hex: &str) -> WResult<String> {
    let snap = session_snapshot()?;
    let other_bytes = hex_decode(other_entry_hex)?;
    let other = KtEntry::from_cbor(&other_bytes).map_err(WasmError::from)?;
    let other_pair = IdentityPair {
        account_id: other.account_id,
        ed25519: other.ed25519,
        x25519: other.x25519,
        mlkem768: other.mlkem768,
        xwing: other.xwing,
    };
    with_app(|app| {
        let mine = identity_pair_with_app(app, &snap)?;
        safety_code(&mine, &other_pair).map_err(WasmError::from)
    })
}

/// Create an invite: returns {link, code} (SPEC §9.6). The code is shown to
/// the user and sent by a different channel; it never reaches the relay.
fn share_invite_create_inner(vault_id_hex: &str, role: &str) -> WResult<serde_json::Value> {
    let snap = session_snapshot()?;
    let vault_id: [u8; 16] = hex_decode(vault_id_hex)?
        .try_into()
        .map_err(|_| WasmError::Internal)?;
    let role = Role::parse(role).map_err(WasmError::from)?;
    let now = now_ts()?;
    with_app(|app| {
        let identity = identity_signing_with_app(app, &snap)?;
        let (invite, sig) =
            Invite::create(&identity, account_id_of(&snap)?, vault_id, role, 1, &now)
                .map_err(WasmError::from)?;
        let link = invite.to_link(&sig).map_err(WasmError::from)?;
        let code = InviteCode::generate().map_err(WasmError::from)?;
        Ok(serde_json::json!({ "link": link, "code": code.to_display() }))
    })
}

/// Invitee side: build the acceptance for a link + code (SPEC §9.6). Returns
/// hex(CBOR acceptance) — the only thing sent to the relay.
fn share_acceptance_inner(link: &str, code_display: &str) -> WResult<String> {
    let snap = session_snapshot()?;
    let (invite, _sig) = Invite::from_link(link).map_err(WasmError::from)?;
    let code = InviteCode::from_display(code_display).map_err(WasmError::from)?;
    let aid = account_id_of(&snap)?;
    let fp = with_app(|app| {
        Ok(KtEntry::key_fingerprint(
            &identity_pair_with_app(app, &snap)?.ed25519,
        ))
    })?;
    let acc = Acceptance::create(&invite.invite_id, &code, aid, fp).map_err(WasmError::from)?;
    Ok(hex(&acc.to_cbor().map_err(WasmError::from)?))
}

/// Owner side: verify an acceptance MAC (constant time) (SPEC §9.6).
fn share_verify_acceptance_inner(
    link: &str,
    code_display: &str,
    acceptance_hex: &str,
) -> WResult<serde_json::Value> {
    let (invite, _sig) = Invite::from_link(link).map_err(WasmError::from)?;
    let code = InviteCode::from_display(code_display).map_err(WasmError::from)?;
    let acc_bytes = hex_decode(acceptance_hex)?;
    let acc = Acceptance::from_cbor(&acc_bytes).map_err(WasmError::from)?;
    studge_core::share::invite::verify_acceptance(&acc, &code).map_err(WasmError::from)?;
    Ok(serde_json::json!({
        "ok": true,
        "invitee_account_id": hex(&acc.invitee_account_id),
        "invitee_key_fingerprint": hex(&acc.invitee_key_fingerprint),
        "invite_id": hex(&invite.invite_id),
    }))
}

fn decode_proof(proof_hex: &[String]) -> WResult<Vec<[u8; 32]>> {
    proof_hex
        .iter()
        .map(|h| {
            let bytes = hex_decode(h)?;
            let arr: [u8; 32] = bytes.try_into().map_err(|_| WasmError::InvalidRequest)?;
            Ok::<_, WasmError>(arr)
        })
        .collect()
}

/// Client-side KT check: verify an entry's inclusion in a signed STH
/// (SPEC §9.3). Fails closed on any malformed input.
fn kt_verify_inclusion_inner(
    entry_hex: &str,
    index: u64,
    tree_size: u64,
    proof_hex: &[String],
    sth_hex: &str,
    sth_sig_hex: &str,
) -> WResult<bool> {
    let entry = hex_decode(entry_hex)?;
    let proof = decode_proof(proof_hex)?;
    let sth = Sth::from_cbor(&hex_decode(sth_hex)?).map_err(WasmError::from)?;
    let sig_bytes = hex_decode(sth_sig_hex)?;
    let mut sig = [0u8; 64];
    if sig_bytes.len() != 64 {
        return Ok(false);
    }
    sig.copy_from_slice(&sig_bytes);
    if sth.verify_signature(&KT_LOG_PUBLIC_KEY, &sig).is_err() {
        return Ok(false);
    }
    if sth.tree_size != tree_size {
        return Ok(false);
    }
    Ok(studge_core::kt::verify_inclusion(
        &entry,
        index,
        tree_size,
        &proof,
        &sth.root_hash,
    ))
}

/// Client-side KT check: verify a consistency proof between two STHs
/// (SPEC §9.3). Fails closed on any malformed input.
fn kt_verify_consistency_inner(
    from: u64,
    to: u64,
    proof_hex: &[String],
    sth_from_hex: &str,
    sth_to_hex: &str,
) -> WResult<bool> {
    let proof = decode_proof(proof_hex)?;
    let parse_sth =
        |h: &str| -> WResult<Sth> { Sth::from_cbor(&hex_decode(h)?).map_err(WasmError::from) };
    let a = parse_sth(sth_from_hex)?;
    let b = parse_sth(sth_to_hex)?;
    if a.tree_size != from || b.tree_size != to {
        return Ok(false);
    }
    Ok(studge_core::kt::verify_consistency(
        from,
        to,
        &proof,
        &a.root_hash,
        &b.root_hash,
    ))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn share_kt_entry_publish() -> Result<String, JsError> {
    let (entry, sig) = share_kt_entry_publish_inner().map_err(JsError::from)?;
    Ok(format!("{entry}:{sig}"))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn share_safety_code(other_entry_hex: &str) -> Result<String, JsError> {
    share_safety_code_inner(other_entry_hex).map_err(JsError::from)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn share_invite_create(vault_id_hex: &str, role: &str) -> Result<JsValue, JsError> {
    to_js(&share_invite_create_inner(vault_id_hex, role)?)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn share_acceptance(link: &str, code: &str) -> Result<String, JsError> {
    share_acceptance_inner(link, code).map_err(JsError::from)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn share_verify_acceptance(
    link: &str,
    code: &str,
    acceptance_hex: &str,
) -> Result<JsValue, JsError> {
    to_js(&share_verify_acceptance_inner(link, code, acceptance_hex)?)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn kt_verify_inclusion(
    entry_hex: &str,
    index: u64,
    tree_size: u64,
    proof_hex: Vec<String>,
    sth_hex: &str,
    sth_sig_hex: &str,
) -> Result<bool, JsError> {
    kt_verify_inclusion_inner(
        entry_hex,
        index,
        tree_size,
        &proof_hex,
        sth_hex,
        sth_sig_hex,
    )
    .map_err(JsError::from)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn kt_verify_consistency(
    from: u64,
    to: u64,
    proof_hex: Vec<String>,
    sth_from_hex: &str,
    sth_to_hex: &str,
) -> Result<bool, JsError> {
    kt_verify_consistency_inner(from, to, &proof_hex, sth_from_hex, sth_to_hex)
        .map_err(JsError::from)
}

// ----- Phase 12: recovery + emergency access (SPEC §10) -----

use studge_core::emergency::EmergencyGrant;
use studge_core::recovery::approval::{
    finish_recovery, Approval, Cancellation, RecoveryCompletion,
};
use studge_core::recovery::flow::{lockout_guard, open_own_share, setup_guardians, LockoutState};
use studge_core::recovery::policy::{GuardianRef, RecoveryPolicy};
use studge_core::recovery::request::{confirmation_code, RecoveryRequest, RequestKeyPair};

const RECOVERY_SETUP_META: &str = "recovery-setup";
const RECOVERY_KIT_CONFIRMED_META: &str = "recovery-kit-confirmed";
const EMERGENCY_GRANTS_META: &str = "emergency-grants";

fn parse_kt_entries(entries_json: &str) -> WResult<Vec<KtEntry>> {
    let hexes: Vec<String> =
        serde_json::from_str(entries_json).map_err(|_| WasmError::InvalidRequest)?;
    hexes
        .iter()
        .map(|h| KtEntry::from_cbor(&hex_decode(h)?).map_err(WasmError::from))
        .collect()
}

fn read_setup_meta(app: &App) -> WResult<Option<serde_json::Value>> {
    let Some(bytes) = app
        .store
        .get_meta(RECOVERY_SETUP_META)
        .map_err(WasmError::from)?
    else {
        return Ok(None);
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| WasmError::Internal)
}

/// Owner: arm/re-arm the guardian set (SPEC §10.6). Returns the blobs to
/// upload (policy, policy_sig, envelope, one share per guardian).
fn recovery_guardians_setup_inner(
    entries_json: &str,
    window_hours: u64,
) -> WResult<serde_json::Value> {
    let entries = parse_kt_entries(entries_json)?;
    if entries.len() != 3 {
        return Err(WasmError::InvalidRequest);
    }
    let kt_entries: [KtEntry; 3] = [entries[0].clone(), entries[1].clone(), entries[2].clone()];
    let snap = session_snapshot()?;
    with_app(|app| {
        let identity = identity_signing_with_app(app, &snap)?;
        let account_id = hex_decode(&snap.account_id_hex)?;
        let mut aid = [0u8; 16];
        aid.copy_from_slice(&account_id);
        let current_epoch = read_setup_meta(app)?
            .and_then(|v| v["recovery_epoch"].as_u64())
            .unwrap_or(0);
        let window_seconds = window_hours
            .checked_mul(3600)
            .ok_or(WasmError::InvalidRequest)?;
        let now = Timestamp::now().map_err(WasmError::from)?;
        let setup = setup_guardians(
            &identity,
            aid,
            &snap.account_key_bytes,
            &kt_entries,
            current_epoch,
            window_seconds,
            &now,
        )
        .map_err(WasmError::from)?;
        let meta = serde_json::json!({
            "recovery_epoch": setup.policy.recovery_epoch,
            "window_seconds": setup.policy.window_seconds,
            "guardians": setup.policy.guardians.iter().map(|g| hex(&g.account_id)).collect::<Vec<_>>(),
        });
        app.store
            .put_meta(RECOVERY_SETUP_META, meta.to_string().as_bytes())
            .map_err(WasmError::from)?;
        let shares = setup
            .sealed_shares
            .iter()
            .map(|s| s.to_cbor().map(|b| hex(&b)).map_err(WasmError::from))
            .collect::<WResult<Vec<_>>>()?;
        Ok(serde_json::json!({
            "policy": hex(&setup.policy.to_cbor().map_err(WasmError::from)?),
            "policy_sig": hex(&setup.policy_sig),
            "envelope": hex(&setup.k_rec_envelope.to_cbor().map_err(WasmError::from)?),
            "shares": shares,
            "epoch": setup.policy.recovery_epoch,
        }))
    })
}

/// New device: create a recovery request (SPEC §10.7). The confirmation code
/// is returned for the user to read to guardians; it never goes to the relay.
fn recovery_request_create_inner(
    account_hex: &str,
    device_name: &str,
    epoch: u64,
) -> WResult<serde_json::Value> {
    let account_id_bytes = hex_decode(account_hex)?;
    let mut account_id = [0u8; 16];
    if account_id_bytes.len() != 16 {
        return Err(WasmError::InvalidRequest);
    }
    account_id.copy_from_slice(&account_id_bytes);
    let key = RequestKeyPair::generate().map_err(WasmError::from)?;
    let now = Timestamp::now().map_err(WasmError::from)?;
    let req = RecoveryRequest::create(account_id, &key, device_name, epoch, &now)
        .map_err(WasmError::from)?;
    let code = confirmation_code(&req).map_err(WasmError::from)?;
    Ok(serde_json::json!({
        "request": hex(&req.to_cbor().map_err(WasmError::from)?),
        "request_id": hex(&req.request_id),
        "request_seed": hex(&key.recipient().to_seed()),
        "confirmation_code": code,
    }))
}

fn recovery_confirmation_code_inner(request_hex: &str) -> WResult<String> {
    let req = RecoveryRequest::from_cbor(&hex_decode(request_hex)?).map_err(WasmError::from)?;
    confirmation_code(&req).map_err(WasmError::from)
}

/// Guardian: approve a request. The code gate runs first (R-1201); a wrong
/// code returns an error and no approval exists.
fn recovery_approve_inner(
    request_hex: &str,
    code: &str,
    share_hex: &str,
    share_index: u8,
) -> WResult<String> {
    let request_bytes = hex_decode(request_hex)?;
    let request = RecoveryRequest::from_cbor(&request_bytes).map_err(WasmError::from)?;
    let sealed = studge_core::crypto::hpke::HybridSealedKey::from_cbor(&hex_decode(share_hex)?)
        .map_err(WasmError::from)?;
    let snap = session_snapshot()?;
    with_app(|app| {
        let identity = identity_signing_with_app(app, &snap)?;
        let account_id_bytes = hex_decode(&snap.account_id_hex)?;
        let mut account_id = [0u8; 16];
        account_id.copy_from_slice(&account_id_bytes);
        let guardian_ref = GuardianRef {
            account_id,
            key_fingerprint: KtEntry::key_fingerprint(&identity.public_bytes()),
        };
        let xwing_seed = studge_core::crypto::keys::derive_xwing_seed(&snap.kem_seed, &account_id)
            .map_err(WasmError::from)?;
        let share = open_own_share(
            &XwingRecipient::from_seed(*xwing_seed),
            &request.account_id,
            &guardian_ref,
            share_index,
            request.recovery_epoch,
            &sealed,
        )
        .map_err(WasmError::from)?;
        let approval = Approval::build(
            &identity,
            account_id,
            guardian_ref.key_fingerprint,
            &share,
            share_index,
            &request,
            code,
        )
        .map_err(WasmError::from)?;
        Ok(hex(&approval.to_cbor().map_err(WasmError::from)?))
    })
}

/// Owner: cancel a pending request.
fn recovery_cancel_inner(request_hex: &str) -> WResult<String> {
    let request_id_bytes = hex_decode(request_hex)?;
    let mut request_id = [0u8; 16];
    if request_id_bytes.len() != 16 {
        return Err(WasmError::InvalidRequest);
    }
    request_id.copy_from_slice(&request_id_bytes);
    let snap = session_snapshot()?;
    with_app(|app| {
        let identity = identity_signing_with_app(app, &snap)?;
        let mut account_id = [0u8; 16];
        account_id.copy_from_slice(&hex_decode(&snap.account_id_hex)?);
        let now = Timestamp::now().map_err(WasmError::from)?;
        let c = Cancellation::create(&identity, account_id, request_id, &now)
            .map_err(WasmError::from)?;
        Ok(hex(&c.to_cbor().map_err(WasmError::from)?))
    })
}

/// Finishing device: combine two approvals, unwrap the AK, and produce the
/// signed recovery proof for OPAQUE re-registration plus a new Secret Key
/// (D-1204). No session needed.
#[allow(clippy::too_many_arguments)]
fn recovery_finish_inner(
    request_hex: &str,
    envelope_hex: &str,
    bundle_hex: &str,
    approvals_json: &str,
    request_seed_hex: &str,
    policy_hex: &str,
    kt_entries_json: &str,
) -> WResult<serde_json::Value> {
    let request = RecoveryRequest::from_cbor(&hex_decode(request_hex)?).map_err(WasmError::from)?;
    let seed_bytes = hex_decode(request_seed_hex)?;
    let mut seed = [0u8; 32];
    if seed_bytes.len() != 32 {
        return Err(WasmError::InvalidRequest);
    }
    seed.copy_from_slice(&seed_bytes);
    let request_key = RequestKeyPair::from_seed(seed).map_err(WasmError::from)?;
    let envelope = studge_core::crypto::aead::Envelope::from_cbor(&hex_decode(envelope_hex)?)
        .map_err(WasmError::from)?;
    let bundle = studge_core::account::AccountBundle::from_cbor(&hex_decode(bundle_hex)?)
        .map_err(WasmError::from)?;
    let policy = RecoveryPolicy::from_cbor(&hex_decode(policy_hex)?).map_err(WasmError::from)?;
    let guardians = parse_kt_entries(kt_entries_json)?;
    let approval_hexes: Vec<String> =
        serde_json::from_str(approvals_json).map_err(|_| WasmError::InvalidRequest)?;
    let mut approvals = Vec::with_capacity(approval_hexes.len());
    for a in &approval_hexes {
        let (approval, _sig) = Approval::from_cbor(&hex_decode(a)?).map_err(WasmError::from)?;
        approvals.push(approval);
    }
    let ak = finish_recovery(
        &request,
        &request_key,
        &policy,
        &envelope,
        &approvals,
        &guardians,
    )
    .map_err(WasmError::from)?;
    let account_key = AccountKey::from_bytes(*ak);
    let identity = studge_core::account::identity_signing_from_bundle(&account_key, &bundle)
        .map_err(WasmError::from)?;
    let now = Timestamp::now().map_err(WasmError::from)?;
    let completion =
        RecoveryCompletion::create(&identity, request.account_id, request.request_id, &now)
            .map_err(WasmError::from)?;
    let new_sk = SecretKey::generate().map_err(WasmError::from)?;
    Ok(serde_json::json!({
        "recovery_proof": hex(&completion.to_cbor().map_err(WasmError::from)?),
        "new_secret_key": new_sk.encode(),
    }))
}

/// Mark that the user confirmed saving the recovery kit (feeds the lockout
/// guard, SPEC §10.10).
fn recovery_kit_confirm_inner() -> WResult<()> {
    with_app(|app| {
        app.store
            .put_meta(RECOVERY_KIT_CONFIRMED_META, b"1")
            .map_err(WasmError::from)
    })
}

/// Lockout guard + armed state (SPEC §10.10, D-1208).
fn recovery_status_inner() -> WResult<serde_json::Value> {
    with_app(|app| {
        let setup = read_setup_meta(app)?;
        let armed = setup.is_some();
        let epoch = setup
            .as_ref()
            .and_then(|v| v["recovery_epoch"].as_u64())
            .unwrap_or(0);
        let grants_bytes = app
            .store
            .get_meta(EMERGENCY_GRANTS_META)
            .map_err(WasmError::from)?;
        let grants: usize = grants_bytes
            .map(|b| {
                serde_json::from_slice::<Vec<serde_json::Value>>(&b)
                    .map(|v| v.len())
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        let confirmed = app
            .store
            .get_meta(RECOVERY_KIT_CONFIRMED_META)
            .map_err(WasmError::from)?
            .is_some();
        let guard = lockout_guard(&LockoutState {
            has_keystore_device: true, // JS side keeps the Secret Key in chrome.storage.local
            has_confirmed_kit: confirmed,
            guardian_set_armed: armed,
            emergency_grants: grants,
        });
        Ok(serde_json::json!({
            "guardian_set_armed": armed,
            "recovery_epoch": epoch,
            "emergency_grants": grants,
            "lockout_ways": guard.ways,
            "lockout_warn": guard.warn,
        }))
    })
}

/// Owner: pre-wrap a vault key for a contact (SPEC §10.4, D-1205).
fn emergency_grant_inner(
    contact_entry_hex: &str,
    vault_id_hex: &str,
    wait_days: u64,
) -> WResult<serde_json::Value> {
    let contact = KtEntry::from_cbor(&hex_decode(contact_entry_hex)?).map_err(WasmError::from)?;
    let vault_bytes = hex_decode(vault_id_hex)?;
    let mut vault_id = [0u8; 16];
    if vault_bytes.len() != 16 {
        return Err(WasmError::InvalidRequest);
    }
    vault_id.copy_from_slice(&vault_bytes);
    let snap = session_snapshot()?;
    with_app(|app| {
        let identity = identity_signing_with_app(app, &snap)?;
        let mut account_id = [0u8; 16];
        account_id.copy_from_slice(&hex_decode(&snap.account_id_hex)?);
        let session = app.session.as_ref().ok_or(WasmError::Locked)?;
        // K2: the grant carries the ring's write key; no DAG is needed.
        let dag = Dag::new(session.vault_id);
        let ring = studge_core::oplog::load_vault_keyring(
            &mut app.store,
            &session.account_key(),
            &session.vault_id,
            &dag,
        )
        .map_err(WasmError::from)?;
        let vk = VaultKey::from_bytes(*ring.write_key().map_err(WasmError::from)?.as_bytes());
        let wait_seconds = wait_days
            .checked_mul(24 * 3600)
            .ok_or(WasmError::InvalidRequest)?;
        let now = Timestamp::now().map_err(WasmError::from)?;
        let grant = EmergencyGrant::create(
            &identity,
            account_id,
            &contact,
            vault_id,
            1,
            vk.as_bytes(),
            wait_seconds,
            &now,
        )
        .map_err(WasmError::from)?;
        let full = grant.to_cbor().map_err(WasmError::from)?;
        let mut grants: Vec<serde_json::Value> = app
            .store
            .get_meta(EMERGENCY_GRANTS_META)
            .map_err(WasmError::from)?
            .map(|b| serde_json::from_slice(&b).unwrap_or_default())
            .unwrap_or_default();
        grants.push(serde_json::json!({
            "grant_id": hex(&grant.grant_id),
            "contact_id": hex(&grant.contact_id),
            "vault_id": hex(&grant.vault_id),
            "key_epoch": grant.key_epoch,
            "wait_seconds": grant.wait_seconds,
            "revoked": false,
        }));
        app.store
            .put_meta(
                EMERGENCY_GRANTS_META,
                serde_json::to_string(&grants)
                    .map_err(|_| WasmError::Internal)?
                    .as_bytes(),
            )
            .map_err(WasmError::from)?;
        Ok(serde_json::json!({
            "grant": hex(&full),
            "grant_id": hex(&grant.grant_id),
        }))
    })
}

fn emergency_list_inner() -> WResult<String> {
    with_app(|app| {
        let bytes = app
            .store
            .get_meta(EMERGENCY_GRANTS_META)
            .map_err(WasmError::from)?;
        Ok(bytes
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_else(|| "[]".to_string()))
    })
}

fn emergency_revoke_inner(grant_hex: &str) -> WResult<()> {
    with_app(|app| {
        let mut grants: Vec<serde_json::Value> = app
            .store
            .get_meta(EMERGENCY_GRANTS_META)
            .map_err(WasmError::from)?
            .map(|b| serde_json::from_slice(&b).unwrap_or_default())
            .unwrap_or_default();
        let Some(g) = grants
            .iter_mut()
            .find(|g| g["grant_id"].as_str() == Some(grant_hex))
        else {
            return Err(WasmError::InvalidRequest);
        };
        g["revoked"] = serde_json::json!(true);
        app.store
            .put_meta(
                EMERGENCY_GRANTS_META,
                serde_json::to_string(&grants)
                    .map_err(|_| WasmError::Internal)?
                    .as_bytes(),
            )
            .map_err(WasmError::from)
    })
}

/// Contact side: open the time-locked request (relay releases after the
/// waiting period unless rejected — R-1206).
fn emergency_request_inner(grant_hex: &str) -> WResult<serde_json::Value> {
    let grant_id = hex_decode(grant_hex)?;
    if grant_id.len() != 16 {
        return Err(WasmError::InvalidRequest);
    }
    Ok(serde_json::json!({
        "relay_call": format!("POST /v1/emergency/requests {{\"grant_id\": \"{grant_hex}\"}}"),
    }))
}

/// Owner side: reject a pending emergency request.
fn emergency_reject_inner(request_hex: &str) -> WResult<serde_json::Value> {
    let request_id = hex_decode(request_hex)?;
    if request_id.len() != 16 {
        return Err(WasmError::InvalidRequest);
    }
    Ok(serde_json::json!({
        "relay_call": format!("POST /v1/emergency/requests/{request_hex}/reject"),
    }))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn recovery_guardians_setup(entries_json: &str, window_hours: u64) -> Result<JsValue, JsError> {
    to_js(&recovery_guardians_setup_inner(entries_json, window_hours)?)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn recovery_request_create(
    account_hex: &str,
    device_name: &str,
    epoch: u64,
) -> Result<JsValue, JsError> {
    to_js(&recovery_request_create_inner(
        account_hex,
        device_name,
        epoch,
    )?)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn recovery_confirmation_code(request_hex: &str) -> Result<String, JsError> {
    recovery_confirmation_code_inner(request_hex).map_err(JsError::from)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn recovery_approve(
    request_hex: &str,
    code: &str,
    share_hex: &str,
    share_index: u8,
) -> Result<String, JsError> {
    recovery_approve_inner(request_hex, code, share_hex, share_index).map_err(JsError::from)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn recovery_cancel(request_hex: &str) -> Result<String, JsError> {
    recovery_cancel_inner(request_hex).map_err(JsError::from)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn recovery_finish(
    request_hex: &str,
    envelope_hex: &str,
    bundle_hex: &str,
    approvals_json: &str,
    request_seed_hex: &str,
    policy_hex: &str,
    kt_entries_json: &str,
) -> Result<JsValue, JsError> {
    to_js(&recovery_finish_inner(
        request_hex,
        envelope_hex,
        bundle_hex,
        approvals_json,
        request_seed_hex,
        policy_hex,
        kt_entries_json,
    )?)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn recovery_kit_confirm() -> Result<(), JsError> {
    recovery_kit_confirm_inner().map_err(JsError::from)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn recovery_status() -> Result<JsValue, JsError> {
    to_js(&recovery_status_inner()?)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn emergency_grant(
    contact_entry_hex: &str,
    vault_id_hex: &str,
    wait_days: u64,
) -> Result<JsValue, JsError> {
    to_js(&emergency_grant_inner(
        contact_entry_hex,
        vault_id_hex,
        wait_days,
    )?)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn emergency_list() -> Result<String, JsError> {
    emergency_list_inner().map_err(JsError::from)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn emergency_revoke(grant_hex: &str) -> Result<(), JsError> {
    emergency_revoke_inner(grant_hex).map_err(JsError::from)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn emergency_request(grant_hex: &str) -> Result<JsValue, JsError> {
    to_js(&emergency_request_inner(grant_hex)?)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn emergency_reject(request_hex: &str) -> Result<JsValue, JsError> {
    to_js(&emergency_reject_inner(request_hex)?)
}

// ----- tests (native target; the wasm wrappers are exercised by the
// extension's Playwright E2E) -----

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::*;

    fn demo_value() -> String {
        ["pw"; 6].join("-")
    }

    fn login_input(title: &str, password: &str) -> ItemInput {
        ItemInput {
            kind: "login".to_string(),
            fields: vec![
                ("title".to_string(), title.to_string()),
                ("username".to_string(), "demo.user".to_string()),
                ("password".to_string(), password.to_string()),
            ],
            urls: vec!["https://bank.example/login".to_string()],
            tags: vec![],
            favourite: false,
        }
    }

    #[test]
    fn init_unlock_crud_lock_roundtrip() {
        let init = init_inner(&demo_value()).expect("init");
        assert!(has_account_inner());
        let status = unlock_inner(&demo_value(), &init.secret_key).expect("unlock");
        assert!(status.unlocked);
        set_device_seed_inner(&init.device_seed).expect("seed");
        assert!(unlock_inner(&demo_value(), &init.secret_key).is_err()); // already unlocked

        let added = add_item_inner(&login_input("Demo Bank", &demo_value())).expect("add");
        assert_eq!(added.title, "Demo Bank");

        let m = matches_for_url_inner("https://bank.example/login").expect("matches");
        assert_eq!(m.items.len(), 1);
        assert_eq!(m.host, "bank.example");
        // Phishing: a suffix-confusion host must not match.
        let evil = matches_for_url_inner("https://bank.example.evil.io/").expect("matches");
        assert!(evil.items.is_empty());
        // Scheme downgrade must not match.
        let http = matches_for_url_inner("http://bank.example/login").expect("matches");
        assert!(http.items.is_empty());

        let revealed = reveal_field_inner(&added.id, "password").expect("reveal");
        assert_eq!(revealed, demo_value());

        let search = search_items_inner("demo").expect("search");
        assert_eq!(search.len(), 1);
        assert!(search_items_inner("nope").unwrap().is_empty());

        delete_item_inner(&added.id).expect("delete");
        assert!(list_items_inner().unwrap().is_empty());

        // Store snapshot round-trips through export/import.
        let snap = export_store_inner().expect("export");
        lock_inner().expect("lock");
        import_store_inner(&snap).expect("import");
        let status = unlock_inner(&demo_value(), &init.secret_key).expect("unlock2");
        assert!(status.unlocked);
        assert!(list_items_inner().unwrap().is_empty());
    }

    /// A3 (founder): the snapshot must carry the accepted-op marks and the
    /// sync state, or a restart silently drops them. Real export, a NEW
    /// client object (the whole app is dropped), a real import.
    #[test]
    fn snapshot_preserves_acceptance_marks_and_sync_state() {
        let init = init_inner(&demo_value()).expect("init");
        unlock_inner(&demo_value(), &init.secret_key).expect("unlock");
        set_device_seed_inner(&init.device_seed).expect("seed");
        add_item_inner(&login_input("Demo Bank", &demo_value())).expect("add");
        let (vault_id, expected_marks, expected) = with_app(|app| {
            let vault_id = app.session.as_ref().ok_or(WasmError::Locked)?.vault_id;
            let ops = app.store.list_ops(&vault_id).map_err(WasmError::from)?;
            let head = app.store.get_head(&vault_id).map_err(WasmError::from)?;
            let marks = app
                .store
                .list_accepted_ops(&vault_id)
                .map_err(WasmError::from)?;
            let record = SyncStateRecord {
                pending: ops.clone(),
                clock_held: Vec::new(),
                last_pull_cursor: ops.last().and_then(|o| o.hash().ok()),
                is_tofu: true,
                pinned_head: head,
                head_unpublished: true,
            };
            app.store
                .put_sync_state(&vault_id, &record)
                .map_err(WasmError::from)?;
            Ok((vault_id, marks, record))
        })
        .expect("setup");
        assert!(!expected_marks.is_empty(), "commit marked the ops accepted");

        let snap = export_store_inner().expect("export");
        APP.with(|cell| *cell.borrow_mut() = None); // a NEW client object
        import_store_inner(&snap).expect("import");
        let (marks2, record2) = with_app(|app| {
            let marks = app
                .store
                .list_accepted_ops(&vault_id)
                .map_err(WasmError::from)?;
            let record = app
                .store
                .get_sync_state(&vault_id)
                .map_err(WasmError::from)?;
            Ok((marks, record))
        })
        .expect("read back");
        assert_eq!(
            marks2, expected_marks,
            "accepted marks survive the snapshot"
        );
        let record2 = record2.expect("sync state survives the snapshot");
        assert_eq!(record2.pending.len(), expected.pending.len());
        assert_eq!(record2.last_pull_cursor, expected.last_pull_cursor);
        assert!(record2.is_tofu);
        assert!(record2.head_unpublished);
        assert!(record2.pinned_head.is_some());

        unlock_inner(&demo_value(), &init.secret_key).expect("unlock2");
        set_device_seed_inner(&init.device_seed).expect("seed2");
        assert_eq!(list_items_inner().expect("list").len(), 1);
    }

    /// A3 (founder): an op accepted before its device was removed must still
    /// load after a real export -> NEW client object -> import -> reopen.
    /// Without the marks in the snapshot the reopen re-judges the op by
    /// revocation time and drops it.
    #[test]
    fn accepted_op_from_a_removed_device_survives_export_import_reopen() {
        use studge_core::crypto::keys::VaultKey;
        use studge_core::crypto::signing::{
            DeviceCertificate, DeviceRevocation, SigningKeyPair, Timestamp,
        };
        use studge_core::oplog::devices::DeviceRegistry;
        use studge_core::oplog::op::{Op, OpKind};

        fn ts(secs: i64) -> Timestamp {
            Timestamp::from_unix_seconds(secs).expect("ts")
        }
        let identity = SigningKeyPair::from_seed([21u8; 32]);
        let device_a = SigningKeyPair::from_seed([22u8; 32]);
        let account = [0xC1u8; 16];
        let vault = [0x52u8; 16];
        let item = [0x53u8; 16];
        let id_a = [0x2Au8; 16];
        let vk = VaultKey::from_bytes([23u8; 32]);

        let mut registry = DeviceRegistry::new(account, identity.public_bytes());
        let cert =
            DeviceCertificate::create(&identity, account, id_a, device_a.public_bytes(), ts(500))
                .expect("cert");
        registry.certify(&cert, &ts(600)).expect("certify");

        let env = Op::seal_payload(&vk, &vault, &item, OpKind::Create, b"").expect("seal");
        let genesis = Op::new(
            vault,
            [8u8; 16],
            vec![],
            1,
            id_a,
            ts(1000),
            OpKind::Create,
            Some(item),
            env,
            studge_core::crypto::keys::vault_key_id(&vk, &vault),
        )
        .expect("op")
        .sign(&device_a)
        .expect("sign");
        let genesis_hash = genesis.hash().expect("hash");

        let mut store = MemoryStore::new();
        store.put_op(&genesis).expect("put");
        store
            .put_meta(
                "vault_ids",
                &serde_json::to_vec(&vec![hex(&vault)]).expect("json"),
            )
            .expect("meta");
        // First load verifies and marks the op accepted.
        let (dag, rejected) = load_dag(&mut store, vault, &registry).expect("load");
        assert_eq!((dag.len(), rejected), (1, 0));

        // Device A is removed.
        let mut later = DeviceRegistry::new(account, identity.public_bytes());
        later.certify(&cert, &ts(600)).expect("certify later");
        let revocation =
            DeviceRevocation::create(&identity, account, id_a, ts(500), "test removal")
                .expect("revocation");
        later.revoke(&revocation).expect("revoke");

        // Real export -> a NEW client object -> real import.
        with_app(|app| {
            app.store = store;
            app.session = None;
            Ok(())
        })
        .expect("set store");
        let snap = export_store_inner().expect("export");
        APP.with(|cell| *cell.borrow_mut() = None);
        import_store_inner(&snap).expect("import");

        let (dag2, rejected2) =
            with_app(|app| load_dag(&mut app.store, vault, &later)).expect("reopen");
        assert_eq!(
            rejected2, 0,
            "the accepted op is not re-judged after removal"
        );
        assert_eq!(dag2.len(), 1);
        assert!(
            dag2.has(&genesis_hash),
            "the removed device's accepted op survived the restart"
        );
    }

    /// A3 (founder): a snapshot written by the code on main must still open
    /// (same fixture as the ffi test, produced by main 445e8e1's
    /// export_store; fake demo data only).
    #[test]
    fn old_main_snapshot_still_opens() {
        let snap = include_str!("../../core-ffi/tests/fixtures/main-old-snapshot.json");
        APP.with(|cell| *cell.borrow_mut() = None);
        import_store_inner(snap).expect("import of a main-era snapshot");
        with_app(|app| {
            assert!(
                app.store
                    .get_meta("config")
                    .map_err(WasmError::from)?
                    .is_some(),
                "the account config survived"
            );
            let ids = vault_ids(app)?;
            assert_eq!(ids.len(), 1, "one vault in the fixture");
            let vid: [u8; 16] = hex_decode(&ids[0])?
                .try_into()
                .map_err(|_| WasmError::Internal)?;
            assert!(
                app.store.list_ops(&vid).map_err(WasmError::from)?.len() >= 3,
                "the fixture ops survived"
            );
            assert!(app.store.get_head(&vid).map_err(WasmError::from)?.is_some());
            assert!(!app
                .store
                .list_vault_keys(&vid)
                .map_err(WasmError::from)?
                .is_empty());
            assert!(app
                .store
                .list_accepted_ops(&vid)
                .map_err(WasmError::from)?
                .is_empty());
            assert!(app
                .store
                .get_sync_state(&vid)
                .map_err(WasmError::from)?
                .is_none());
            Ok(())
        })
        .expect("fixture records");
        // A wrong key is refused cleanly (the bundle parsed; no panic).
        let bad = ["no"; 6].join("-");
        assert!(unlock_inner(&demo_value(), &bad).is_err());
    }

    #[test]
    fn wrong_password_is_rejected() {
        let init = init_inner(&demo_value()).expect("init");
        lock_inner().ok();
        let bad = ["no"; 6].join("-");
        assert!(unlock_inner(&bad, &init.secret_key).is_err());
    }

    #[test]
    fn totp_generator_and_import_work() {
        let init = init_inner(&demo_value()).expect("init");
        unlock_inner(&demo_value(), &init.secret_key).expect("unlock");
        set_device_seed_inner(&init.device_seed).expect("seed");
        let mut input = login_input("OTP demo", &demo_value());
        input.fields.push((
            "totp".to_string(),
            format!(
                "otpauth://totp/Demo?secret={}&issuer=Demo",
                ["STUDGEDEMO"; 4].concat()
            ),
        ));
        let added = add_item_inner(&input).expect("add");
        let totp = totp_code_inner(&added.id).expect("totp");
        assert_eq!(totp.code.len(), 6);
        assert!(totp.remaining_seconds > 0 && totp.remaining_seconds <= 30);
        let pw = generate_password_inner(24, true).expect("gen");
        assert_eq!(pw.len(), 24);

        let csv = format!(
            "title,username,password,url,notes\nDemo Bank,u@x.example,{},https://demo.example,note\n",
            demo_value()
        );
        let report = import_items_inner("csv", &csv).expect("import");
        assert_eq!(report.imported, 1);
        assert_eq!(report.skipped, 0);
        assert_eq!(list_items_inner().unwrap().len(), 2);
    }
    #[test]
    fn passkey_create_list_sign_and_prf_work() {
        let init = init_inner(&demo_value()).expect("init");
        unlock_inner(&demo_value(), &init.secret_key).expect("unlock");
        set_device_seed_inner(&init.device_seed).expect("seed");

        // rpId must be allowed for the origin: suffix and http-rejection rules.
        assert!(rp_id_allowed_inner(
            "https://login.example.com/",
            "example.com"
        ));
        assert!(!rp_id_allowed_inner(
            "https://example.com.evil.io/",
            "example.com"
        ));
        assert!(!rp_id_allowed_inner("http://example.com/", "example.com"));
        assert!(create_passkey_inner(
            "https://example.com.evil.io/",
            "example.com",
            "",
            "alice",
            "Alice",
            None
        )
        .is_err());

        let created = create_passkey_inner(
            "https://login.example.com/",
            "example.com",
            "",
            "alice",
            "Alice",
            None,
        )
        .expect("create");
        assert_eq!(created.rp_id, "example.com");
        assert!(!created.credential_id.is_empty());
        assert!(!created.attestation_object.is_empty());

        let list = passkeys_for_rp_inner("example.com").expect("list");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, created.item_id);
        assert!(passkeys_for_rp_inner("other.example")
            .expect("list")
            .is_empty());

        let client_data =
            r#"{"type":"webauthn.get","challenge":"dGVzdA","origin":"https://login.example.com"}"#;
        let assertion = sign_assertion_inner(
            &created.item_id,
            "example.com",
            "https://login.example.com/",
            client_data,
            true,
            true,
            None,
        )
        .expect("sign");
        assert!(!assertion.authenticator_data.is_empty());
        assert!(!assertion.signature.is_empty());
        assert!(assertion.prf.is_some());

        // Wrong origin or wrong rpId for the stored credential is rejected.
        assert!(sign_assertion_inner(
            &created.item_id,
            "example.com",
            "https://evil.io/",
            client_data,
            true,
            false,
            None
        )
        .is_err());
        assert!(sign_assertion_inner(
            &created.item_id,
            "other.example",
            "https://other.example/",
            client_data,
            true,
            false,
            None
        )
        .is_err());

        // The stored key verifies the assertion: decode and check in core.
        let items = list_items_inner().expect("items");
        let pk = items.iter().find(|i| i.id == created.item_id).expect("pk");
        assert_eq!(pk.kind, "passkey");
        let view = item_view_inner(&pk.id).expect("view");
        let key_field = view
            .fields
            .iter()
            .find(|f| f.name == "private_key_pkcs8")
            .expect("key field");
        assert!(key_field.secret);
        // reveal_field exposes it only on explicit request (the vault keeps it
        // encrypted at rest; here we just check reveal works for tests).
        let der_b64 = reveal_field_inner(&pk.id, "private_key_pkcs8").expect("reveal");
        let der = base64url_decode(&der_b64).expect("b64");
        let key = studge_core::webauthn::PasskeyKeyPair::from_pkcs8_der(&der).expect("key");
        use p256::ecdsa::signature::Verifier;
        let auth_data = base64url_decode(&assertion.authenticator_data).expect("b64");
        let sig_der = base64url_decode(&assertion.signature).expect("b64");
        let sig = p256::ecdsa::Signature::from_der(&sig_der).expect("der sig");
        let mut message = auth_data.clone();
        let cdj_hash = studge_core::webauthn::client_data_hash(client_data.as_bytes());
        message.extend_from_slice(&cdj_hash);
        key.verifying_key()
            .expect("vk")
            .verify(&message, &sig)
            .expect("assertion signature verifies");
    }

    #[test]
    fn cxf_export_import_roundtrip() {
        let init = init_inner(&demo_value()).expect("init");
        unlock_inner(&demo_value(), &init.secret_key).expect("unlock");
        set_device_seed_inner(&init.device_seed).expect("seed");
        let added = add_item_inner(&login_input("Demo Bank", &demo_value())).expect("add");
        let envelope = export_cxf_inner().expect("export");
        assert!(!envelope.is_empty());
        // Lock, unlock again, import the envelope: the login must come back.
        lock_inner().ok();
        let snap = export_store_inner().expect("snap");
        import_store_inner(&snap).expect("restore");
        unlock_inner(&demo_value(), &init.secret_key).expect("unlock2");
        set_device_seed_inner(&init.device_seed).expect("seed2");
        let report = import_cxf_inner(&envelope).expect("import");
        assert_eq!(report.imported, 1);
        assert_eq!(report.skipped, 0);
        let items = list_items_inner().expect("items");
        assert!(items.iter().any(|i| i.id != added.id && i.kind == "login"));
        // An envelope for a different account must not open: corrupt account id
        // in the outer CBOR is rejected by strict parse / AEAD.
        let tampered = format!("{}A", &envelope[..envelope.len() - 4]);
        assert!(import_cxf_inner(&tampered).is_err());
    }

    #[test]
    fn health_report_and_hibp_prefix_work() {
        let init = init_inner(&demo_value()).expect("init");
        unlock_inner(&demo_value(), &init.secret_key).expect("unlock");
        set_device_seed_inner(&init.device_seed).expect("seed");
        add_item_inner(&login_input("Demo Bank", &demo_value())).expect("add");
        let rep = health_report_inner("[]").expect("report");
        assert!(!rep.empty);
        assert_eq!(rep.items.len(), 1);
        // the demo password is weak/reused-style: p must be 0.0, score 0
        assert_eq!(rep.items[0].protection, 0.0);
        assert_eq!(rep.score, 0);
        assert!(!rep.actions.is_empty());
        // HIBP prefix: exactly 5 hex chars, never the full digest (R-1001)
        let cred = demo_value();
        let prefix = hibp_prefix_inner(&cred);
        assert_eq!(prefix.len(), 5);
        assert!(prefix.chars().all(|c| c.is_ascii_hexdigit()));
        // match against an empty list is false; against the right suffix true
        assert!(!hibp_match_inner("[]", &cred).expect("match"));
        let full = {
            use sha1::Digest;
            let d = sha1::Sha1::digest(cred.as_bytes());
            d.iter().map(|b| format!("{b:02X}")).collect::<String>()
        };
        let suffix = &full[5..];
        let list = format!("[[\"{suffix}\", 7]]");
        assert!(hibp_match_inner(&list, &cred).expect("match"));
    }

    #[test]
    fn hibp_cache_roundtrip_expiry_and_clear() {
        let init = init_inner(&demo_value()).expect("init");
        unlock_inner(&demo_value(), &init.secret_key).expect("unlock");
        set_device_seed_inner(&init.device_seed).expect("seed");
        // empty cache reads as []
        assert_eq!(hibp_cache_get_inner(1_000_000).expect("get"), "[]");
        // put one fresh + one expired entry
        let entries = r#"[{"prefix":"ABCDE","suffixes":[["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",3]],"fetched_at_unix":1000000},{"prefix":"F0F0F","suffixes":[],"fetched_at_unix":928000}]"#; // 6 days before base: fresh at +1h, expired at +8d
        hibp_cache_put_inner(entries).expect("put");
        let now = 1_000_000 + 3600; // 1h later: both entries still fresh
        let got: serde_json::Value =
            serde_json::from_str(&hibp_cache_get_inner(now).expect("get")).expect("json");
        assert_eq!(got.as_array().expect("arr").len(), 2);
        // 8 days later both expired -> pruned to []
        let later = 1_000_000 + 8 * 24 * 3600;
        let got: serde_json::Value =
            serde_json::from_str(&hibp_cache_get_inner(later).expect("get")).expect("json");
        assert_eq!(got.as_array().expect("arr").len(), 0);
        // clear wipes it
        hibp_cache_put_inner(entries).expect("put2");
        hibp_cache_clear_inner().expect("clear");
        assert_eq!(hibp_cache_get_inner(later).expect("get"), "[]");
        // invalid prefix rejected
        assert!(
            hibp_cache_put_inner(r#"[{"prefix":"xyz","suffixes":[],"fetched_at_unix":1}]"#)
                .is_err()
        );
    }

    /// B1 (2026-12-30c): an op prepared before a restore replaced the
    /// store's history must not be written afterwards — the guarded commit
    /// refuses it with a clear error and writes nothing, never an orphan op.
    #[test]
    fn commit_op_refuses_a_write_based_on_replaced_history() {
        let init = init_inner(&demo_value()).expect("init");
        unlock_inner(&demo_value(), &init.secret_key).expect("unlock");
        set_device_seed_inner(&init.device_seed).expect("seed");
        add_item_inner(&login_input("A", &demo_value())).expect("add A");
        let snap_h1 = export_store_inner().expect("export h1");
        add_item_inner(&login_input("B", &demo_value())).expect("add B");

        with_app(|app| {
            // Prepared BEFORE the restore: the vault context holds the DAG
            // of the current history H2 (items A + B).
            let (session, mut ctx) = open_vault(app)?;
            let vault_id = ctx.vault_id;
            let stale_parents = ctx.dag.heads();
            assert!(!stale_parents.is_empty(), "H2 has heads");

            // The restore: the store content is replaced with the older
            // snapshot H1 (item A only).
            import_store_into_app(app, &snap_h1)?;
            let before = app.store.count_ops(&vault_id).map_err(WasmError::from)?;
            assert!(
                stale_parents.iter().any(|p| {
                    app.store
                        .get_op(&vault_id, p)
                        .map(|o| o.is_none())
                        .unwrap_or(false)
                }),
                "at least one prepared parent is gone from the replaced history"
            );

            // The write prepared before the restore, attempted after it.
            let item_id = [0x77; 16];
            let item = build_item(&login_input("C", &demo_value()), vault_id, item_id)?;
            let payload = item.to_payload_bytes().map_err(WasmError::from)?;
            let result = commit_op(app, &mut ctx, &session, OpKind::Create, item_id, &payload);

            assert!(
                result.is_err(),
                "a write based on replaced history must be refused, got {result:?}"
            );
            assert_eq!(
                app.store.count_ops(&vault_id).map_err(WasmError::from)?,
                before,
                "the refused write must not leave an op behind"
            );
            Ok(())
        })
        .expect("with_app");
    }
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod phase12_tests {
    use super::*;

    fn demo_pw() -> String {
        ["pw"; 6].join("-")
    }

    fn guardian_entry(seed: u8) -> KtEntry {
        let signing = SigningKeyPair::from_seed([seed; 32]);
        KtEntry {
            account_id: [seed; 16],
            ed25519: signing.public_bytes(),
            x25519: [seed.wrapping_add(1); 32],
            mlkem768: vec![seed.wrapping_add(2); studge_core::kt::MLKEM768_PUBLIC_BYTES],
            xwing: XwingRecipient::from_seed([seed.wrapping_add(3); 32])
                .public_bytes()
                .expect("xwing"),
            epoch: 1,
        }
    }

    fn unlocked() -> (String, String) {
        let init = init_inner(&demo_pw()).expect("init");
        unlock_inner(&demo_pw(), &init.secret_key).expect("unlock");
        set_device_seed_inner(&init.device_seed).expect("seed");
        let st = status_inner().expect("status");
        (st.account_id.expect("account"), st.vault_id.expect("vault"))
    }

    fn bundle_hex(account_hex: &str) -> String {
        let aid_bytes = hex_decode(account_hex).expect("hex");
        let mut aid = [0u8; 16];
        aid.copy_from_slice(&aid_bytes);
        with_app(|app| {
            let bundle = app
                .store
                .get_bundle(&aid)
                .map_err(WasmError::from)?
                .ok_or(WasmError::NoAccount)?;
            Ok::<_, WasmError>(hex(&bundle.to_cbor().map_err(WasmError::from)?))
        })
        .expect("bundle")
    }

    #[test]
    fn recovery_full_flow_and_lockout_status() {
        let (account_hex, _vault_hex) = unlocked();
        // Three patterned guardians (the owner may not be its own guardian).
        let g1 = guardian_entry(0x11);
        let g2 = guardian_entry(0x22);
        let g3 = guardian_entry(0x33);
        let entries_json = serde_json::to_string(&vec![
            hex(&g1.to_cbor().expect("cbor")),
            hex(&g2.to_cbor().expect("cbor")),
            hex(&g3.to_cbor().expect("cbor")),
        ])
        .expect("json");
        let setup = recovery_guardians_setup_inner(&entries_json, 72).expect("setup");
        assert_eq!(setup["epoch"].as_u64().expect("epoch"), 1);
        let policy_hex = setup["policy"].as_str().expect("policy").to_string();
        let envelope_hex = setup["envelope"].as_str().expect("env").to_string();
        let shares: Vec<String> = setup["shares"]
            .as_array()
            .expect("shares")
            .iter()
            .map(|v| v.as_str().expect("hex").to_string())
            .collect();
        assert_eq!(shares.len(), 3);

        // New device creates a request.
        let req = recovery_request_create_inner(&account_hex, "laptop", 1).expect("request");
        let request_hex = req["request"].as_str().expect("req").to_string();
        let request_seed = req["request_seed"].as_str().expect("seed").to_string();
        let code = req["confirmation_code"].as_str().expect("code").to_string();
        assert_eq!(code.len(), 10);
        // Code is deterministic for the same request.
        assert_eq!(
            recovery_confirmation_code_inner(&request_hex).expect("code2"),
            code
        );

        // The session account is not a guardian, so the wasm approve path
        // must fail here both with a wrong code (R-1201 gate) and with the
        // right one (share not openable by a non-guardian).
        let wrong: String = code
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i == 0 {
                    if c == '0' {
                        '1'
                    } else {
                        '0'
                    }
                } else {
                    c
                }
            })
            .collect();
        assert!(recovery_approve_inner(&request_hex, &wrong, &shares[0], 1).is_err());
        assert!(recovery_approve_inner(&request_hex, &code, &shares[0], 1).is_err());

        // The test plays guardians 1 and 2 with their patterned seeds:
        // open the sealed share, then build the approval (code gate included).
        let request =
            RecoveryRequest::from_cbor(&hex_decode(&request_hex).expect("hex")).expect("req");
        let mut aid = [0u8; 16];
        aid.copy_from_slice(&hex_decode(&account_hex).expect("hex"));
        let build_approval = |entry: &KtEntry, seed_xwing: u8, share_hex: &str, index: u8| {
            let sealed = studge_core::crypto::hpke::HybridSealedKey::from_cbor(
                &hex_decode(share_hex).expect("hex"),
            )
            .expect("sealed");
            let gref = GuardianRef {
                account_id: entry.account_id,
                key_fingerprint: KtEntry::key_fingerprint(&entry.ed25519),
            };
            let share = open_own_share(
                &XwingRecipient::from_seed([seed_xwing; 32]),
                &aid,
                &gref,
                index,
                request.recovery_epoch,
                &sealed,
            )
            .expect("open share");
            let signing = SigningKeyPair::from_seed([entry.account_id[0]; 32]);
            let a = Approval::build(
                &signing,
                entry.account_id,
                gref.key_fingerprint,
                &share,
                index,
                &request,
                &code,
            )
            .expect("build");
            hex(&a.to_cbor().expect("cbor"))
        };
        // Wrong code fails the gate before any approval exists (R-1201).
        {
            let sealed = studge_core::crypto::hpke::HybridSealedKey::from_cbor(
                &hex_decode(&shares[0]).expect("hex"),
            )
            .expect("sealed");
            let gref = GuardianRef {
                account_id: g1.account_id,
                key_fingerprint: KtEntry::key_fingerprint(&g1.ed25519),
            };
            let share = open_own_share(
                &XwingRecipient::from_seed([0x14; 32]),
                &aid,
                &gref,
                1,
                request.recovery_epoch,
                &sealed,
            )
            .expect("open share");
            let signing = SigningKeyPair::from_seed([0x11; 32]);
            assert!(Approval::build(
                &signing,
                g1.account_id,
                gref.key_fingerprint,
                &share,
                1,
                &request,
                &wrong,
            )
            .is_err());
        }
        let approval0 = build_approval(&g1, 0x14, &shares[0], 1);
        let approval1_hex = build_approval(&g2, 0x25, &shares[1], 2);

        // Finish: combine approvals, unwrap the AK.
        let approvals_json =
            serde_json::to_string(&vec![approval0.clone(), approval1_hex.clone()]).expect("json");
        let kt_json = entries_json.clone();
        let out = recovery_finish_inner(
            &request_hex,
            &envelope_hex,
            &bundle_hex(&account_hex),
            &approvals_json,
            &request_seed,
            &policy_hex,
            &kt_json,
        )
        .expect("finish");
        assert!(!out["recovery_proof"].as_str().expect("proof").is_empty());
        assert!(!out["new_secret_key"].as_str().expect("sk").is_empty());
        // Direct core check: the recovered AK equals the session account key.
        let snap = session_snapshot().expect("snap");
        let seed_bytes = hex_decode(&request_seed).expect("hex");
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&seed_bytes);
        let rk = RequestKeyPair::from_seed(seed).expect("rk");
        let env = studge_core::crypto::aead::Envelope::from_cbor(
            &hex_decode(&envelope_hex).expect("hex"),
        )
        .expect("env");
        let policy =
            RecoveryPolicy::from_cbor(&hex_decode(&policy_hex).expect("hex")).expect("pol");
        let approvals = vec![
            Approval::from_cbor(&hex_decode(&approval0).expect("hex"))
                .expect("a0")
                .0,
            Approval::from_cbor(&hex_decode(&approval1_hex).expect("hex"))
                .expect("a1")
                .0,
        ];
        let guardians = parse_kt_entries(&kt_json).expect("kt");
        let ak = finish_recovery(&request, &rk, &policy, &env, &approvals, &guardians).expect("ak");
        assert_eq!(&*ak, &snap.account_key_bytes);

        // Status reflects the armed guardian set; the lockout guard counts ways.
        let st = recovery_status_inner().expect("status");
        assert!(st["guardian_set_armed"].as_bool().expect("armed"));
        assert!(st["lockout_ways"].as_u64().expect("ways") >= 2);
        recovery_kit_confirm_inner().expect("confirm");
        let st2 = recovery_status_inner().expect("status2");
        assert!(st2["lockout_ways"].as_u64().expect("ways") >= 3);
    }

    #[test]
    fn emergency_grant_opens_for_contact_only() {
        let (_account_hex, vault_hex) = unlocked();
        let contact = guardian_entry(0x33);
        let contact_hex = hex(&contact.to_cbor().expect("cbor"));
        let out = emergency_grant_inner(&contact_hex, &vault_hex, 7).expect("grant");
        let grant_hex = out["grant"].as_str().expect("grant").to_string();
        let grant =
            EmergencyGrant::from_cbor(&hex_decode(&grant_hex).expect("hex")).expect("parse");
        // The contact opens it and gets the vault key.
        let opened = grant
            .open(&XwingRecipient::from_seed([0x36; 32]))
            .expect("open");
        // The session's vault key for comparison.
        let vk = with_app(|app| {
            let session = app.session.as_ref().ok_or(WasmError::Locked)?;
            let dag = Dag::new(session.vault_id);
            let ring = studge_core::oplog::load_vault_keyring(
                &mut app.store,
                &session.account_key(),
                &session.vault_id,
                &dag,
            )
            .map_err(WasmError::from)?;
            Ok::<_, WasmError>(*ring.write_key().map_err(WasmError::from)?.as_bytes())
        })
        .expect("vk");
        assert_eq!(&*opened, &vk);
        // A different recipient cannot open it.
        assert!(grant.open(&XwingRecipient::from_seed([0x44; 32])).is_err());
        // List + revoke.
        let list = emergency_list_inner().expect("list");
        let grant_id = out["grant_id"].as_str().expect("id").to_string();
        assert!(list.contains(&grant_id));
        emergency_revoke_inner(&grant_id).expect("revoke");
        let list2 = emergency_list_inner().expect("list2");
        assert!(list2.contains("\"revoked\":true"));
    }
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod sync17_tests {
    use super::*;

    fn demo_value() -> String {
        ["pw"; 6].join("-")
    }

    fn login_input(title: &str, password: &str) -> ItemInput {
        ItemInput {
            kind: "login".to_string(),
            fields: vec![
                ("title".to_string(), title.to_string()),
                ("username".to_string(), "demo.user".to_string()),
                ("password".to_string(), password.to_string()),
            ],
            urls: vec!["https://bank.example/login".to_string()],
            tags: vec![],
            favourite: false,
        }
    }

    /// 1.7: an op the DAG refuses must never reach the store. Compiles
    /// against the pre-fix code too (same commit_op signature) and FAILS
    /// there: the old commit_op stored the op first and ignored dag.add.
    #[test]
    fn a_refused_op_is_never_stored() {
        let init = init_inner(&demo_value()).expect("init");
        unlock_inner(&demo_value(), &init.secret_key).expect("unlock");
        set_device_seed_inner(&init.device_seed).expect("seed");
        add_item_inner(&login_input("A", &demo_value())).expect("add item");
        let (refused, before, after) = with_app(|app| {
            let (session, mut ctx) = open_vault(app)?;
            // A registry that does not know this device: verification fails.
            ctx.devices =
                studge_core::oplog::devices::DeviceRegistry::new([0x99u8; 16], [0x88u8; 32]);
            let before = app.store.list_ops(&ctx.vault_id)?.len();
            let r = commit_op(app, &mut ctx, &session, OpKind::Update, [0x33u8; 16], b"");
            let after = app.store.list_ops(&ctx.vault_id)?.len();
            Ok((r.is_err(), before, after))
        })
        .expect("with_app");
        assert!(refused, "commit_op refuses an op that fails verification");
        assert_eq!(before, after, "a refused op is never stored");
    }

    /// A2 test helper: fork `item_id` into two sibling Update ops (an open
    /// conflict), the way two devices editing offline would. Both ops share
    /// the same parents and Lamport clock; each is signed by this device and
    /// stored, so a later open_vault loads them and materialise reports the
    /// conflict.
    fn fork_item(app: &mut App, item_id: [u8; 16], title_a: &str, title_b: &str) -> WResult<()> {
        let (session, mut ctx) = open_vault(app)?;
        let parents = ctx.dag.heads();
        let lamport = ctx.dag.lamport_max() + 1;
        let now = now_ts()?;
        for title in [title_a, title_b] {
            let item = build_item(&login_input(title, &demo_value()), ctx.vault_id, item_id)?;
            let payload = item.to_payload_bytes().map_err(WasmError::from)?;
            let envelope = Op::seal_payload(
                ctx.ring.write_key().map_err(WasmError::from)?,
                &ctx.vault_id,
                &item_id,
                OpKind::Update,
                &payload,
            )
            .map_err(WasmError::from)?;
            let op_id: [u8; 16] = studge_core::crypto::random::array().map_err(WasmError::from)?;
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
                    ctx.ring.write_key().map_err(WasmError::from)?,
                    &ctx.vault_id,
                ),
            )
            .map_err(WasmError::from)?
            .sign(&session.device_key())
            .map_err(WasmError::from)?;
            ctx.dag
                .add(stored.clone(), &ctx.devices)
                .map_err(|_| WasmError::OpRejected)?;
            app.store.put_op(&stored).map_err(WasmError::from)?;
        }
        Ok(())
    }

    fn op_count() -> usize {
        with_app(|app| {
            let (_, ctx) = open_vault(app)?;
            Ok(app.store.list_ops(&ctx.vault_id)?.len())
        })
        .expect("op count")
    }

    /// A2 (founder): linking a passkey to a CONFLICTED login must be refused
    /// BEFORE the passkey item is created — a refusal leaves nothing half
    /// done. Proven failing pre-fix: the old code committed the passkey
    /// Create first and then wrote the Update with no guard at all.
    #[test]
    fn passkey_link_refuses_a_conflicted_login_and_creates_nothing() {
        let init = init_inner(&demo_value()).expect("init");
        unlock_inner(&demo_value(), &init.secret_key).expect("unlock");
        set_device_seed_inner(&init.device_seed).expect("seed");
        let summary = add_item_inner(&login_input("A", &demo_value())).expect("add item");
        let login_id: [u8; 16] = hex_decode(&summary.id)
            .expect("hex")
            .try_into()
            .expect("id");
        with_app(|app| fork_item(app, login_id, "B", "C")).expect("fork");
        let before = op_count();

        let result = create_passkey_inner(
            "https://example.com",
            "example.com",
            "",
            "demo",
            "Demo",
            Some(summary.id.clone()),
        );
        match result {
            Err(WasmError::ItemConflicted) => {}
            Err(_) => panic!("expected ItemConflicted, got a different error"),
            Ok(_) => panic!("expected ItemConflicted, got Ok"),
        }
        assert_eq!(
            op_count(),
            before,
            "a refused link must not commit the passkey item or anything else"
        );
    }

    /// A2: the plain update and delete guards in this client refuse a
    /// conflicted item with the clear ItemConflicted error.
    #[test]
    fn update_and_delete_refuse_a_conflicted_item() {
        let init = init_inner(&demo_value()).expect("init");
        unlock_inner(&demo_value(), &init.secret_key).expect("unlock");
        set_device_seed_inner(&init.device_seed).expect("seed");
        let summary = add_item_inner(&login_input("A", &demo_value())).expect("add item");
        let login_id: [u8; 16] = hex_decode(&summary.id)
            .expect("hex")
            .try_into()
            .expect("id");
        with_app(|app| fork_item(app, login_id, "B", "C")).expect("fork");

        match update_item_inner(&summary.id, &login_input("D", &demo_value())) {
            Err(WasmError::ItemConflicted) => {}
            Err(_) => panic!("update refused with a different error"),
            Ok(_) => panic!("update must refuse a conflicted item, got Ok"),
        }
        match delete_item_inner(&summary.id) {
            Err(WasmError::ItemConflicted) => {}
            Err(_) => panic!("delete refused with a different error"),
            Ok(_) => panic!("delete must refuse a conflicted item, got Ok"),
        }
        // Both competing versions are still there and the item is readable.
        with_app(|app| {
            let (_, ctx) = open_vault(app)?;
            let state = materialise(&ctx.dag, &ctx.ring).map_err(WasmError::from)?;
            let conflict = state
                .conflicts()
                .iter()
                .find(|c| c.item_id == login_id)
                .expect("conflict still open");
            assert_eq!(conflict.versions.len(), 2);
            Ok(())
        })
        .expect("with_app");
    }

    /// K2: a REAL pre-K2 snapshot export (written by the old code at main
    /// 392ed63; fixture tests/fixtures/pre-k2-snapshot.json) imports, and
    /// its key rows - which carry no key id - land under the legacy
    /// sentinel, ready to be re-keyed at first unlock.
    #[test]
    fn pre_k2_snapshot_imports_under_the_legacy_sentinel() {
        let old_snap = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/pre-k2-snapshot.json"
        ))
        .expect("read pre-K2 fixture");
        let value: serde_json::Value = serde_json::from_str(&old_snap).expect("parse");
        let entries = value["vault_keys"].as_array().expect("vault_keys");
        assert!(!entries.is_empty(), "fixture has key rows");
        for entry in entries {
            assert_eq!(
                entry.as_array().expect("row").len(),
                2,
                "old two-string shape"
            );
        }

        import_store_inner(&old_snap).expect("import old snapshot");
        assert!(has_account_inner());
        with_app(|app| {
            let cfg = get_config(app)?.ok_or(WasmError::NoAccount)?;
            let vid: [u8; 16] = hex_decode(&cfg.vault_id)?
                .try_into()
                .map_err(|_| WasmError::Internal)?;
            let rows = app.store.list_vault_keys(&vid).map_err(WasmError::from)?;
            assert_eq!(rows.len(), 1, "one key row imported");
            assert_eq!(
                rows[0].0,
                studge_core::storage::LEGACY_VAULT_KEY_ID,
                "old rows import under the legacy sentinel"
            );
            Ok(())
        })
        .expect("sentinel rows");
    }

    /// K2: an old-SHAPED snapshot (vault_keys rows without a key id, exactly
    /// what the pre-K2 exporter wrote for the same store state) unlocks: the
    /// sentinel rows are re-keyed at first unlock and the items are readable.
    #[test]
    fn old_shaped_snapshot_unlocks_and_rekeys() {
        let init = init_inner(&demo_value()).expect("init");
        unlock_inner(&demo_value(), &init.secret_key).expect("unlock");
        set_device_seed_inner(&init.device_seed).expect("seed");
        add_item_inner(&login_input("Demo Bank", &demo_value())).expect("add");
        let snap = export_store_inner().expect("export");

        // Rewrite the vault_keys entries to the pre-K2 two-string shape
        // (byte-identical to an old export of the same store state).
        let mut value: serde_json::Value = serde_json::from_str(&snap).expect("parse");
        let entries = value["vault_keys"].as_array_mut().expect("vault_keys");
        assert!(!entries.is_empty());
        for entry in entries.iter_mut() {
            let row = entry.as_array_mut().expect("row");
            assert_eq!(row.len(), 3, "new shape carries the key id");
            row.remove(1);
        }
        let old_shaped = serde_json::to_string(&value).expect("old-shaped snapshot");

        lock_inner().expect("lock");
        import_store_inner(&old_shaped).expect("import");
        let status = unlock_inner(&demo_value(), &init.secret_key).expect("unlock2");
        assert!(status.unlocked);
        set_device_seed_inner(&init.device_seed).expect("seed2");
        assert_eq!(
            list_items_inner().expect("list").len(),
            1,
            "items readable after re-key"
        );

        with_app(|app| {
            let session = app.session.as_ref().ok_or(WasmError::Locked)?;
            let rows = app
                .store
                .list_vault_keys(&session.vault_id)
                .map_err(WasmError::from)?;
            assert_eq!(rows.len(), 1);
            assert_ne!(
                rows[0].0,
                studge_core::storage::LEGACY_VAULT_KEY_ID,
                "re-keyed at first unlock"
            );
            Ok(())
        })
        .expect("re-keyed rows");
    }
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod sync17c_tests {
    use super::*;
    use studge_core::crypto::keys::VaultKey;
    use studge_core::crypto::signing::{
        DeviceCertificate, DeviceRevocation, SigningKeyPair, Timestamp,
    };
    use studge_core::oplog::devices::DeviceRegistry;
    use studge_core::oplog::op::{Op, OpHash, OpKind};
    use studge_core::storage::{LocalStore, MemoryStore};

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_unix_seconds(secs).expect("ts")
    }

    /// Founder item 5: a removed device's already accepted ops are still
    /// visible after a reopen; rejected ops are counted and stay on disk.
    #[test]
    fn accepted_ops_survive_device_removal_and_reopen() {
        let identity = SigningKeyPair::from_seed([1u8; 32]);
        let device_a = SigningKeyPair::from_seed([2u8; 32]);
        let device_b = SigningKeyPair::from_seed([3u8; 32]); // unknown to the registry
        let account = [0xA1u8; 16];
        let vault = [0x22u8; 16];
        let item = [0x33u8; 16];
        let id_a = [0x0Au8; 16];
        let id_b = [0x0Bu8; 16];
        let vk = VaultKey::from_bytes([3u8; 32]);

        let mut registry = DeviceRegistry::new(account, identity.public_bytes());
        let cert =
            DeviceCertificate::create(&identity, account, id_a, device_a.public_bytes(), ts(500))
                .expect("cert");
        registry.certify(&cert, &ts(600)).expect("certify");

        let mk = |op_id: u8,
                  parents: Vec<OpHash>,
                  lamport: u64,
                  signer: &SigningKeyPair,
                  dev: [u8; 16]| {
            let env = Op::seal_payload(&vk, &vault, &item, OpKind::Create, b"").expect("seal");
            Op::new(
                vault,
                [op_id; 16],
                parents,
                lamport,
                dev,
                ts(1000),
                OpKind::Create,
                Some(item),
                env,
                studge_core::crypto::keys::vault_key_id(&vk, &vault),
            )
            .expect("op")
            .sign(signer)
            .expect("sign")
        };
        let genesis = mk(1, vec![], 1, &device_a, id_a);
        let genesis_hash = genesis.hash().expect("hash");
        let bad = mk(2, vec![genesis_hash], 2, &device_b, id_b);
        let mut store = MemoryStore::new();
        store.put_op(&genesis).expect("put");
        store.put_op(&bad).expect("put");

        // First load: bad op counted, valid op loads and is marked accepted.
        let (dag, rejected) = load_dag(&mut store, vault, &registry).expect("load");
        assert_eq!(rejected, 1, "the bad op is counted, not silently dropped");
        assert_eq!(dag.len(), 1);
        assert_eq!(
            store.list_ops(&vault).expect("list").len(),
            2,
            "the bad op stays on disk"
        );
        assert_eq!(store.list_accepted_ops(&vault).expect("marks").len(), 1);

        // The device is removed (revoked) — key_at now refuses its ops.
        let mut removed = DeviceRegistry::new(account, identity.public_bytes());
        removed.certify(&cert, &ts(600)).expect("certify");
        let revocation =
            DeviceRevocation::create(&identity, account, id_a, ts(500), "test removal")
                .expect("rev");
        removed.revoke(&revocation).expect("revoke");
        let late = mk(3, vec![genesis_hash], 2, &device_a, id_a); // never accepted
        store.put_op(&late).expect("put late");

        // REOPEN after removal: the accepted op is still visible.
        let (dag2, rejected2) = load_dag(&mut store, vault, &removed).expect("reopen");
        assert_eq!(
            dag2.len(),
            1,
            "the removed device's accepted op is still visible after reopen"
        );
        assert!(dag2.has(&genesis_hash));
        assert_eq!(
            rejected2, 2,
            "the bad op and the never-accepted op stay refused"
        );

        // And once more, to prove stability across repeated reopens.
        let (dag3, rejected3) = load_dag(&mut store, vault, &removed).expect("reopen2");
        assert_eq!(dag3.len(), 1);
        assert_eq!(rejected3, 2);
    }
}
