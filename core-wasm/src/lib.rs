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
use studge_core::crypto::keys::{unwrap_vault_key, AccountKey, VaultKey};
use studge_core::crypto::secret_key::SecretKey;
use studge_core::crypto::signing::{SigningKeyPair, Timestamp};
use studge_core::oplog::head::VaultHead;
use studge_core::oplog::materialise;
use studge_core::oplog::op::{Op, OpKind, StoredOp};
use studge_core::oplog::Dag;
use studge_core::storage::{LocalStore, MemoryStore};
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
            WasmError::Internal => "internal error",
            WasmError::InternalWith(m) => return JsError::new(&format!("internal error: {m}")),
        })
    }
}

impl From<studge_core::CoreError> for WasmError {
    fn from(e: studge_core::CoreError) -> Self {
        // CoreError's Display never contains secret material; it is safe
        // (and useful) to surface for debugging in the extension console.
        WasmError::InternalWith(format!("{e}"))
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
    vault_id: [u8; 16],
    device_id: [u8; 16],
    account_key_bytes: Zeroizing<[u8; 32]>,
    device_seed: Zeroizing<[u8; 32]>,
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
    item_count: usize,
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

#[derive(Serialize, Deserialize)]
struct StoreSnapshot {
    ops: Vec<(String, String)>,        // vault_id hex, op cbor hex
    heads: Vec<(String, String)>,      // vault_id hex, head cbor hex
    bundles: Vec<(String, String)>,    // account_id hex, bundle cbor hex
    vault_keys: Vec<(String, String)>, // vault_id hex, envelope cbor hex
    meta: Vec<(String, String)>,       // key, value hex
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
            if let Some(env) = store.get_vault_key(&vid).map_err(WasmError::from)? {
                vault_keys.push((vid_hex, hex(&env.to_cbor().map_err(WasmError::from)?)));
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
        })
        .map_err(|_| WasmError::Internal)
    })
}

/// Restore a store snapshot written by a previous export.
fn import_store_inner(json: &str) -> WResult<()> {
    let snap: StoreSnapshot = serde_json::from_str(json).map_err(|_| WasmError::Internal)?;
    with_app(|app| {
        let mut store = MemoryStore::new();
        for (vid_hex, cbor_hex) in &snap.ops {
            let vid: [u8; 16] = hex_decode(vid_hex)?
                .try_into()
                .map_err(|_| WasmError::Internal)?;
            let op = StoredOp::from_cbor(&hex_decode(cbor_hex)?).map_err(WasmError::from)?;
            let _ = vid;
            store.put_op(&op).map_err(WasmError::from)?;
        }
        for (vid_hex, cbor_hex) in &snap.heads {
            let _vid: [u8; 16] = hex_decode(vid_hex)?
                .try_into()
                .map_err(|_| WasmError::Internal)?;
            let head = VaultHead::from_cbor(&hex_decode(cbor_hex)?).map_err(WasmError::from)?;
            store.put_head(&head).map_err(WasmError::from)?;
        }
        for (_aid_hex, cbor_hex) in &snap.bundles {
            let bundle = studge_core::account::AccountBundle::from_cbor(&hex_decode(cbor_hex)?)
                .map_err(WasmError::from)?;
            store.put_bundle(&bundle).map_err(WasmError::from)?;
        }
        for (vid_hex, cbor_hex) in &snap.vault_keys {
            let vid: [u8; 16] = hex_decode(vid_hex)?
                .try_into()
                .map_err(|_| WasmError::Internal)?;
            let env = studge_core::crypto::aead::Envelope::from_cbor(&hex_decode(cbor_hex)?)
                .map_err(WasmError::from)?;
            store.put_vault_key(&vid, &env).map_err(WasmError::from)?;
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
    })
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
        let (vault_id, _vk, vk_env) = account.create_vault().map_err(WasmError::from)?;
        bundle = account.seal().map_err(WasmError::from)?;

        app.store.put_bundle(&bundle).map_err(WasmError::from)?;
        app.store
            .put_vault_key(&vault_id, &vk_env)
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
        let vk_env = app
            .store
            .get_vault_key(&vid)
            .map_err(WasmError::from)?
            .ok_or(WasmError::NoAccount)?;
        let vk = unwrap_vault_key(&account_key, &vid, &vk_env).map_err(WasmError::from)?;
        let devices = studge_core::account::device_registry_from_bundle(&account_key, &bundle)
            .map_err(WasmError::from)?;
        let mut dag = Dag::new(vid);
        for op in app.store.list_ops(&vid).map_err(WasmError::from)? {
            let _ = dag.add(op, &devices);
        }
        let materialised = materialise(&dag, &vk).map_err(WasmError::from)?;
        let items: Vec<Item> = materialised.items().cloned().collect();
        let account_id_hex = cfg.account_id.clone();
        app.session = Some(Session {
            account_id_hex: account_id_hex.clone(),
            items,
            vault_id: vid,
            device_id,
            account_key_bytes,
            device_seed: Zeroizing::new([0u8; 32]), // replaced by set_device_seed
        });
        Ok(StatusView {
            configured: true,
            unlocked: true,
            account_id: Some(account_id_hex),
            item_count: app.session.as_ref().map(|s| s.items.len()).unwrap_or(0),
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
            item_count: 0,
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
        let (unlocked, account_id, item_count) = match &app.session {
            Some(s) => (true, Some(s.account_id_hex.clone()), s.items.len()),
            None => (false, None, 0),
        };
        Ok(StatusView {
            configured,
            unlocked,
            account_id,
            item_count,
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
    vk: VaultKey,
    devices: studge_core::oplog::devices::DeviceRegistry,
    dag: Dag,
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
    let vk_env = app
        .store
        .get_vault_key(&session.vault_id)
        .map_err(WasmError::from)?
        .ok_or(WasmError::NoAccount)?;
    let vk = unwrap_vault_key(&account_key, &session.vault_id, &vk_env).map_err(WasmError::from)?;
    let devices = studge_core::account::device_registry_from_bundle(&account_key, &bundle)
        .map_err(WasmError::from)?;
    let vault_id = session.vault_id;
    let mut dag = Dag::new(vault_id);
    for op in app.store.list_ops(&vault_id).map_err(WasmError::from)? {
        let _ = dag.add(op, &devices);
    }
    let session = Session {
        account_id_hex: session.account_id_hex.clone(),
        items: session.items.clone(),
        vault_id: session.vault_id,
        device_id: session.device_id,
        account_key_bytes: Zeroizing::new(*session.account_key_bytes),
        device_seed: Zeroizing::new(*session.device_seed),
    };
    Ok((
        session,
        VaultCtx {
            vault_id,
            vk,
            devices,
            dag,
        },
    ))
}

fn refresh_items(app: &mut App, ctx: &VaultCtx) -> WResult<()> {
    let materialised = materialise(&ctx.dag, &ctx.vk).map_err(WasmError::from)?;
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
    let envelope = Op::seal_payload(&ctx.vk, &ctx.vault_id, &item_id, kind, payload)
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
    )
    .map_err(WasmError::from)?
    .sign(&device_key)
    .map_err(WasmError::from)?;
    app.store.put_op(&stored).map_err(WasmError::from)?;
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
    .map_err(WasmError::from)?;
    app.store.put_head(&head).map_err(WasmError::from)?;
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

fn update_item_inner(id_hex: &str, input: &ItemInput) -> WResult<ItemSummary> {
    with_app(|app| {
        let id: [u8; 16] = hex_decode(id_hex)?
            .try_into()
            .map_err(|_| WasmError::NoItem)?;
        let (session, mut ctx) = open_vault(app)?;
        if !session.items.iter().any(|i| *i.id() == id) {
            return Err(WasmError::NoItem);
        }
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

// ----- tests (native target; the wasm wrappers are exercised by the
// extension's Playwright E2E) -----

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::*;

    fn test_password() -> String {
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
        let init = init_inner(&test_password()).expect("init");
        assert!(has_account_inner());
        let status = unlock_inner(&test_password(), &init.secret_key).expect("unlock");
        assert!(status.unlocked);
        set_device_seed_inner(&init.device_seed).expect("seed");
        assert!(unlock_inner(&test_password(), &init.secret_key).is_err()); // already unlocked

        let added = add_item_inner(&login_input("Demo Bank", &test_password())).expect("add");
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
        assert_eq!(revealed, test_password());

        let search = search_items_inner("demo").expect("search");
        assert_eq!(search.len(), 1);
        assert!(search_items_inner("nope").unwrap().is_empty());

        delete_item_inner(&added.id).expect("delete");
        assert!(list_items_inner().unwrap().is_empty());

        // Store snapshot round-trips through export/import.
        let snap = export_store_inner().expect("export");
        lock_inner().expect("lock");
        import_store_inner(&snap).expect("import");
        let status = unlock_inner(&test_password(), &init.secret_key).expect("unlock2");
        assert!(status.unlocked);
        assert!(list_items_inner().unwrap().is_empty());
    }

    #[test]
    fn wrong_password_is_rejected() {
        let init = init_inner(&test_password()).expect("init");
        lock_inner().ok();
        let bad = ["no"; 6].join("-");
        assert!(unlock_inner(&bad, &init.secret_key).is_err());
    }

    #[test]
    fn totp_generator_and_import_work() {
        let init = init_inner(&test_password()).expect("init");
        unlock_inner(&test_password(), &init.secret_key).expect("unlock");
        set_device_seed_inner(&init.device_seed).expect("seed");
        let mut input = login_input("OTP demo", &test_password());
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
            test_password()
        );
        let report = import_items_inner("csv", &csv).expect("import");
        assert_eq!(report.imported, 1);
        assert_eq!(report.skipped, 0);
        assert_eq!(list_items_inner().unwrap().len(), 2);
    }
}
