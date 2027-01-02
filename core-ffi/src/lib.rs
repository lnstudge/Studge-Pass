#![forbid(unsafe_code)]

//! UniFFI bindings of studge-core for the Android app (Phase 13a, D-1301).
//!
//! One [`VaultClient`] object owns the app state (encrypted [`MemoryStore`]
//! plus the unlocked session) behind a mutex; Kotlin holds the object and
//! calls methods on it. Secrets policy mirrors the browser extension
//! (core-wasm): the master password is never stored; the Secret Key and
//! device seed cross the FFI only at `init`/`unlock`/`set_device_seed` and
//! must be kept by the Android side in the OS Keystore; decrypted item
//! fields cross only on explicit `reveal_field`/`totp_code`. Everything
//! secret is Zeroizing in Rust and wiped on `lock`.
//!
//! Persistence: the store is serialised with `export_store` (ciphertext and
//! non-secret metadata only) and the Android side writes it to app-private
//! storage; `import_store` restores it on start.

use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use studge_core::account::{create_account, unlock as unlock_account, UnlockedAccount};
use studge_core::crypto::keys::AccountKey;
use studge_core::crypto::secret_key::SecretKey;
use studge_core::crypto::signing::{SigningKeyPair, Timestamp};
use studge_core::health::sites::{verify_dataset, SiteDataset, SITES_SIGNING_PUBLIC_KEY};
use studge_core::health::HealthContext;
use studge_core::oplog::head::VaultHead;
use studge_core::oplog::materialise;
use studge_core::oplog::op::{Op, OpKind, StoredOp};
use studge_core::oplog::Dag;
use studge_core::storage::{LocalStore, MemoryStore};
use studge_core::sync::SyncStateRecord;
use studge_core::vault::items::{Item, ItemKind, UrlMatch};
use studge_core::vault::matching;
use studge_core::vault::templates::template;
use zeroize::Zeroizing;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Result<Vec<u8>, FfiError> {
    if !s.len().is_multiple_of(2) {
        return Err(FfiError::Internal);
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| FfiError::Internal))
        .collect()
}

fn now_unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 1.5: only an explicit resolve op may end a conflict (SPEC 6.6). A plain
/// update or delete on a conflicted item would silently pick a side, so every
/// client refuses it with a clear error.
fn reject_if_conflicted(ctx: &VaultCtx, id: &[u8; 16]) -> FResult<()> {
    let materialised = materialise(&ctx.dag, &ctx.ring).map_err(FfiError::from)?;
    if materialised.is_conflicted(id) {
        return Err(FfiError::ItemConflicted);
    }
    Ok(())
}

fn now_ts() -> Result<Timestamp, FfiError> {
    Timestamp::from_unix_seconds(now_unix_seconds() as i64).map_err(FfiError::from)
}

/// The signed site-capability dataset embedded in the binary, verified on
/// load against the project public key — the same pattern as desktop
/// (dev key until the Phase 15 key swap, D-1002). Hard error on tamper.
fn embedded_sites() -> FResult<SiteDataset> {
    let bytes = include_bytes!("../../core/data/sites-v1.json");
    verify_dataset(bytes, &SITES_SIGNING_PUBLIC_KEY).map_err(|_| FfiError::Internal)
}

/// Errors crossing the FFI. Display messages are static and secret-free.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum FfiError {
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
    /// 1.5: the item has unresolved conflicting versions; only an explicit
    /// resolve op may end the conflict, so plain edits are refused.
    #[error("item has unresolved conflicting versions; resolve the conflict first")]
    ItemConflicted,
    /// 1.7: an op failed DAG verification — never stored, never silent.
    #[error("an op failed verification and was not stored")]
    OpRejected,
    /// S3 B1 (2026-12-30c): the write was prepared from history that has
    /// since been replaced (a restore) — the store guard refused it and
    /// wrote nothing.
    #[error("the vault changed while this write was being prepared; retry the action")]
    VaultChangedUnderneath,
    #[error("internal error")]
    Internal,
}

impl From<studge_core::CoreError> for FfiError {
    fn from(error: studge_core::CoreError) -> Self {
        // CoreError's Display never contains secret material, but the FFI
        // error messages stay static so nothing can leak through them.
        match error {
            studge_core::CoreError::UnknownParent => FfiError::VaultChangedUnderneath,
            _ => FfiError::Internal,
        }
    }
}

impl From<studge_core::crypto::CryptoError> for FfiError {
    fn from(_: studge_core::crypto::CryptoError) -> Self {
        FfiError::Internal
    }
}

type FResult<T> = Result<T, FfiError>;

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

// ----- exported records -----

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct StatusView {
    pub configured: bool,
    pub unlocked: bool,
    pub account_id: Option<String>,
    pub vault_id: Option<String>,
    pub item_count: u32,
    /// 1.7: ops that failed verification on load (kept on disk).
    pub rejected_ops: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct ItemSummary {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub username: String,
    pub favourite: bool,
    pub has_totp: bool,
    pub urls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct ItemFieldView {
    pub name: String,
    pub label: String,
    pub secret: bool,
    /// None for secret fields: values cross only via `reveal_field`.
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct ItemView {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub favourite: bool,
    pub tags: Vec<String>,
    pub urls: Vec<String>,
    pub fields: Vec<ItemFieldView>,
    pub custom: Vec<ItemFieldView>,
    pub has_totp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct FieldEntry {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct ItemInput {
    pub kind: String,
    pub fields: Vec<FieldEntry>,
    pub urls: Vec<String>,
    pub tags: Vec<String>,
    pub favourite: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct InitView {
    pub account_id: String,
    /// Shown once; the Android side stores it in the OS Keystore.
    pub secret_key: String,
    /// Shown once; the Android side stores it in the OS Keystore.
    pub device_seed: String,
    pub recovery_kit: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct TotpView {
    pub code: String,
    pub remaining_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct MatchesView {
    pub host: String,
    pub items: Vec<ItemSummary>,
}

/// One item's health flags. Ids and machine names only — never titles,
/// URLs, roots or any secret material (founder rule for the M2 health FFI).
#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct HealthItemView {
    pub item_id: String,
    pub weight: u32,
    pub protection: f64,
    pub findings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct HealthActionView {
    pub item_id: String,
    pub finding: String,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct HealthCountView {
    pub finding: String,
    pub count: u32,
}

/// Health score + flags (SPEC §8). Scores, counts and machine-name flags
/// only; the UI maps item ids to titles via `list_items`.
#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct HealthView {
    pub score: u32,
    pub empty: bool,
    pub counts: Vec<HealthCountView>,
    pub items: Vec<HealthItemView>,
    pub actions: Vec<HealthActionView>,
}

/// One template field, for the editor UI (mirrors desktop `FieldView`).
#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct TemplateFieldView {
    pub name: String,
    pub label: String,
    pub secret: bool,
    pub required: bool,
}

/// An item kind with its field template (mirrors desktop `KindView`).
#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct KindTemplateView {
    pub kind: String,
    pub fields: Vec<TemplateFieldView>,
    pub urls: bool,
    pub custom: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConfigView {
    account_id: String,
    device_id: String,
    vault_id: String,
    identity_public: String,
}

/// One vault-key row in a persistence snapshot (K2). The untagged enum
/// keeps snapshots written before K2 opening: the two-string form carries
/// no key id and imports under `LEGACY_VAULT_KEY_ID`, re-keyed at first
/// unlock.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum VaultKeyEntry {
    Legacy(String, String),
    Keyed(String, String, String),
}

/// Persistence snapshot: ciphertext and non-secret metadata only.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoreSnapshot {
    ops: Vec<(String, String)>,
    heads: Vec<(String, String)>,
    bundles: Vec<(String, String)>,
    /// Wrapped vault keys (K2). See [`VaultKeyEntry`].
    #[serde(default)]
    vault_keys: Vec<VaultKeyEntry>,
    meta: Vec<(String, String)>,
    /// Accepted-op marks (S2-C.6): (vault_id hex, op hash hex). Absent in
    /// snapshots written before A3; the serde default keeps them opening.
    #[serde(default)]
    accepted: Vec<(String, String)>,
    /// Per-vault sync state records (S2-C.1): (vault_id hex, record cbor hex).
    /// Absent in snapshots written before A3; the serde default keeps them
    /// opening.
    #[serde(default)]
    sync_states: Vec<(String, String)>,
}

fn export_store_from(app: &App) -> FResult<String> {
    let store = &app.store;
    let mut ops = Vec::new();
    let mut heads = Vec::new();
    let mut vault_keys = Vec::new();
    let mut accepted = Vec::new();
    let mut sync_states = Vec::new();
    for vid_hex in vault_ids(app)? {
        let vid: [u8; 16] = hex_decode(&vid_hex)?
            .try_into()
            .map_err(|_| FfiError::Internal)?;
        for op in store.list_ops(&vid).map_err(FfiError::from)? {
            ops.push((vid_hex.clone(), hex(&op.to_cbor().map_err(FfiError::from)?)));
        }
        if let Some(head) = store.get_head(&vid).map_err(FfiError::from)? {
            heads.push((
                vid_hex.clone(),
                hex(&head.to_cbor().map_err(FfiError::from)?),
            ));
        }
        for hash in store.list_accepted_ops(&vid).map_err(FfiError::from)? {
            accepted.push((vid_hex.clone(), hex(&hash)));
        }
        if let Some(record) = store.get_sync_state(&vid).map_err(FfiError::from)? {
            sync_states.push((
                vid_hex.clone(),
                hex(&record.to_cbor().map_err(FfiError::from)?),
            ));
        }
        for (key_id, env) in store.list_vault_keys(&vid).map_err(FfiError::from)? {
            vault_keys.push(VaultKeyEntry::Keyed(
                vid_hex.clone(),
                hex(&key_id),
                hex(&env.to_cbor().map_err(FfiError::from)?),
            ));
        }
    }
    let mut bundles = Vec::new();
    if let Some(cfg) = get_config(app)? {
        let aid: [u8; 16] = hex_decode(&cfg.account_id)?
            .try_into()
            .map_err(|_| FfiError::Internal)?;
        if let Some(bundle) = store.get_bundle(&aid).map_err(FfiError::from)? {
            bundles.push((
                cfg.account_id,
                hex(&bundle.to_cbor().map_err(FfiError::from)?),
            ));
        }
    }
    let mut meta = Vec::new();
    for key in ["config", "vault_ids"] {
        if let Some(v) = store.get_meta(key).map_err(FfiError::from)? {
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
    .map_err(|_| FfiError::Internal)
}

fn import_store_into(app: &mut App, json: &str) -> FResult<()> {
    let snap: StoreSnapshot = serde_json::from_str(json).map_err(|_| FfiError::Internal)?;
    let mut store = MemoryStore::new();
    // S3 B1 (2026-12-30c): ops and heads are written per vault through the
    // guarded one-transaction commit — a snapshot whose ops reference
    // missing parents (an orphan) or whose head names missing ops is
    // refused with UnknownParent, and the live store is only swapped on
    // success, so a refused import changes nothing.
    let mut ops_by_vault: std::collections::BTreeMap<[u8; 16], Vec<StoredOp>> =
        std::collections::BTreeMap::new();
    for (_vid_hex, cbor_hex) in &snap.ops {
        let op = StoredOp::from_cbor(&hex_decode(cbor_hex)?).map_err(FfiError::from)?;
        ops_by_vault
            .entry(*op.op().vault_id())
            .or_default()
            .push(op);
    }
    let mut heads_by_vault: std::collections::BTreeMap<[u8; 16], VaultHead> =
        std::collections::BTreeMap::new();
    for (_vid_hex, cbor_hex) in &snap.heads {
        let head = VaultHead::from_cbor(&hex_decode(cbor_hex)?).map_err(FfiError::from)?;
        heads_by_vault.insert(*head.vault_id(), head);
    }
    for (vault_id, ops) in &ops_by_vault {
        store
            .commit_sync_point(vault_id, ops, heads_by_vault.get(vault_id), None, &[])
            .map_err(FfiError::from)?;
    }
    // A head whose vault has no ops in the snapshot still needs its row —
    // put_head's own guard refuses it if its ops are missing.
    for (vault_id, head) in &heads_by_vault {
        if !ops_by_vault.contains_key(vault_id) {
            store.put_head(head).map_err(FfiError::from)?;
        }
    }
    for (vid_hex, hash_hex) in &snap.accepted {
        let vid: [u8; 16] = hex_decode(vid_hex)?
            .try_into()
            .map_err(|_| FfiError::Internal)?;
        let hash: [u8; 32] = hex_decode(hash_hex)?
            .try_into()
            .map_err(|_| FfiError::Internal)?;
        store
            .mark_op_accepted(&vid, &hash)
            .map_err(FfiError::from)?;
    }
    for (vid_hex, cbor_hex) in &snap.sync_states {
        let vid: [u8; 16] = hex_decode(vid_hex)?
            .try_into()
            .map_err(|_| FfiError::Internal)?;
        let record = SyncStateRecord::from_cbor(&hex_decode(cbor_hex)?).map_err(FfiError::from)?;
        store
            .put_sync_state(&vid, &record)
            .map_err(FfiError::from)?;
    }
    for (_aid_hex, cbor_hex) in &snap.bundles {
        let bundle = studge_core::account::AccountBundle::from_cbor(&hex_decode(cbor_hex)?)
            .map_err(FfiError::from)?;
        store.put_bundle(&bundle).map_err(FfiError::from)?;
    }
    for entry in &snap.vault_keys {
        let (vid_hex, key_id_hex, cbor_hex) = match entry {
            VaultKeyEntry::Legacy(vid_hex, cbor_hex) => (vid_hex, None, cbor_hex),
            VaultKeyEntry::Keyed(vid_hex, kid_hex, cbor_hex) => (vid_hex, Some(kid_hex), cbor_hex),
        };
        let vid: [u8; 16] = hex_decode(vid_hex)?
            .try_into()
            .map_err(|_| FfiError::Internal)?;
        let key_id: [u8; 16] = match key_id_hex {
            Some(kid_hex) => hex_decode(kid_hex)?
                .try_into()
                .map_err(|_| FfiError::Internal)?,
            None => studge_core::storage::LEGACY_VAULT_KEY_ID,
        };
        let env = studge_core::crypto::aead::Envelope::from_cbor(&hex_decode(cbor_hex)?)
            .map_err(FfiError::from)?;
        store
            .put_vault_key(&vid, &key_id, &env)
            .map_err(FfiError::from)?;
    }
    for (key, value_hex) in &snap.meta {
        if key == studge_core::storage::META_SCHEMA_VERSION {
            continue; // MemoryStore::new already records the current schema.
        }
        store
            .put_meta(key, &hex_decode(value_hex)?)
            .map_err(FfiError::from)?;
    }
    app.store = store;
    app.session = None;
    Ok(())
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

// ----- persistence helpers -----

fn vault_ids(app: &App) -> FResult<Vec<String>> {
    match app.store.get_meta("vault_ids").map_err(FfiError::from)? {
        Some(bytes) => serde_json::from_slice(&bytes).map_err(|_| FfiError::Internal),
        None => Ok(Vec::new()),
    }
}

fn get_config(app: &App) -> FResult<Option<ConfigView>> {
    match app.store.get_meta("config").map_err(FfiError::from)? {
        Some(bytes) => {
            let text = String::from_utf8(bytes).map_err(|_| FfiError::Internal)?;
            serde_json::from_str(&text)
                .map_err(|_| FfiError::Internal)
                .map(Some)
        }
        None => Ok(None),
    }
}

fn put_config(app: &mut App, cfg: &ConfigView) -> FResult<()> {
    let text = serde_json::to_string(cfg).map_err(|_| FfiError::Internal)?;
    app.store
        .put_meta("config", text.as_bytes())
        .map_err(FfiError::from)?;
    let mut ids = vault_ids(app)?;
    if !ids.contains(&cfg.vault_id) {
        ids.push(cfg.vault_id.clone());
        let bytes = serde_json::to_vec(&ids).map_err(|_| FfiError::Internal)?;
        app.store
            .put_meta("vault_ids", &bytes)
            .map_err(FfiError::from)?;
    }
    Ok(())
}

// ----- vault context -----

struct VaultCtx {
    vault_id: [u8; 16],
    ring: studge_core::oplog::VaultKeyRing,
    devices: studge_core::oplog::devices::DeviceRegistry,
    dag: Dag,
}

/// The client object Kotlin holds. All methods take `&self`; the state
/// lives behind a mutex and is wiped on `lock`.
#[derive(uniffi::Object)]
pub struct VaultClient {
    app: Mutex<App>,
}

impl VaultClient {
    fn with_app<R>(&self, f: impl FnOnce(&mut App) -> FResult<R>) -> FResult<R> {
        let mut guard = self.app.lock().map_err(|_| FfiError::Internal)?;
        f(&mut guard)
    }

    fn with_session<R>(&self, f: impl FnOnce(&Session) -> FResult<R>) -> FResult<R> {
        self.with_app(|app| {
            let session = app.session.as_ref().ok_or(FfiError::Locked)?;
            f(session)
        })
    }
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
) -> FResult<(Dag, usize)> {
    let accepted: std::collections::BTreeSet<studge_core::oplog::op::OpHash> = store
        .list_accepted_ops(&vault_id)
        .map_err(FfiError::from)?
        .into_iter()
        .collect();
    let mut dag = Dag::new(vault_id);
    let mut rejected = 0usize;
    let ops = store.list_ops(&vault_id).map_err(FfiError::from)?;
    for op in ops {
        let hash = op.hash().map_err(FfiError::from)?;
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
                        .map_err(FfiError::from)?;
                }
            }
            Err(_) => rejected += 1,
        }
    }
    Ok((dag, rejected))
}

fn open_vault(app: &mut App) -> FResult<(Session, VaultCtx)> {
    let session = app.session.as_ref().ok_or(FfiError::Locked)?;
    let cfg = get_config(app)?.ok_or(FfiError::NoAccount)?;
    let aid: [u8; 16] = hex_decode(&cfg.account_id)?
        .try_into()
        .map_err(|_| FfiError::Internal)?;
    let bundle = app
        .store
        .get_bundle(&aid)
        .map_err(FfiError::from)?
        .ok_or(FfiError::NoAccount)?;
    let account_key = session.account_key();
    let devices = studge_core::account::device_registry_from_bundle(&account_key, &bundle)
        .map_err(FfiError::from)?;
    let vault_id = session.vault_id;
    let (dag, rejected_ops) = load_dag(&mut app.store, vault_id, &devices)?;
    // K2: load every stored vault key (verified against its key id); each
    // op opens with the key it names.
    let ring =
        studge_core::oplog::load_vault_keyring(&mut app.store, &account_key, &vault_id, &dag)
            .map_err(FfiError::from)?;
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

fn refresh_items(app: &mut App, ctx: &VaultCtx) -> FResult<()> {
    let materialised = materialise(&ctx.dag, &ctx.ring).map_err(FfiError::from)?;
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
) -> FResult<()> {
    let now = now_ts()?;
    let parents = ctx.dag.heads();
    let lamport = ctx.dag.lamport_max() + 1;
    let envelope = Op::seal_payload(
        ctx.ring.write_key().map_err(FfiError::from)?,
        &ctx.vault_id,
        &item_id,
        kind,
        payload,
    )
    .map_err(FfiError::from)?;
    let op_id: [u8; 16] = studge_core::crypto::random::array().map_err(FfiError::from)?;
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
            ctx.ring.write_key().map_err(FfiError::from)?,
            &ctx.vault_id,
        ),
    )
    .map_err(FfiError::from)?
    .sign(&device_key)
    .map_err(FfiError::from)?;
    // 1.7: verify first, then store — an op the DAG refuses never reaches
    // the store, and the caller gets a specific error.
    ctx.dag
        .add(stored.clone(), &ctx.devices)
        .map_err(|_| FfiError::OpRejected)?;
    let hash = stored.hash().map_err(FfiError::from)?;
    let head = VaultHead::create(
        &device_key,
        ctx.vault_id,
        session.device_id,
        ctx.dag.heads(),
        ctx.dag.len() as u64,
        ctx.dag.lamport_max(),
        now,
    )
    .map_err(FfiError::from)?;
    // S3 B1 (2026-12-30c): op, acceptance mark and head in ONE guarded
    // transaction — a write prepared from replaced history is refused with a
    // clear error and writes nothing.
    app.store
        .commit_sync_point(&ctx.vault_id, &[stored], Some(&head), None, &[hash])
        .map_err(FfiError::from)?;
    refresh_items(app, ctx)
}

fn build_item(input: &ItemInput, vault_id: [u8; 16], id: [u8; 16]) -> FResult<Item> {
    let now = now_ts()?;
    let kind = ItemKind::parse(&input.kind).map_err(FfiError::from)?;
    let mut item = Item::new(id, vault_id, kind, now.clone()).map_err(FfiError::from)?;
    for f in &input.fields {
        item.set_field(&f.name, &f.value, &now)
            .map_err(FfiError::from)?;
    }
    for url in &input.urls {
        item.add_url(url, UrlMatch::ExactHost, &now)
            .map_err(FfiError::from)?;
    }
    item.set_tags(input.tags.clone(), &now)
        .map_err(FfiError::from)?;
    item.set_favourite(input.favourite, &now);
    Ok(item)
}

/// Apply an editor input on top of an existing item (founder decision, 13a
/// M2): editing preserves what the input does not mention — per-field secret
/// history (the health "old password" signal reads it), custom fields,
/// linked passkeys, URL match rules and `created_at`. A rebuild-from-scratch
/// would silently drop all of those (desktop's `update_item` still does; see
/// the follow-up issue linked in PROGRESS.md).
///
/// Semantics: every template field is replaced by the input value; an empty
/// or absent value removes the field (required fields may not be removed);
/// unknown field names and kind changes are rejected, never silently
/// re-interpreted. Custom fields and linked passkeys are preserved untouched
/// — they are not editable through this path.
fn apply_update(existing: &Item, input: &ItemInput, now: &Timestamp) -> FResult<Item> {
    let input_kind = ItemKind::parse(&input.kind).map_err(FfiError::from)?;
    if input_kind != existing.kind() {
        // A kind change would orphan fields; the editor never offers one.
        return Err(FfiError::Internal);
    }
    let specs = template(existing.kind()).fields;
    for entry in &input.fields {
        if !specs.iter().any(|s| s.name == entry.name.as_str()) {
            return Err(FfiError::Internal);
        }
    }
    let mut item = existing.clone();
    for spec in specs {
        match input.fields.iter().find(|f| f.name.as_str() == spec.name) {
            Some(entry) if !entry.value.is_empty() => {
                item.set_field(spec.name, &entry.value, now)
                    .map_err(FfiError::from)?;
            }
            _ => {
                if item.field(spec.name).is_none() {
                    continue;
                }
                if spec.required {
                    return Err(FfiError::Internal);
                }
                item.clear_field(spec.name, now).map_err(FfiError::from)?;
            }
        }
    }
    // Replace the URL list, keeping the match rule of any URL whose text is
    // unchanged; new URLs default to ExactHost.
    let rules: Vec<(String, UrlMatch)> = item
        .urls()
        .iter()
        .map(|u| (u.url().to_string(), u.match_rule()))
        .collect();
    let urls: Vec<(String, UrlMatch)> = input
        .urls
        .iter()
        .map(|u| {
            let rule = rules
                .iter()
                .find(|(existing_url, _)| existing_url == u)
                .map(|(_, r)| *r)
                .unwrap_or(UrlMatch::ExactHost);
            (u.clone(), rule)
        })
        .collect();
    item.set_urls(urls, now).map_err(FfiError::from)?;
    item.set_tags(input.tags.clone(), now)
        .map_err(FfiError::from)?;
    item.set_favourite(input.favourite, now);
    Ok(item)
}

#[uniffi::export]
fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// All item kinds with their field templates, so editors render exactly the
/// fields core defines — core stays the single source of truth and no
/// template knowledge is duplicated in clients (mirrors desktop
/// `templates()`).
#[uniffi::export]
fn templates() -> Vec<KindTemplateView> {
    ItemKind::ALL
        .iter()
        .map(|kind| {
            let t = template(*kind);
            KindTemplateView {
                kind: kind.as_str().to_string(),
                fields: t
                    .fields
                    .iter()
                    .map(|f| TemplateFieldView {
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

#[uniffi::export]
impl VaultClient {
    #[uniffi::constructor]
    fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            app: Mutex::new(App {
                store: MemoryStore::new(),
                session: None,
            }),
        })
    }

    /// Restore a store previously produced by `export_store`.
    fn import_store(&self, json: String) -> FResult<()> {
        self.with_app(|app| import_store_into(app, &json))
    }

    /// Serialise the whole store (ciphertext + non-secret meta only) for the
    /// Android side to persist in app-private storage.
    fn export_store(&self) -> FResult<String> {
        self.with_app(|app| export_store_from(app))
    }

    fn has_account(&self) -> bool {
        self.with_app(|app| Ok(get_config(app)?.is_some()))
            .unwrap_or(false)
    }

    /// Create the account, device and vault. Returns the Secret Key and
    /// device seed once — the Android side persists them in the OS Keystore.
    fn init(&self, password: String) -> FResult<InitView> {
        if password.is_empty() {
            return Err(FfiError::WrongCredentials);
        }
        self.with_app(|app| {
            if get_config(app)?.is_some() {
                return Err(FfiError::Internal);
            }
            let (mut bundle, secret_key, kit) =
                create_account(&password).map_err(FfiError::from)?;
            let device_seed: [u8; 32] =
                studge_core::crypto::random::array().map_err(FfiError::from)?;
            let device_key = SigningKeyPair::from_seed(device_seed);
            let device_id: [u8; 16] =
                studge_core::crypto::random::array().map_err(FfiError::from)?;
            let now = now_ts()?;
            let mut account: UnlockedAccount = unlock_account(&password, &secret_key, &bundle)
                .map_err(|_| FfiError::WrongCredentials)?;
            let _cert = account
                .certify_device(device_id, device_key.public_bytes(), &now)
                .map_err(FfiError::from)?;
            let (vault_id, vk, vk_env) = account.create_vault().map_err(FfiError::from)?;
            bundle = account.seal().map_err(FfiError::from)?;

            app.store.put_bundle(&bundle).map_err(FfiError::from)?;
            app.store
                .put_vault_key(
                    &vault_id,
                    &studge_core::crypto::keys::vault_key_id(&vk, &vault_id),
                    &vk_env,
                )
                .map_err(FfiError::from)?;
            let account_id_hex = hex(bundle.account_id());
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

    /// Unlock with the master password and the Secret Key (supplied by the
    /// Android side from the OS Keystore). Loads and decrypts the vault.
    fn unlock(&self, password: String, secret_key_hex: String) -> FResult<StatusView> {
        self.with_app(|app| {
            if app.session.is_some() {
                return Err(FfiError::AlreadyUnlocked);
            }
            let cfg = get_config(app)?.ok_or(FfiError::NoAccount)?;
            let aid: [u8; 16] = hex_decode(&cfg.account_id)?
                .try_into()
                .map_err(|_| FfiError::Internal)?;
            let vid: [u8; 16] = hex_decode(&cfg.vault_id)?
                .try_into()
                .map_err(|_| FfiError::Internal)?;
            let device_id: [u8; 16] = hex_decode(&cfg.device_id)?
                .try_into()
                .map_err(|_| FfiError::Internal)?;
            let bundle = app
                .store
                .get_bundle(&aid)
                .map_err(FfiError::from)?
                .ok_or(FfiError::NoAccount)?;
            let secret_key =
                SecretKey::decode(&secret_key_hex).map_err(|_| FfiError::WrongCredentials)?;
            let account = unlock_account(&password, &secret_key, &bundle)
                .map_err(|_| FfiError::WrongCredentials)?;
            let account_key = AccountKey::from_bytes(account.account_key_bytes());
            let account_key_bytes = Zeroizing::new(account.account_key_bytes());
            let devices = studge_core::account::device_registry_from_bundle(&account_key, &bundle)
                .map_err(FfiError::from)?;
            let (dag, rejected_ops) = load_dag(&mut app.store, vid, &devices)?;
            // K2: load every stored vault key (verified against its key id).
            let ring =
                studge_core::oplog::load_vault_keyring(&mut app.store, &account_key, &vid, &dag)
                    .map_err(FfiError::from)?;
            let materialised = materialise(&dag, &ring).map_err(FfiError::from)?;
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
            });
            Ok(StatusView {
                configured: true,
                unlocked: true,
                account_id: Some(account_id_hex),
                vault_id: Some(hex(&vid)),
                item_count: app.session.as_ref().map(|s| s.items.len()).unwrap_or(0) as u32,
                rejected_ops: app.session.as_ref().map(|s| s.rejected_ops).unwrap_or(0) as u32,
            })
        })
    }

    /// Supply the per-device signing seed (hex) kept in the OS Keystore.
    /// Must be called right after `unlock` before committing ops.
    fn set_device_seed(&self, seed_hex: String) -> FResult<()> {
        self.with_app(|app| {
            let session = app.session.as_mut().ok_or(FfiError::Locked)?;
            let bytes = hex_decode(&seed_hex)?;
            let seed: [u8; 32] = bytes.try_into().map_err(|_| FfiError::Internal)?;
            session.device_seed = Zeroizing::new(seed);
            Ok(())
        })
    }

    /// Drop the session; all secret material is zeroized.
    fn lock(&self) -> FResult<()> {
        self.with_app(|app| {
            app.session = None;
            Ok(())
        })
    }

    fn status(&self) -> FResult<StatusView> {
        self.with_app(|app| {
            let cfg = get_config(app)?;
            Ok(StatusView {
                configured: cfg.is_some(),
                unlocked: app.session.is_some(),
                account_id: cfg.as_ref().map(|c| c.account_id.clone()),
                vault_id: cfg.as_ref().map(|c| c.vault_id.clone()),
                item_count: app.session.as_ref().map(|s| s.items.len()).unwrap_or(0) as u32,
                rejected_ops: app.session.as_ref().map(|s| s.rejected_ops).unwrap_or(0) as u32,
            })
        })
    }

    /// All item summaries (no secret values).
    fn list_items(&self) -> FResult<Vec<ItemSummary>> {
        self.with_session(|s| Ok(s.items.iter().map(summary_of).collect()))
    }

    fn search_items(&self, query: String) -> FResult<Vec<ItemSummary>> {
        self.with_session(|s| {
            let q = query.to_ascii_lowercase();
            let hits: Vec<ItemSummary> = s
                .items
                .iter()
                .filter(|i| {
                    if q.is_empty() {
                        return true;
                    }
                    let hay = format!(
                        "{} {} {}",
                        i.field("title").unwrap_or(""),
                        i.field("username").unwrap_or(""),
                        i.urls()
                            .iter()
                            .map(|u| u.url())
                            .collect::<Vec<_>>()
                            .join(" ")
                    )
                    .to_ascii_lowercase();
                    hay.contains(&q)
                })
                .map(summary_of)
                .collect();
            Ok(hits)
        })
    }

    /// Items whose URL entries match `page_url` (PSL-aware, exact-host
    /// default), plus the page host for display. Phishing rule: a caller only
    /// ever gets items for its own origin (SPEC §12.3, R-1301).
    fn matches_for_url(&self, page_url: String) -> FResult<MatchesView> {
        self.with_session(|s| {
            let matched = matching::matching_items(&s.items, &page_url).map_err(FfiError::from)?;
            let host = matching::host_of(&page_url).unwrap_or_default();
            Ok(MatchesView {
                host,
                items: matched.iter().map(|i| summary_of(i)).collect(),
            })
        })
    }

    fn item_view(&self, id_hex: String) -> FResult<ItemView> {
        self.with_session(|s| {
            let id: [u8; 16] = hex_decode(&id_hex)?
                .try_into()
                .map_err(|_| FfiError::NoItem)?;
            let item = s
                .items
                .iter()
                .find(|i| *i.id() == id)
                .ok_or(FfiError::NoItem)?;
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
                .collect::<Vec<_>>();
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
                .collect::<Vec<_>>();
            Ok(ItemView {
                id: hex(item.id()),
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

    /// One-shot secret reveal. The value crosses the FFI only here (and in
    /// `totp_code`); the caller must clear it from Kotlin state promptly.
    fn reveal_field(&self, id_hex: String, field: String) -> FResult<String> {
        self.with_session(|s| {
            let id: [u8; 16] = hex_decode(&id_hex)?
                .try_into()
                .map_err(|_| FfiError::NoItem)?;
            let item = s
                .items
                .iter()
                .find(|i| *i.id() == id)
                .ok_or(FfiError::NoItem)?;
            item.field(&field)
                .map(|v| v.to_string())
                .ok_or(FfiError::NoField)
        })
    }

    fn add_item(&self, input: ItemInput) -> FResult<ItemSummary> {
        self.with_app(|app| {
            let (session, mut ctx) = open_vault(app)?;
            let item_id: [u8; 16] = studge_core::crypto::random::array().map_err(FfiError::from)?;
            let item = build_item(&input, ctx.vault_id, item_id)?;
            let payload = item.to_payload_bytes().map_err(FfiError::from)?;
            commit_op(app, &mut ctx, &session, OpKind::Create, item_id, &payload)?;
            app.session
                .as_ref()
                .and_then(|s| s.items.iter().find(|i| *i.id() == item_id).map(summary_of))
                .ok_or(FfiError::Internal)
        })
    }

    /// `update_item`: apply the editor input on top of the existing item
    /// ([`apply_update`] — history, custom fields, passkeys and match rules
    /// are preserved) and commit an Update op on the same item id.
    fn update_item(&self, id_hex: String, input: ItemInput) -> FResult<ItemSummary> {
        self.with_app(|app| {
            let id: [u8; 16] = hex_decode(&id_hex)?
                .try_into()
                .map_err(|_| FfiError::NoItem)?;
            let (session, mut ctx) = open_vault(app)?;
            let existing = session
                .items
                .iter()
                .find(|i| *i.id() == id)
                .ok_or(FfiError::NoItem)?;
            reject_if_conflicted(&ctx, &id)?;
            let now = now_ts()?;
            let item = apply_update(existing, &input, &now)?;
            let payload = item.to_payload_bytes().map_err(FfiError::from)?;
            commit_op(app, &mut ctx, &session, OpKind::Update, id, &payload)?;
            app.session
                .as_ref()
                .and_then(|s| s.items.iter().find(|i| *i.id() == id).map(summary_of))
                .ok_or(FfiError::Internal)
        })
    }

    fn delete_item(&self, id_hex: String) -> FResult<()> {
        self.with_app(|app| {
            let id: [u8; 16] = hex_decode(&id_hex)?
                .try_into()
                .map_err(|_| FfiError::NoItem)?;
            let (session, mut ctx) = open_vault(app)?;
            if !session.items.iter().any(|i| *i.id() == id) {
                return Err(FfiError::NoItem);
            }
            reject_if_conflicted(&ctx, &id)?;
            commit_op(app, &mut ctx, &session, OpKind::Delete, id, &[])
        })
    }

    fn generate_password(&self, length: u32, symbols: bool) -> FResult<String> {
        let options = studge_core::generate::PasswordOptions {
            length: (length as usize).clamp(8, 128),
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols,
            exclude_ambiguous: true,
        };
        Ok(studge_core::generate::generate_password(&options)
            .map_err(FfiError::from)?
            .to_string())
    }

    fn totp_code(&self, id_hex: String) -> FResult<TotpView> {
        self.with_session(|s| {
            let id: [u8; 16] = hex_decode(&id_hex)?
                .try_into()
                .map_err(|_| FfiError::NoItem)?;
            let item = s
                .items
                .iter()
                .find(|i| *i.id() == id)
                .ok_or(FfiError::NoItem)?;
            let Some(uri) = item.field("totp") else {
                return Err(FfiError::NoField);
            };
            let totp = studge_core::totp::TotpConfig::from_field(uri).map_err(FfiError::from)?;
            let now = now_unix_seconds();
            let code = totp.code_at(now).map_err(FfiError::from)?;
            Ok(TotpView {
                code: code.to_string(),
                remaining_seconds: totp.step() - (now % totp.step()),
            })
        })
    }

    /// Health score + per-item flags (SPEC §8, Phase 10 rules). Scores,
    /// counts and machine-name flags only — no titles, URLs, roots or any
    /// secret material cross the FFI. HIBP is off (empty breached set; the
    /// network lookup is not linked into this cdylib — see the Android sync
    /// issue); the offline dictionary check inside core still applies. The
    /// signed sites dataset is verified on every call.
    fn health_report(&self) -> FResult<HealthView> {
        self.with_session(|s| {
            let ctx = HealthContext::new().map_err(FfiError::from)?;
            let sites = embedded_sites()?;
            let now = now_ts()?;
            let report = studge_core::health::report(
                &ctx,
                &s.items,
                &now,
                Some(&sites),
                &std::collections::BTreeSet::new(),
            )
            .map_err(FfiError::from)?;
            Ok(HealthView {
                score: report.score,
                empty: report.empty,
                counts: report
                    .counts
                    .iter()
                    .map(|(k, v)| HealthCountView {
                        finding: k.to_string(),
                        count: *v as u32,
                    })
                    .collect(),
                items: report
                    .items
                    .iter()
                    .map(|i| HealthItemView {
                        item_id: i.item_id.clone(),
                        weight: i.weight,
                        protection: i.protection,
                        findings: i.findings.iter().map(|f| f.as_str().to_string()).collect(),
                    })
                    .collect(),
                actions: report
                    .actions
                    .iter()
                    .map(|a| HealthActionView {
                        item_id: a.item_id.clone(),
                        finding: a.finding.as_str().to_string(),
                        action: a.action.as_str().to_string(),
                    })
                    .collect(),
            })
        })
    }
}

uniffi::setup_scaffolding!();

#[cfg(test)]
mod tests {
    use super::*;

    /// Test-only password, built at run time so no credential literal
    /// appears in the source (CodeQL). Not a real password.
    fn demo_value() -> String {
        ["pw"; 6].join("-")
    }

    fn wrong_value() -> String {
        ["nope"; 4].join("-")
    }

    fn field(name: &str, value: &str) -> FieldEntry {
        FieldEntry {
            name: name.to_string(),
            value: value.to_string(),
        }
    }

    fn login_input(title: &str, password: &str) -> ItemInput {
        ItemInput {
            kind: "login".to_string(),
            fields: vec![
                field("title", title),
                field("username", "demo.user"),
                field("password", password),
            ],
            urls: vec!["https://bank.example/login".to_string()],
            tags: vec![],
            favourite: false,
        }
    }

    fn unlocked_client() -> (std::sync::Arc<VaultClient>, InitView) {
        let client = VaultClient::new();
        let init = client.init(demo_value()).expect("init");
        let status = client
            .unlock(demo_value(), init.secret_key.clone())
            .expect("unlock");
        assert!(status.unlocked && status.configured);
        client
            .set_device_seed(init.device_seed.clone())
            .expect("seed");
        (client, init)
    }

    #[test]
    fn init_unlock_crud_lock_roundtrip() {
        let client = VaultClient::new();
        assert!(!client.has_account());
        let status = client.status().expect("status");
        assert!(!status.configured && !status.unlocked);
        assert!(client.list_items().is_err()); // locked

        let init = client.init(demo_value()).expect("init");
        assert!(client.has_account());
        assert!(!init.secret_key.is_empty());
        assert!(init.recovery_kit.contains("secret key:"));

        let status = client
            .unlock(demo_value(), init.secret_key.clone())
            .expect("unlock");
        assert!(status.unlocked && status.configured);
        assert_eq!(
            client
                .unlock(demo_value(), init.secret_key.clone())
                .unwrap_err(),
            FfiError::AlreadyUnlocked
        );
        client
            .set_device_seed(init.device_seed.clone())
            .expect("seed");

        let added = client
            .add_item(login_input("Demo Bank", &demo_value()))
            .expect("add");
        assert_eq!(added.title, "Demo Bank");
        assert_eq!(client.list_items().expect("list").len(), 1);

        // Origin matching: own origin matches, suffix confusion and scheme
        // downgrade must not (R-1301 phishing rule).
        let m = client
            .matches_for_url("https://bank.example/login".to_string())
            .expect("matches");
        assert_eq!(m.items.len(), 1);
        assert_eq!(m.host, "bank.example");
        let evil = client
            .matches_for_url("https://bank.example.evil.io/".to_string())
            .expect("matches");
        assert!(evil.items.is_empty());
        let http = client
            .matches_for_url("http://bank.example/login".to_string())
            .expect("matches");
        assert!(http.items.is_empty());

        // Secret fields stay redacted in the view; reveal is explicit.
        let view = client.item_view(added.id.clone()).expect("view");
        let pw_field = view
            .fields
            .iter()
            .find(|f| f.name == "password")
            .expect("password field");
        assert!(pw_field.secret);
        assert_eq!(pw_field.value, None);
        let title_field = view
            .fields
            .iter()
            .find(|f| f.name == "title")
            .expect("title field");
        assert_eq!(title_field.value.as_deref(), Some("Demo Bank"));

        let revealed = client
            .reveal_field(added.id.clone(), "password".to_string())
            .expect("reveal");
        assert_eq!(revealed, demo_value());
        assert_eq!(
            client
                .reveal_field(added.id.clone(), "nope".to_string())
                .unwrap_err(),
            FfiError::NoField
        );

        assert_eq!(
            client
                .search_items("demo".to_string())
                .expect("search")
                .len(),
            1
        );
        assert!(client
            .search_items("nope".to_string())
            .expect("search")
            .is_empty());

        let updated = client
            .update_item(added.id.clone(), login_input("Demo Bank 2", &demo_value()))
            .expect("update");
        assert_eq!(updated.title, "Demo Bank 2");

        client.delete_item(added.id.clone()).expect("delete");
        assert!(client.list_items().expect("list").is_empty());
        assert_eq!(
            client.delete_item(added.id.clone()).unwrap_err(),
            FfiError::NoItem
        );

        // Store snapshot round-trips through export/import on a fresh client.
        let snap = client.export_store().expect("export");
        client.lock().expect("lock");
        assert!(client.list_items().is_err()); // locked again
        let status = client.status().expect("status");
        assert!(status.configured && !status.unlocked);

        let fresh = VaultClient::new();
        assert!(!fresh.has_account());
        fresh.import_store(snap).expect("import");
        assert!(fresh.has_account());
        let status = fresh
            .unlock(demo_value(), init.secret_key.clone())
            .expect("unlock2");
        assert!(status.unlocked);
        fresh
            .set_device_seed(init.device_seed.clone())
            .expect("seed2");
        assert!(fresh.list_items().expect("list").is_empty());
    }

    /// A3 (founder): the snapshot must carry the accepted-op marks and the
    /// sync state, or a restart silently drops them. Real export, a NEW
    /// client object, a real import.
    #[test]
    fn snapshot_preserves_acceptance_marks_and_sync_state() {
        let (client, init) = unlocked_client();
        client
            .add_item(login_input("Demo Bank", &demo_value()))
            .expect("add");
        let (vault_id, expected_marks, expected) = client
            .with_app(|app| {
                let vault_id = app.session.as_ref().ok_or(FfiError::Locked)?.vault_id;
                let ops = app.store.list_ops(&vault_id).map_err(FfiError::from)?;
                let head = app.store.get_head(&vault_id).map_err(FfiError::from)?;
                let marks = app
                    .store
                    .list_accepted_ops(&vault_id)
                    .map_err(FfiError::from)?;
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
                    .map_err(FfiError::from)?;
                Ok((vault_id, marks, record))
            })
            .expect("setup");
        assert!(!expected_marks.is_empty(), "commit marked the ops accepted");

        let snap = client.export_store().expect("export");
        let fresh = VaultClient::new();
        fresh.import_store(snap).expect("import");
        let (marks2, record2) = fresh
            .with_app(|app| {
                let marks = app
                    .store
                    .list_accepted_ops(&vault_id)
                    .map_err(FfiError::from)?;
                let record = app
                    .store
                    .get_sync_state(&vault_id)
                    .map_err(FfiError::from)?;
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

        // The new client object unlocks and reads the item.
        fresh
            .unlock(demo_value(), init.secret_key.clone())
            .expect("unlock2");
        fresh
            .set_device_seed(init.device_seed.clone())
            .expect("seed2");
        assert_eq!(fresh.list_items().expect("list").len(), 1);
    }

    /// A3 (founder): an op accepted before its device was removed must still
    /// load after a real export -> NEW store -> import -> reopen. Without
    /// the marks in the snapshot the reopen re-judges the op by revocation
    /// time and drops it.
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
        let identity = SigningKeyPair::from_seed([11u8; 32]);
        let device_a = SigningKeyPair::from_seed([12u8; 32]);
        let account = [0xB1u8; 16];
        let vault = [0x42u8; 16];
        let item = [0x43u8; 16];
        let id_a = [0x1Au8; 16];
        let vk = VaultKey::from_bytes([13u8; 32]);

        let mut registry = DeviceRegistry::new(account, identity.public_bytes());
        let cert =
            DeviceCertificate::create(&identity, account, id_a, device_a.public_bytes(), ts(500))
                .expect("cert");
        registry.certify(&cert, &ts(600)).expect("certify");

        let env = Op::seal_payload(&vk, &vault, &item, OpKind::Create, b"").expect("seal");
        let genesis = Op::new(
            vault,
            [7u8; 16],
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

        let mut app = App {
            store: MemoryStore::new(),
            session: None,
        };
        app.store.put_op(&genesis).expect("put");
        app.store
            .put_meta(
                "vault_ids",
                &serde_json::to_vec(&vec![hex(&vault)]).expect("json"),
            )
            .expect("meta");
        // First load verifies and marks the op accepted.
        let (dag, rejected) = load_dag(&mut app.store, vault, &registry).expect("load");
        assert_eq!((dag.len(), rejected), (1, 0));

        // Device A is removed.
        let mut later = DeviceRegistry::new(account, identity.public_bytes());
        later.certify(&cert, &ts(600)).expect("certify later");
        let revocation =
            DeviceRevocation::create(&identity, account, id_a, ts(500), "test removal")
                .expect("revocation");
        later.revoke(&revocation).expect("revoke");

        // Real export -> a NEW App with an empty store -> real import.
        let snap = export_store_from(&app).expect("export");
        let mut app2 = App {
            store: MemoryStore::new(),
            session: None,
        };
        import_store_into(&mut app2, &snap).expect("import");

        let (dag2, rejected2) = load_dag(&mut app2.store, vault, &later).expect("reopen");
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

    /// A3 (founder): a snapshot written by the code on main (before the
    /// accepted marks and the sync state existed) must still open. The
    /// fixture was produced by main 445e8e1's own export_store (fake demo
    /// data only). Its demo secret key is deliberately NOT committed, so
    /// this proves the old format imports, every record survives, the new
    /// fields read as empty defaults, and a wrong key is refused cleanly.
    #[test]
    fn old_main_snapshot_still_opens() {
        let snap = include_str!("../tests/fixtures/main-old-snapshot.json");
        let fresh = VaultClient::new();
        fresh
            .import_store(snap.to_string())
            .expect("import of a main-era snapshot");
        assert!(fresh.has_account());
        let status = fresh.status().expect("status");
        assert!(status.configured);
        fresh
            .with_app(|app| {
                let ids = vault_ids(app)?;
                assert_eq!(ids.len(), 1, "one vault in the fixture");
                let vid: [u8; 16] = hex_decode(&ids[0])?
                    .try_into()
                    .map_err(|_| FfiError::Internal)?;
                assert!(
                    app.store.list_ops(&vid).map_err(FfiError::from)?.len() >= 3,
                    "the fixture ops survived"
                );
                assert!(app.store.get_head(&vid).map_err(FfiError::from)?.is_some());
                assert!(!app
                    .store
                    .list_vault_keys(&vid)
                    .map_err(FfiError::from)?
                    .is_empty());
                let cfg = get_config(app)?.ok_or(FfiError::NoAccount)?;
                let aid: [u8; 16] = hex_decode(&cfg.account_id)?
                    .try_into()
                    .map_err(|_| FfiError::Internal)?;
                assert!(app
                    .store
                    .get_bundle(&aid)
                    .map_err(FfiError::from)?
                    .is_some());
                // No marks or sync state existed on main: the serde
                // defaults must read as empty, not as an error.
                assert!(app
                    .store
                    .list_accepted_ops(&vid)
                    .map_err(FfiError::from)?
                    .is_empty());
                assert!(app
                    .store
                    .get_sync_state(&vid)
                    .map_err(FfiError::from)?
                    .is_none());
                Ok(())
            })
            .expect("fixture records");
        // A wrong key is refused cleanly (the bundle parsed; no panic).
        assert!(fresh.unlock(demo_value(), wrong_value()).is_err());
    }

    #[test]
    fn wrong_password_is_rejected() {
        let client = VaultClient::new();
        let init = client.init(demo_value()).expect("init");
        assert_eq!(
            client
                .unlock(wrong_value(), init.secret_key.clone())
                .unwrap_err(),
            FfiError::WrongCredentials
        );
        let status = client.status().expect("status");
        assert!(status.configured && !status.unlocked);
        // Bad hex is rejected without panicking.
        assert!(client.unlock(demo_value(), "zz".to_string()).is_err());
    }

    #[test]
    fn totp_and_generator_work() {
        let (client, _init) = unlocked_client();
        let mut input = login_input("OTP demo", &demo_value());
        input.fields.push(field(
            "totp",
            &format!(
                "otpauth://totp/Demo?secret={}&issuer=Demo",
                ["STUDGEDEMO"; 4].concat()
            ),
        ));
        let added = client.add_item(input).expect("add");
        let totp = client.totp_code(added.id.clone()).expect("totp");
        assert_eq!(totp.code.len(), 6);
        assert!(totp.remaining_seconds > 0 && totp.remaining_seconds <= 30);

        let pw = client.generate_password(24, true).expect("gen");
        assert_eq!(pw.len(), 24);
        // Length is clamped to the core's 8..=128 range.
        assert_eq!(client.generate_password(4, false).expect("gen").len(), 8);

        // An item without a totp field reports NoField.
        let plain = client
            .add_item(login_input("Plain", &demo_value()))
            .expect("add");
        assert_eq!(
            client.totp_code(plain.id.clone()).unwrap_err(),
            FfiError::NoField
        );
    }

    #[test]
    fn version_is_nonempty() {
        assert!(!version().is_empty());
    }

    #[test]
    fn apply_update_preserves_history_custom_passkeys_and_match_rules() {
        let now = Timestamp::from_unix_seconds(1_700_000_000).expect("ts");
        let later = Timestamp::from_unix_seconds(1_700_000_100).expect("ts");
        let first_pw = demo_value();
        let second_pw = wrong_value();
        let mut existing =
            Item::new([0x11; 16], [0x22; 16], ItemKind::Login, now.clone()).expect("item");
        existing.set_field("title", "Bank", &now).expect("title");
        existing
            .set_field("username", "demo.user", &now)
            .expect("username");
        existing.set_field("password", &first_pw, &now).expect("pw");
        // An earlier edit already pushed one history entry.
        existing
            .set_field("password", &second_pw, &later)
            .expect("pw2");
        existing
            .add_url("https://bank.example/login", UrlMatch::BaseDomain, &now)
            .expect("url");
        existing
            .add_custom("Recovery hint", "patterned-hint", true, &now)
            .expect("custom");
        existing.add_passkey(&[0xAB; 32], &now).expect("passkey");

        let third_pw = ["pw"; 6].join("-") + "-third";
        let input = ItemInput {
            kind: "login".to_string(),
            fields: vec![
                field("title", "Bank"),
                field("username", "demo.user"),
                field("password", &third_pw),
                field("totp", ""), // not present before: empty is a no-op
                field("notes", ""),
            ],
            urls: vec!["https://bank.example/login".to_string()],
            tags: vec!["finance".to_string()],
            favourite: true,
        };
        let updated = apply_update(&existing, &input, &later).expect("update");

        // History: the value this edit replaced is pushed newest-first and
        // the older entry survives (the health "old password" signal reads
        // this list).
        let history = updated.history("password");
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].value(), second_pw);
        assert_eq!(history[1].value(), first_pw);

        // Custom fields and linked passkeys survive untouched.
        assert_eq!(updated.custom().len(), 1);
        assert_eq!(updated.custom()[0].label(), "Recovery hint");
        assert!(updated.custom()[0].hidden());
        assert_eq!(updated.passkeys().len(), 1);
        assert_eq!(updated.passkeys()[0], vec![0xAB; 32]);

        // created_at and the URL match rule are preserved.
        assert_eq!(updated.created_at().unix_seconds(), now.unix_seconds());
        assert_eq!(updated.urls().len(), 1);
        assert_eq!(updated.urls()[0].match_rule(), UrlMatch::BaseDomain);

        // The edited scalars took effect.
        assert_eq!(updated.field("title"), Some("Bank"));
        assert_eq!(updated.field("password"), Some(third_pw.as_str()));
        assert!(updated.favourite());
        assert_eq!(updated.tags(), vec!["finance"]);
    }

    #[test]
    fn apply_update_rejects_kind_change_unknown_fields_and_required_removal() {
        let now = Timestamp::from_unix_seconds(1_700_000_000).expect("ts");
        let mut existing =
            Item::new([0x11; 16], [0x22; 16], ItemKind::Login, now.clone()).expect("item");
        existing.set_field("title", "Bank", &now).expect("title");
        existing
            .set_field("password", &demo_value(), &now)
            .expect("pw");

        let base = |kind: &str, fields: Vec<FieldEntry>| ItemInput {
            kind: kind.to_string(),
            fields,
            urls: vec![],
            tags: vec![],
            favourite: false,
        };

        // A kind change is rejected, never silently re-interpreted.
        let kind_change = base("card", vec![field("title", "Bank")]);
        assert_eq!(
            apply_update(&existing, &kind_change, &now).unwrap_err(),
            FfiError::Internal
        );

        // Unknown field names are rejected (custom fields stay read-only
        // through this path rather than being dropped or overwritten).
        let unknown = base("login", vec![field("title", "Bank"), field("bogus", "x")]);
        assert_eq!(
            apply_update(&existing, &unknown, &now).unwrap_err(),
            FfiError::Internal
        );

        // The required title may not be removed — empty or absent alike.
        let empty_title = base(
            "login",
            vec![field("title", ""), field("password", &demo_value())],
        );
        assert_eq!(
            apply_update(&existing, &empty_title, &now).unwrap_err(),
            FfiError::Internal
        );
        let absent_title = base("login", vec![field("password", &demo_value())]);
        assert_eq!(
            apply_update(&existing, &absent_title, &now).unwrap_err(),
            FfiError::Internal
        );

        // An unknown kind string is rejected as well.
        let bad_kind = base("not-a-kind", vec![field("title", "Bank")]);
        assert_eq!(
            apply_update(&existing, &bad_kind, &now).unwrap_err(),
            FfiError::Internal
        );
    }

    #[test]
    fn templates_cover_every_kind_with_core_defined_fields() {
        let all = templates();
        assert_eq!(all.len(), 13);

        let login = all.iter().find(|k| k.kind == "login").expect("login kind");
        let names: Vec<&str> = login.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["title", "username", "password", "totp", "notes"]);
        let title = login
            .fields
            .iter()
            .find(|f| f.name == "title")
            .expect("title");
        assert!(title.required);
        assert!(!title.secret);
        let password = login
            .fields
            .iter()
            .find(|f| f.name == "password")
            .expect("pw");
        assert!(password.secret);
        assert!(!password.required);
        assert!(login.urls);
        assert!(login.custom);

        // Every kind parses back through ItemKind::parse (wire-stable ids).
        for k in &all {
            ItemKind::parse(&k.kind).expect("kind id round-trips");
        }
        // SecureNote has no urls and no secret fields (title + notes only).
        let note = all
            .iter()
            .find(|k| k.kind == "secure_note")
            .expect("note kind");
        assert!(!note.urls);
        assert!(note.fields.iter().all(|f| !f.secret));
    }

    #[test]
    fn health_report_flags_weak_and_reused_without_leaking_secrets() {
        // Locked client refuses.
        let locked = VaultClient::new();
        assert_eq!(locked.health_report().unwrap_err(), FfiError::Locked);

        let (client, _init) = unlocked_client();
        // Empty vault: D-0116 empty state.
        let empty = client.health_report().expect("health empty");
        assert!(empty.empty);
        assert!(empty.items.is_empty());

        // Two items sharing one patterned password (reuse) + one definitely
        // weak password built at run time (no credential literal).
        let shared = demo_value();
        let a = client
            .add_item(login_input("Alpha", &shared))
            .expect("add a");
        let b = client
            .add_item(login_input("Beta", &shared))
            .expect("add b");
        let weak_pw = ["z"; 4].concat();
        let c = client
            .add_item(login_input("Gamma", &weak_pw))
            .expect("add c");

        let report = client.health_report().expect("health");
        assert!(!report.empty);
        assert!(report.score < 100, "weak/reused items must lower the score");

        let findings_of = |id: &str| {
            report
                .items
                .iter()
                .find(|i| i.item_id == id)
                .expect("item present")
                .findings
                .clone()
        };
        assert!(findings_of(&a.id).contains(&"reused".to_string()));
        assert!(findings_of(&b.id).contains(&"reused".to_string()));
        assert!(!findings_of(&c.id).contains(&"reused".to_string()));
        assert!(findings_of(&c.id).contains(&"weak".to_string()));

        // Counts agree with the per-item flags.
        let reused = report
            .counts
            .iter()
            .find(|c| c.finding == "reused")
            .expect("reused count");
        assert_eq!(reused.count, 2);

        // No secret material anywhere in the view's Debug output.
        let dbg = format!("{:?}", report);
        assert!(!dbg.contains(&shared));
        assert!(!dbg.contains(&weak_pw));
    }

    /// 1.7: an op the DAG refuses must never reach the store. This test
    /// compiles against the pre-fix code too (same commit_op signature) and
    /// FAILS there: the old commit_op stored the op first and ignored the
    /// dag.add result.
    #[test]
    fn a_refused_op_is_never_stored() {
        let (client, _init) = unlocked_client();
        client
            .add_item(login_input("A", &demo_value()))
            .expect("add item");
        let (refused, before, after) = client
            .with_app(|app| {
                let (session, mut ctx) = open_vault(app)?;
                // A registry that does not know this device: signature
                // verification must fail.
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
    fn fork_item(
        client: &VaultClient,
        item_id: [u8; 16],
        title_a: &str,
        title_b: &str,
    ) -> FResult<()> {
        client.with_app(|app| {
            let (session, mut ctx) = open_vault(app)?;
            let parents = ctx.dag.heads();
            let lamport = ctx.dag.lamport_max() + 1;
            let now = now_ts()?;
            let existing = session
                .items
                .iter()
                .find(|i| *i.id() == item_id)
                .ok_or(FfiError::NoItem)?
                .clone();
            for title in [title_a, title_b] {
                let mut item = existing.clone();
                item.set_field("title", title, &now)
                    .map_err(FfiError::from)?;
                let payload = item.to_payload_bytes().map_err(FfiError::from)?;
                let envelope = Op::seal_payload(
                    ctx.ring.write_key().map_err(FfiError::from)?,
                    &ctx.vault_id,
                    &item_id,
                    OpKind::Update,
                    &payload,
                )
                .map_err(FfiError::from)?;
                let op_id: [u8; 16] =
                    studge_core::crypto::random::array().map_err(FfiError::from)?;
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
                        ctx.ring.write_key().map_err(FfiError::from)?,
                        &ctx.vault_id,
                    ),
                )
                .map_err(FfiError::from)?
                .sign(&session.device_key())
                .map_err(FfiError::from)?;
                ctx.dag
                    .add(stored.clone(), &ctx.devices)
                    .map_err(|_| FfiError::OpRejected)?;
                app.store.put_op(&stored).map_err(FfiError::from)?;
            }
            Ok(())
        })
    }

    /// A2: the plain update and delete guards in this client refuse a
    /// conflicted item with the clear ItemConflicted error (these guard
    /// tests did not exist before A2).
    #[test]
    fn update_and_delete_refuse_a_conflicted_item() {
        let (client, _init) = unlocked_client();
        let summary = client
            .add_item(login_input("A", &demo_value()))
            .expect("add item");
        let login_id: [u8; 16] = hex_decode(&summary.id)
            .expect("hex")
            .try_into()
            .expect("id");
        fork_item(&client, login_id, "B", "C").expect("fork");

        match client.update_item(summary.id.clone(), login_input("D", &demo_value())) {
            Err(FfiError::ItemConflicted) => {}
            Err(_) => panic!("update refused with a different error"),
            Ok(_) => panic!("update must refuse a conflicted item, got Ok"),
        }
        match client.delete_item(summary.id.clone()) {
            Err(FfiError::ItemConflicted) => {}
            Err(_) => panic!("delete refused with a different error"),
            Ok(_) => panic!("delete must refuse a conflicted item, got Ok"),
        }
        // Both competing versions are still there and the item is readable.
        client
            .with_app(|app| {
                let (_, ctx) = open_vault(app)?;
                let state = materialise(&ctx.dag, &ctx.ring).map_err(FfiError::from)?;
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

    /// 1.7: load_dag counts rejected ops (they stay on disk, the valid ops
    /// still load), is stable across reopen, and honours the saved
    /// acceptance marks so an accepted op is not re-judged later.
    #[test]
    fn load_dag_counts_rejected_and_honours_acceptance_marks() {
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
                  created: i64,
                  signer: &SigningKeyPair,
                  dev: [u8; 16]| {
            let env = Op::seal_payload(&vk, &vault, &item, OpKind::Create, b"").expect("seal");
            Op::new(
                vault,
                [op_id; 16],
                parents,
                lamport,
                dev,
                ts(created),
                OpKind::Create,
                Some(item),
                env,
                studge_core::crypto::keys::vault_key_id(&vk, &vault),
            )
            .expect("op")
            .sign(signer)
            .expect("sign")
        };
        let genesis = mk(1, vec![], 1, 1000, &device_a, id_a);
        let genesis_hash = genesis.hash().expect("hash");
        let bad = mk(2, vec![genesis_hash], 2, 1000, &device_b, id_b); // unknown device
        let mut store = MemoryStore::new();
        store.put_op(&genesis).expect("put");
        store.put_op(&bad).expect("put");

        // 1. The rejected op is counted, not silently dropped; the valid op
        // still loads; the rejected op stays on disk.
        let (dag, rejected) = load_dag(&mut store, vault, &registry).expect("load");
        assert_eq!(rejected, 1, "the bad op is counted");
        assert_eq!(dag.len(), 1, "the valid op still loads");
        assert_eq!(
            store.list_ops(&vault).expect("list").len(),
            2,
            "the rejected op stays on disk"
        );

        // 2. Reopen gives the same result.
        let (dag2, rejected2) = load_dag(&mut store, vault, &registry).expect("load2");
        assert_eq!(rejected2, 1);
        assert_eq!(dag2.len(), 1);

        // 3. The valid op was marked accepted on first load. A later
        // registry whose key_at would refuse this op (certificate valid only
        // after the op's created_at) still loads it via the acceptance mark,
        // while a never-accepted op from the same device is refused.
        assert_eq!(
            store.list_accepted_ops(&vault).expect("marks").len(),
            1,
            "the valid op was marked accepted"
        );
        let mut later = DeviceRegistry::new(account, identity.public_bytes());
        later.certify(&cert, &ts(600)).expect("certify later");
        let revocation =
            DeviceRevocation::create(&identity, account, id_a, ts(500), "test removal")
                .expect("revocation");
        later.revoke(&revocation).expect("revoke");
        let late_op = mk(3, vec![genesis_hash], 2, 1000, &device_a, id_a); // never accepted
        store.put_op(&late_op).expect("put late");
        let (dag3, rejected3) = load_dag(&mut store, vault, &later).expect("load3");
        assert_eq!(
            dag3.len(),
            1,
            "an accepted op is not re-judged after its device is revoked"
        );
        assert_eq!(
            rejected3, 2,
            "the bad op and the never-accepted late op are both refused"
        );

        // Founder item 5: REOPEN after the device was removed — the accepted
        // op is still visible, the unaccepted ones are still refused.
        let (dag4, rejected4) = load_dag(&mut store, vault, &later).expect("load4 reopen");
        assert_eq!(
            dag4.len(),
            1,
            "after reopen post-removal the accepted op is still visible"
        );
        assert_eq!(rejected4, 2, "the refused ops stay refused after reopen");
        assert!(
            dag4.has(&genesis_hash),
            "the removed device's accepted op survived the reopen"
        );
    }

    /// K2: a REAL pre-K2 snapshot export (written by the old code at main
    /// 392ed63; fixture tests/fixtures/pre-k2-snapshot.json) imports into a
    /// new client, and its key rows - which carry no key id - land under
    /// the legacy sentinel, ready to be re-keyed at first unlock.
    #[test]
    fn pre_k2_snapshot_imports_under_the_legacy_sentinel() {
        let old_snap = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/pre-k2-snapshot.json"
        ))
        .expect("read pre-K2 fixture");
        // The fixture really is the old shape: two-string vault_keys rows.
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

        let fresh = VaultClient::new();
        fresh.import_store(old_snap).expect("import old snapshot");
        assert!(fresh.has_account());
        fresh
            .with_app(|app| {
                let cfg = get_config(app)?.ok_or(FfiError::NoAccount)?;
                let vid: [u8; 16] = hex_decode(&cfg.vault_id)?
                    .try_into()
                    .map_err(|_| FfiError::Internal)?;
                let rows = app.store.list_vault_keys(&vid).map_err(FfiError::from)?;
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
    /// what the pre-K2 exporter wrote for the same store state) unlocks in a
    /// new client: the sentinel rows are re-keyed at first unlock and the
    /// items are readable.
    #[test]
    fn old_shaped_snapshot_unlocks_and_rekeys() {
        let (client, init) = unlocked_client();
        client
            .add_item(login_input("Demo Bank", &demo_value()))
            .expect("add");
        let snap = client.export_store().expect("export");

        // Rewrite the vault_keys entries to the pre-K2 two-string shape.
        // Every other part of the snapshot is format-identical between old
        // and new code, so this is byte-identical to an old export of the
        // same store state.
        let mut value: serde_json::Value = serde_json::from_str(&snap).expect("parse");
        let entries = value["vault_keys"].as_array_mut().expect("vault_keys");
        assert!(!entries.is_empty());
        for entry in entries.iter_mut() {
            let row = entry.as_array_mut().expect("row");
            assert_eq!(row.len(), 3, "new shape carries the key id");
            row.remove(1);
        }
        let old_shaped = serde_json::to_string(&value).expect("old-shaped snapshot");

        let fresh = VaultClient::new();
        fresh.import_store(old_shaped).expect("import");
        let status = fresh
            .unlock(demo_value(), init.secret_key.clone())
            .expect("unlock");
        assert!(status.unlocked);
        fresh
            .set_device_seed(init.device_seed.clone())
            .expect("seed");
        assert_eq!(
            fresh.list_items().expect("list").len(),
            1,
            "items readable after re-key"
        );

        fresh
            .with_app(|app| {
                let session = app.session.as_ref().ok_or(FfiError::Locked)?;
                let rows = app
                    .store
                    .list_vault_keys(&session.vault_id)
                    .map_err(FfiError::from)?;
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

    /// B1 (work order 2026-12-30c): an op prepared before a restore replaced
    /// the store's history must not be written afterwards. The write goes
    /// through the same guarded commit as every other writer: refused with a
    /// clear error, nothing written — never an orphan op that is in neither
    /// the active vault nor any kept copy (the item would be lost).
    #[test]
    fn commit_op_refuses_a_write_based_on_replaced_history() {
        let (client, _init) = unlocked_client();
        client
            .add_item(login_input("A", &demo_value()))
            .expect("add A");
        let snap_h1 = client.export_store().expect("export h1");
        client
            .add_item(login_input("B", &demo_value()))
            .expect("add B");

        client
            .with_app(|app| {
                // Prepared BEFORE the restore: the vault context holds the
                // DAG of the current history H2 (items A + B).
                let (session, mut ctx) = open_vault(app)?;
                let vault_id = ctx.vault_id;
                let stale_parents = ctx.dag.heads();
                assert!(!stale_parents.is_empty(), "H2 has heads");

                // The restore: the store content is replaced with the older
                // snapshot H1 (item A only).
                import_store_into(app, &snap_h1)?;
                let before = app.store.count_ops(&vault_id).map_err(FfiError::from)?;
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
                let payload = item.to_payload_bytes().map_err(FfiError::from)?;
                let result = commit_op(app, &mut ctx, &session, OpKind::Create, item_id, &payload);

                assert!(
                    result.is_err(),
                    "a write based on replaced history must be refused, got {result:?}"
                );
                assert_eq!(
                    app.store.count_ops(&vault_id).map_err(FfiError::from)?,
                    before,
                    "the refused write must not leave an op behind"
                );
                Ok(())
            })
            .expect("with_app");
    }

    /// B1: a store snapshot that carries an op whose parents are missing
    /// (an orphan) must be refused on import — the import is a writer too,
    /// and it must not recreate the damaged state the guard exists to
    /// prevent. The store is left unchanged.
    #[test]
    fn import_store_refuses_a_snapshot_with_an_orphan_op() {
        let (client, _init) = unlocked_client();
        client
            .add_item(login_input("A", &demo_value()))
            .expect("add A");
        let snap = client.export_store().expect("export");

        // Craft a snapshot that also carries an op whose parent is missing.
        let mut value: serde_json::Value = serde_json::from_str(&snap).expect("parse snapshot");
        let vid_hex = value["ops"][0][0].as_str().expect("vid hex").to_string();
        let vault_id: [u8; 16] = hex_decode(&vid_hex)
            .expect("vid")
            .try_into()
            .expect("16 bytes");
        let orphan = {
            use studge_core::crypto::keys::{vault_key_id, VaultKey};
            use studge_core::crypto::signing::{SigningKeyPair, Timestamp};
            let vk = VaultKey::from_bytes([0x51; 32]);
            let stranger = SigningKeyPair::from_seed([0x52; 32]);
            let item_id = [0x53; 16];
            let envelope = Op::seal_payload(&vk, &vault_id, &item_id, OpKind::Create, b"orphan")
                .expect("seal");
            Op::new(
                vault_id,
                [0x54; 16],
                vec![[0xEE; 32]], // a parent that exists nowhere
                2,
                [0x55; 16],
                Timestamp::now().expect("now"),
                OpKind::Create,
                Some(item_id),
                envelope,
                vault_key_id(&vk, &vault_id),
            )
            .expect("op")
            .sign(&stranger)
            .expect("sign")
        };
        let orphan_hash = orphan.hash().expect("hash");
        value["ops"]
            .as_array_mut()
            .expect("ops array")
            .push(serde_json::json!([
                vid_hex,
                hex(&orphan.to_cbor().expect("cbor"))
            ]));
        let crafted = serde_json::to_string(&value).expect("serialize");

        let count = |client: &VaultClient| -> usize {
            client
                .with_app(|app| app.store.count_ops(&vault_id).map_err(FfiError::from))
                .expect("count")
        };
        let before = count(&client);
        let result = client.import_store(crafted);
        assert!(
            result.is_err(),
            "an orphan-op snapshot must be refused, got {result:?}"
        );
        assert_eq!(count(&client), before, "a refused import changes nothing");
        client
            .with_app(|app| {
                assert!(
                    app.store
                        .get_op(&vault_id, &orphan_hash)
                        .map_err(FfiError::from)?
                        .is_none(),
                    "the orphan op must not be in the store"
                );
                Ok(())
            })
            .expect("orphan absent");
    }
}
