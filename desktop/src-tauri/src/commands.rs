//! Tauri command wrappers — thin shells over the testable functions in
//! [`crate::api`]. Secrets cross into JS only via `reveal_item`/`copy_item`/
//! `totp_code`/`generate_password`, and only as plain JS strings (the
//! Zeroizing copies are dropped here; the webview holds the residual copy
//! until the frontend clears it — R-0702/R-0704 in THREAT_MODEL.md).

use tauri::State;
use zeroize::Zeroizing;

use crate::api::{
    self, AcceptanceView, ApiError, AppState, HealthView, ImportReportView, InviteView, ItemInput,
    ItemSummary, ItemView, KindView, KtEntryView, Settings, ShareOverview, Status,
    VerifiedAcceptanceView,
};
use crate::api::{DeviceView, InitInfo};

fn map_err(e: ApiError) -> String {
    // Error strings are static and secret-free (see ApiError).
    e.to_string()
}

#[tauri::command]
pub async fn init_account(
    state: State<'_, AppState>,
    password: String,
) -> Result<InitInfo, String> {
    let password = Zeroizing::new(password);
    api::init(&state, &password).map_err(map_err)
}

#[tauri::command]
pub async fn unlock(state: State<'_, AppState>, password: String) -> Result<Status, String> {
    let password = Zeroizing::new(password);
    api::unlock(&state, &password).map_err(map_err)
}

#[tauri::command]
pub async fn lock(state: State<'_, AppState>) -> Result<Status, String> {
    Ok(api::lock(&state))
}

#[tauri::command]
pub async fn status(state: State<'_, AppState>) -> Result<Status, String> {
    Ok(api::status(&state))
}

#[tauri::command]
pub async fn list_items(state: State<'_, AppState>) -> Result<Vec<ItemSummary>, String> {
    api::list(&state).map_err(map_err)
}

/// Returns one decrypted field. The frontend must clear its copy on lock and
/// after the clipboard countdown. The Zeroizing copy from `api::reveal` is
/// dropped here; Tauri IPC serializes the result into a plain JS string, so
/// the webview holds a residual plaintext copy until the frontend clears it
/// (R-0702/R-0704 in THREAT_MODEL.md).
#[tauri::command]
pub async fn reveal_item(
    state: State<'_, AppState>,
    id: String,
    field: String,
) -> Result<String, String> {
    api::reveal(&state, &id, &field)
        .map(|v| v.to_string())
        .map_err(map_err)
}

/// Same as reveal; the frontend owns the clipboard and its auto-clear
/// countdown. Same residual JS copy as `reveal_item`.
#[tauri::command]
pub async fn copy_item(
    state: State<'_, AppState>,
    id: String,
    field: String,
) -> Result<String, String> {
    api::copy(&state, &id, &field)
        .map(|v| v.to_string())
        .map_err(map_err)
}

#[tauri::command]
pub async fn item_view(state: State<'_, AppState>, id: String) -> Result<ItemView, String> {
    api::item_view(&state, &id).map_err(map_err)
}

#[tauri::command]
pub async fn add_item(state: State<'_, AppState>, input: ItemInput) -> Result<ItemSummary, String> {
    api::add_item(&state, input).map_err(map_err)
}

#[tauri::command]
pub async fn update_item(
    state: State<'_, AppState>,
    id: String,
    input: ItemInput,
) -> Result<ItemSummary, String> {
    api::update_item(&state, &id, input).map_err(map_err)
}

#[tauri::command]
pub async fn delete_item(state: State<'_, AppState>, id: String) -> Result<(), String> {
    api::delete_item(&state, &id).map_err(map_err)
}

#[tauri::command]
pub async fn generate_password(length: usize, symbols: bool) -> Result<String, String> {
    api::generate_password(length, symbols)
        .map(|v| v.to_string())
        .map_err(map_err)
}

#[tauri::command]
pub async fn import_items(
    state: State<'_, AppState>,
    format: String,
    content: String,
) -> Result<ImportReportView, String> {
    api::import_items(&state, &format, &content).map_err(map_err)
}

#[tauri::command]
pub async fn list_devices(state: State<'_, AppState>) -> Result<Vec<DeviceView>, String> {
    api::list_devices(&state).map_err(map_err)
}

#[tauri::command]
pub async fn totp_code(state: State<'_, AppState>, id: String) -> Result<Option<String>, String> {
    api::totp_code(&state, &id)
        .map(|v| v.map(|c| c.to_string()))
        .map_err(map_err)
}

#[tauri::command]
pub async fn templates(state: State<'_, AppState>) -> Result<Vec<KindView>, String> {
    let _ = state;
    Ok(api::templates())
}

#[tauri::command]
pub async fn get_settings(state: State<'_, AppState>) -> Result<Settings, String> {
    Ok(api::get_settings(&state))
}

#[tauri::command]
pub async fn set_settings(
    state: State<'_, AppState>,
    settings: Settings,
) -> Result<Settings, String> {
    api::set_settings(&state, settings).map_err(map_err)
}

/// Health dashboard (Phase 10, SPEC §8). Secret-free report; when the opt-in
/// HIBP setting is enabled this command performs the k-anonymity range
/// lookups (see api::health_report).
#[tauri::command]
pub async fn health_report(state: State<'_, AppState>) -> Result<HealthView, String> {
    api::health_report(&state).map_err(map_err)
}

// ── Phase 11: sharing (SPEC §9). Client-side flows; relay submission is
// follow-up issue #80. Codes/links cross IPC as plain strings (they are not
// vault secrets); the VK never does.

#[tauri::command]
pub async fn share_kt_entry(state: State<'_, AppState>) -> Result<KtEntryView, String> {
    api::share_kt_entry(&state).map_err(map_err)
}

#[tauri::command]
pub async fn share_invite_create(
    state: State<'_, AppState>,
    role: String,
) -> Result<InviteView, String> {
    api::share_invite_create(&state, role).map_err(map_err)
}

#[tauri::command]
pub async fn share_build_acceptance(
    state: State<'_, AppState>,
    link: String,
    code: String,
) -> Result<AcceptanceView, String> {
    api::share_build_acceptance(&state, link, code).map_err(map_err)
}

#[tauri::command]
pub async fn share_verify_acceptance(
    state: State<'_, AppState>,
    link: String,
    code: String,
    acceptance_hex: String,
) -> Result<VerifiedAcceptanceView, String> {
    api::share_verify_acceptance(&state, link, code, acceptance_hex).map_err(map_err)
}

#[tauri::command]
pub async fn share_safety_code(
    state: State<'_, AppState>,
    other_entry_hex: String,
) -> Result<String, String> {
    api::share_safety_code(&state, other_entry_hex).map_err(map_err)
}

#[tauri::command]
pub async fn share_overview(state: State<'_, AppState>) -> Result<ShareOverview, String> {
    api::share_overview(&state).map_err(map_err)
}

#[tauri::command]
pub async fn share_add_member(
    state: State<'_, AppState>,
    member_hex: String,
    role: String,
    member_fingerprint_hex: String,
) -> Result<ShareOverview, String> {
    api::share_add_member(&state, member_hex, role, member_fingerprint_hex).map_err(map_err)
}

#[tauri::command]
pub async fn share_remove_member(
    state: State<'_, AppState>,
    member_hex: String,
    wraps: Vec<String>,
) -> Result<ShareOverview, String> {
    api::share_remove_member(&state, member_hex, wraps).map_err(map_err)
}
