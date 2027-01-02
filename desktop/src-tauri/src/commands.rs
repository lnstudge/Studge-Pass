//! Tauri command wrappers — thin shells over the testable functions in
//! [`crate::api`]. Secrets cross into JS only via `reveal_item`/
//! `totp_code`/`generate_password`, and only as plain JS strings (the
//! Zeroizing copies are dropped here; the webview holds the residual copy
//! until the frontend clears it — R-0702/R-0704 in THREAT_MODEL.md).
//! `copy_item` returns no plaintext at all (S3 C1): the Rust side writes
//! the OS clipboard itself and clears it, hash-compared, at the end of the
//! countdown, on lock and on quit.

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

/// Copies one decrypted field to the OS clipboard from the Rust side
/// (S3 C1). No plaintext is returned: the webview never touches the
/// clipboard. The Rust side clears it at the end of the countdown, on lock
/// and on quit, only while it still holds what was copied (keyed-hash
/// compare, cli clear_clipboard.rs pattern).
#[tauri::command]
pub async fn copy_item(
    state: State<'_, AppState>,
    id: String,
    field: String,
) -> Result<(), String> {
    api::copy(&state, &id, &field).map_err(map_err)
}

/// S3 C3: copies a secret string the webview already holds (generated
/// password, recovery confirmation code or request seed, invite/safety
/// code) through the same clipboard guard as `copy_item` — marked write
/// (C2) and hash-compared clear at countdown end, lock and quit (C1).
/// Returns no plaintext; the parameter is zeroized on drop.
#[tauri::command]
pub async fn copy_secret_text(state: State<'_, AppState>, text: String) -> Result<(), String> {
    let text = Zeroizing::new(text);
    api::copy_secret_text(&state, &text).map_err(map_err)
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

// ── Phase 12: recovery + emergency access (SPEC §10). Client-side flows;
// relay submission is follow-up issue #80. The confirmation code and the
// kit Secret Key cross IPC as plain strings in the same residual-copy class
// as the onboarding key (R-0702); the new Secret Key from recovery_finish
// never crosses IPC (stored in the keyring by the Rust side).

#[tauri::command]
pub async fn recovery_kit_data(
    state: State<'_, AppState>,
    password: String,
) -> Result<api::KitDataView, String> {
    let password = Zeroizing::new(password);
    api::recovery_kit_data(&state, &password).map_err(map_err)
}

/// `recovery_kit_write`: the save path is chosen by the user in the native
/// OS save dialog on the Rust side — the frontend never supplies a path
/// (Phase 12b fix; THREAT_MODEL Phase 12b self-attack item 5). The dialog
/// blocks, so pick + write run on a blocking thread. Returns `None` when the
/// user cancels the dialog (not an error).
#[tauri::command]
pub async fn recovery_kit_write(
    app: tauri::AppHandle,
    html: String,
) -> Result<Option<api::KitWriteView>, String> {
    let html = Zeroizing::new(html);
    tauri::async_runtime::spawn_blocking(move || {
        use tauri_plugin_dialog::DialogExt;
        let picked = app
            .dialog()
            .file()
            .set_title("Save Studge Pass recovery kit")
            .set_file_name("studge-recovery-kit.html")
            .add_filter("HTML", &["html"])
            .blocking_save_file();
        let Some(picked) = picked else {
            return Ok(None);
        };
        let path = picked
            .into_path()
            .map_err(|_| map_err(api::ApiError::Internal))?;
        api::write_kit_file(&path, &html).map(Some).map_err(map_err)
    })
    .await
    .map_err(|_| map_err(api::ApiError::Internal))?
}

#[tauri::command]
pub async fn recovery_kit_confirm(state: State<'_, AppState>) -> Result<(), String> {
    api::recovery_kit_confirm(&state).map_err(map_err)
}

#[tauri::command]
pub async fn recovery_guardians_setup(
    state: State<'_, AppState>,
    entries_json: String,
    window_hours: u64,
) -> Result<api::RecoverySetupView, String> {
    api::recovery_guardians_setup(&state, &entries_json, window_hours).map_err(map_err)
}

#[tauri::command]
pub async fn recovery_status(
    state: State<'_, AppState>,
) -> Result<api::RecoveryStatusView, String> {
    api::recovery_status(&state).map_err(map_err)
}

#[tauri::command]
pub async fn recovery_request_create(
    state: State<'_, AppState>,
    account_hex: String,
    device_name: String,
    epoch: u64,
) -> Result<api::RecoveryRequestView, String> {
    let _ = state;
    api::recovery_request_create(&account_hex, &device_name, epoch).map_err(map_err)
}

#[tauri::command]
pub async fn recovery_approve(
    state: State<'_, AppState>,
    request_hex: String,
    code: String,
    share_hex: String,
    share_index: u8,
) -> Result<String, String> {
    api::recovery_approve(&state, &request_hex, &code, &share_hex, share_index).map_err(map_err)
}

#[tauri::command]
pub async fn recovery_cancel(
    state: State<'_, AppState>,
    request_hex: String,
) -> Result<String, String> {
    api::recovery_cancel(&state, &request_hex).map_err(map_err)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn recovery_finish(
    state: State<'_, AppState>,
    request_hex: String,
    envelope_hex: String,
    bundle_hex: String,
    approvals_json: String,
    request_seed_hex: String,
    policy_hex: String,
    kt_entries_json: String,
) -> Result<api::RecoveryFinishView, String> {
    api::recovery_finish(
        &state,
        &request_hex,
        &envelope_hex,
        &bundle_hex,
        &approvals_json,
        &request_seed_hex,
        &policy_hex,
        &kt_entries_json,
    )
    .map_err(map_err)
}

#[tauri::command]
pub async fn emergency_grant(
    state: State<'_, AppState>,
    contact_entry_hex: String,
    vault_id_hex: String,
    wait_days: u64,
) -> Result<api::EmergencyGrantView, String> {
    api::emergency_grant(&state, &contact_entry_hex, &vault_id_hex, wait_days).map_err(map_err)
}

#[tauri::command]
pub async fn emergency_list(
    state: State<'_, AppState>,
) -> Result<Vec<api::EmergencyGrantRowView>, String> {
    api::emergency_list(&state).map_err(map_err)
}

#[tauri::command]
pub async fn emergency_revoke(state: State<'_, AppState>, grant_hex: String) -> Result<(), String> {
    api::emergency_revoke(&state, &grant_hex).map_err(map_err)
}
