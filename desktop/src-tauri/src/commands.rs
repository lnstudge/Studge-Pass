//! Tauri command wrappers — thin shells over the testable functions in
//! [`crate::api`]. Secrets cross into JS only via `reveal_item`/`copy_item`.

use tauri::State;
use zeroize::Zeroizing;

use crate::api::{self, ApiError, AppState, InitInfo, ItemSummary, Status};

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

/// Same as reveal; the frontend owns the clipboard and its 30 s auto-clear.
/// Same residual JS copy as `reveal_item`.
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
