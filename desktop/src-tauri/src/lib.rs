#![forbid(unsafe_code)]
//! Studge Pass desktop app library: the testable API surface. The binary
//! (`main.rs`) only wires Tauri to [`run`].

pub mod api;
mod commands;
pub mod keystore;

/// Builds the Tauri app. Kept out of `main` so integration tests can use the
/// library without a display.
pub fn run() {
    let home = api::home_dir();
    // Sweep legacy master-password keyring entries for every local account
    // before the UI comes up. Best effort; retried on every start.
    api::cleanup_legacy_password_entries(&home);
    let state = api::AppState::new(home);
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            commands::init_account,
            commands::unlock,
            commands::lock,
            commands::status,
            commands::list_items,
            commands::reveal_item,
            commands::copy_item,
            commands::item_view,
            commands::add_item,
            commands::update_item,
            commands::delete_item,
            commands::generate_password,
            commands::import_items,
            commands::list_devices,
            commands::totp_code,
            commands::templates,
            commands::get_settings,
            commands::set_settings,
            commands::health_report,
            commands::share_kt_entry,
            commands::share_invite_create,
            commands::share_build_acceptance,
            commands::share_verify_acceptance,
            commands::share_safety_code,
            commands::share_overview,
            commands::share_add_member,
            commands::share_remove_member,
            commands::recovery_kit_data,
            commands::recovery_kit_write,
            commands::recovery_kit_confirm,
            commands::recovery_guardians_setup,
            commands::recovery_status,
            commands::recovery_request_create,
            commands::recovery_approve,
            commands::recovery_cancel,
            commands::recovery_finish,
            commands::emergency_grant,
            commands::emergency_list,
            commands::emergency_revoke,
        ])
        .run(tauri::generate_context!());
    if let Err(error) = result {
        // Startup failure only; the error never contains secret material.
        eprintln!("studge-desktop: {error}");
        std::process::exit(1);
    }
}
