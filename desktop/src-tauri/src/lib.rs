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
    let state = api::AppState::new(home);
    let result = tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            commands::init_account,
            commands::unlock,
            commands::lock,
            commands::status,
            commands::list_items,
            commands::reveal_item,
            commands::copy_item,
        ])
        .run(tauri::generate_context!());
    if let Err(error) = result {
        // Startup failure only; the error never contains secret material.
        eprintln!("studge-desktop: {error}");
        std::process::exit(1);
    }
}
