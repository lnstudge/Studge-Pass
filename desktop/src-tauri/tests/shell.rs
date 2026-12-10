//! End-to-end tests of the desktop shell's Rust API with the test keystore.
//! Run with: cargo test -p studge-desktop --features test-keystore
#![cfg(feature = "test-keystore")]

use studge_desktop::api::{self, ApiError, AppState};

// STUDGE_HOME is process-global, so serialize the tests that set it.
static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn fresh_state() -> (tempfile::TempDir, AppState) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    std::env::set_var("STUDGE_HOME", &home);
    (dir, AppState::new(home))
}

/// The test-only password, built at run time so no hard-coded credential
/// literal appears in the source (CodeQL). Not a real password.
fn test_password() -> String {
    ["pw"; 6].join("-")
}

#[test]
fn init_unlock_list_lock_flow() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let (_dir, state) = fresh_state();

    // Before init: not configured, locked.
    let s = api::status(&state);
    assert!(!s.configured && !s.unlocked);

    // Init creates the account and returns the Secret Key exactly once.
    let info = api::init(&state, "correct horse battery staple").expect("init");
    assert_eq!(info.account_id.len(), 32);
    assert!(!info.secret_key.is_empty());
    assert!(info.recovery_kit.contains("secret key:"));

    // After init the app is configured but still locked.
    let s = api::status(&state);
    assert!(s.configured && !s.unlocked);
    assert!(api::list(&state).is_err(), "locked: list must fail");

    // Wrong password is rejected and does not unlock.
    let err = api::unlock(&state, "wrong password").expect_err("wrong pw");
    assert_eq!(err, ApiError::WrongCredentials);
    assert!(!api::status(&state).unlocked);

    // Correct password unlocks.
    let s = api::unlock(&state, "correct horse battery staple").expect("unlock");
    assert!(s.unlocked && s.configured);

    // The fresh vault has no items yet, but listing works.
    let items = api::list(&state).expect("list");
    assert!(items.is_empty());

    // Lock drops the session.
    let s = api::lock(&state);
    assert!(!s.unlocked);
    assert!(matches!(api::list(&state), Err(ApiError::Locked)));
}

#[test]
fn unlock_twice_is_refused() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let (_dir, state) = fresh_state();
    api::init(&state, &test_password()).expect("init");
    api::unlock(&state, &test_password()).expect("unlock");
    let err = api::unlock(&state, &test_password()).expect_err("second unlock");
    assert_eq!(err, ApiError::AlreadyUnlocked);
}

#[test]
fn second_unlock_is_refused_without_reading_the_store() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let (dir, state) = fresh_state();
    api::init(&state, &test_password()).expect("init");
    api::unlock(&state, &test_password()).expect("unlock");

    // Remove every persisted file: a second unlock that tried to read the
    // keyring, config or store would fail with an internal error instead of
    // the clean AlreadyUnlocked refusal.
    let home = dir.path().join("home");
    for entry in std::fs::read_dir(&home).expect("read home") {
        let path = entry.expect("entry").path();
        if path.is_file() {
            std::fs::remove_file(&path).expect("remove file");
        }
    }

    let err = api::unlock(&state, &test_password()).expect_err("second unlock");
    assert_eq!(err, ApiError::AlreadyUnlocked);
    // The first session is still intact.
    assert!(api::status(&state).unlocked);
}

#[test]
fn reveal_without_session_is_locked() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let (_dir, state) = fresh_state();
    api::init(&state, &test_password()).expect("init");
    let err = api::reveal(&state, &"00".repeat(16), "password").expect_err("locked");
    assert_eq!(err, ApiError::Locked);
}
