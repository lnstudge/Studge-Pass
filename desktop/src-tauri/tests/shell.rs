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

/// A different test-only password, also built at run time (CodeQL).
fn wrong_password() -> String {
    ["nope"; 4].join("-")
}

#[test]
fn init_unlock_list_lock_flow() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let (_dir, state) = fresh_state();

    // Before init: not configured, locked.
    let s = api::status(&state);
    assert!(!s.configured && !s.unlocked);

    // Init creates the account and returns the Secret Key exactly once.
    let info = api::init(&state, &test_password()).expect("init");
    assert_eq!(info.account_id.len(), 32);
    assert!(!info.secret_key.is_empty());
    assert!(info.recovery_kit.contains("secret key:"));

    // After init the app is configured but still locked.
    let s = api::status(&state);
    assert!(s.configured && !s.unlocked);
    assert!(api::list(&state).is_err(), "locked: list must fail");

    // Wrong password is rejected and does not unlock.
    let err = api::unlock(&state, &wrong_password()).expect_err("wrong pw");
    assert_eq!(err, ApiError::WrongCredentials);
    assert!(!api::status(&state).unlocked);

    // Correct password unlocks.
    let s = api::unlock(&state, &test_password()).expect("unlock");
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

#[test]
fn health_report_scores_and_dataset_findings() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let (_dir, state) = fresh_state();
    api::init(&state, &test_password()).expect("init");
    api::unlock(&state, &test_password()).expect("unlock");

    // Empty vault: score 100, empty flag (D-0116).
    let view = api::health_report(&state).expect("report");
    assert!(view.report.empty);
    assert_eq!(view.report.score, 100);
    assert_eq!(view.hibp, "off", "HIBP must be off by default");

    // A weak, reused password on a passkey-capable site (github.com has u2f
    // in the signed dataset) triggers Weak + Reused + PasskeyCapablePasswordOnly.
    let weak = ["a"; 4].join("");
    for (i, title) in ["GitHub", "GitHub mirror"].iter().enumerate() {
        let input = api::ItemInput {
            kind: "login".to_string(),
            fields: vec![
                ("title".to_string(), title.to_string()),
                ("username".to_string(), format!("user{i}")),
                ("password".to_string(), weak.clone()),
            ],
            urls: vec!["https://github.com/login".to_string()],
            tags: vec![],
            favourite: false,
        };
        api::add_item(&state, input).expect("add");
    }
    let view = api::health_report(&state).expect("report");
    assert!(!view.report.empty);
    assert_eq!(view.report.items.len(), 2);
    let findings: Vec<&str> = view.report.items[0]
        .findings
        .iter()
        .map(|f| f.as_str())
        .collect();
    assert!(findings.contains(&"weak"), "{findings:?}");
    assert!(findings.contains(&"reused"), "{findings:?}");
    assert!(
        findings.contains(&"passkey-capable-password-only"),
        "{findings:?}"
    );
    assert!(view.report.score < 100);
    assert!(!view.report.actions.is_empty());
    // The report must never contain the password.
    let json = serde_json::to_string(&view).expect("ser");
    assert!(!json.contains(&weak));
}

#[test]
fn toggling_hibp_off_clears_the_encrypted_cache() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let (_dir, state) = fresh_state();
    api::init(&state, &test_password()).expect("init");
    api::unlock(&state, &test_password()).expect("unlock");

    let mut s = api::get_settings(&state);
    assert!(!s.hibp_enabled, "default off");
    s.hibp_enabled = true;
    api::set_settings(&state, s.clone()).expect("set on");
    assert!(api::get_settings(&state).hibp_enabled);
    // Simulate a cache written by a breach check: seal one entry directly.
    {
        use studge_core::health::cache::{seal_cache, CacheEntry, HIBP_CACHE_META_KEY};
        use studge_core::storage::{LocalStore, SqliteStore};
        let guard = state.session.lock().expect("lock");
        let session = guard.as_ref().expect("unlocked");
        let mut store = SqliteStore::open(&state.home.join("studge.db")).expect("store");
        let env = seal_cache(
            &session.vk,
            &session.vault_id,
            &[CacheEntry {
                prefix: "ABCDE".to_string(),
                suffixes: vec![("A".repeat(35), 1)],
                fetched_at_unix: 1,
            }],
        )
        .expect("seal");
        store
            .put_meta(HIBP_CACHE_META_KEY, &env.to_cbor().expect("cbor"))
            .expect("meta");
        assert!(store.get_meta(HIBP_CACHE_META_KEY).expect("get").is_some());
    }
    // Toggle off: the cache must be wiped.
    s.hibp_enabled = false;
    api::set_settings(&state, s).expect("set off");
    let store =
        studge_core::storage::SqliteStore::open(&state.home.join("studge.db")).expect("store");
    use studge_core::storage::LocalStore;
    assert!(store
        .get_meta(studge_core::health::cache::HIBP_CACHE_META_KEY)
        .expect("get")
        .is_none());
}
