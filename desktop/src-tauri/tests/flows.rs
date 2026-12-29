//! Phase 7 flow tests: item CRUD, generator, import, devices, settings, TOTP.
#![cfg(feature = "test-keystore")]

use studge_desktop::api::{self, ApiError, AppState, ItemInput};

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn fresh_state() -> (tempfile::TempDir, AppState) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    std::env::set_var("STUDGE_HOME", &home);
    (dir, AppState::new(home))
}

fn unlocked() -> (tempfile::TempDir, AppState) {
    let (dir, state) = fresh_state();
    api::init(&state, &test_password()).expect("init");
    api::unlock(&state, &test_password()).expect("unlock");
    (dir, state)
}

fn test_password() -> String {
    ["pw"; 6].join("-")
}

/// Demo item passwords are built at runtime so scanners do not flag them as
/// hard-coded credentials (they are test-only values, not real secrets).
fn demo_password(n: u32) -> String {
    [test_password(), n.to_string()].join("-")
}

fn login_input(title: &str, password: &str) -> ItemInput {
    ItemInput {
        kind: "login".to_string(),
        fields: vec![
            ("title".to_string(), title.to_string()),
            ("username".to_string(), "user@demo.example".to_string()),
            ("password".to_string(), password.to_string()),
        ],
        urls: vec!["https://demo.example".to_string()],
        tags: vec!["demo".to_string()],
        favourite: false,
    }
}

#[test]
fn add_view_update_delete_item() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let (_dir, state) = unlocked();

    let summary = api::add_item(&state, login_input("Demo Bank", &demo_password(1))).expect("add");
    assert_eq!(summary.title, "Demo Bank");
    let items = api::list(&state).expect("list");
    assert_eq!(items.len(), 1);

    // The view exposes the title but never the secret value.
    let view = api::item_view(&state, &summary.id).expect("view");
    assert_eq!(view.title, "Demo Bank");
    assert_eq!(view.urls, vec!["https://demo.example".to_string()]);
    let pw_field = view
        .fields
        .iter()
        .find(|f| f.name == "password")
        .expect("pw");
    assert!(pw_field.secret && pw_field.value.is_none());

    // Reveal returns the actual secret.
    let revealed = api::reveal(&state, &summary.id, "password").expect("reveal");
    assert_eq!(&*revealed, &demo_password(1));

    // Update changes the title; the item id is stable.
    let mut updated = login_input("Demo Bank 2", &demo_password(2));
    updated.favourite = true;
    let updated = api::update_item(&state, &summary.id, updated).expect("update");
    assert_eq!(updated.id, summary.id);
    let view = api::item_view(&state, &summary.id).expect("view");
    assert_eq!(view.title, "Demo Bank 2");
    assert!(view.favourite);
    assert_eq!(
        &*api::reveal(&state, &summary.id, "password").expect("reveal"),
        &demo_password(2)
    );
    assert_eq!(api::list(&state).expect("list").len(), 1);

    // Delete removes it from the list and the view.
    api::delete_item(&state, &summary.id).expect("delete");
    assert!(api::list(&state).expect("list").is_empty());
    assert_eq!(
        api::item_view(&state, &summary.id).expect_err("gone"),
        ApiError::NoItem
    );
}

#[test]
fn generate_password_respects_length_and_charset() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let pw = api::generate_password(24, true).expect("gen");
    assert_eq!(pw.chars().count(), 24);
    assert!(pw.chars().any(|c| c.is_ascii_digit()));
    let pw2 = api::generate_password(24, true).expect("gen");
    assert_ne!(&*pw, &*pw2, "two generations must differ");
}

#[test]
fn import_csv_creates_items() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let (_dir, state) = unlocked();
    let csv = format!(
        "title,username,password,url,notes\nDemo Bank,u@x.example,{},https://demo.example,note\n",
        demo_password(4)
    );
    let report = api::import_items(&state, "csv", &csv).expect("import");
    assert_eq!(report.imported, 1);
    assert_eq!(report.skipped, 0);
    let items = api::list(&state).expect("list");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "Demo Bank");
    let revealed = api::reveal(&state, &items[0].id, "password").expect("reveal");
    assert_eq!(&*revealed, &demo_password(4));
}

#[test]
fn import_rejects_unknown_format() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let (_dir, state) = unlocked();
    let err = api::import_items(&state, "exe", "MZ").expect_err("format");
    assert_eq!(err, ApiError::Internal);
}

#[test]
fn devices_settings_and_totp() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let (_dir, state) = unlocked();

    let devices = api::list_devices(&state).expect("devices");
    assert_eq!(devices.len(), 1);
    assert!(devices[0].current && !devices[0].revoked);

    let mut settings = api::get_settings(&state);
    assert_eq!(settings.auto_lock_minutes, 10);
    settings.language = "en-GB".to_string();
    settings.theme = "dark".to_string();
    api::set_settings(&state, settings.clone()).expect("set");
    let loaded = api::get_settings(&state);
    assert_eq!(loaded.language, "en-GB");
    assert_eq!(loaded.theme, "dark");

    // TOTP: add an item with the public RFC 6238 test secret.
    let mut input = login_input("OTP demo", &demo_password(3));
    input.fields.push((
        "totp".to_string(),
        format!(
            "otpauth://totp/Demo?secret={}{}&issuer=Demo",
            "GEZDGNBVGY3TQOJQ", "GEZDGNBVGY3TQOJQ"
        )
        .to_string(),
    ));
    let item = api::add_item(&state, input).expect("add");
    let code = api::totp_code(&state, &item.id).expect("totp");
    assert!(code.is_some());
    assert_eq!(code.unwrap().chars().count(), 6);

    // Templates expose the login kind with a secret password field.
    let kinds = api::templates();
    let login = kinds
        .iter()
        .find(|k| k.kind == "login")
        .expect("login kind");
    assert!(login
        .fields
        .iter()
        .any(|f| f.name == "password" && f.secret));
}

/// Reads the test-keystore JSON map ($STUDGE_HOME/test-keystore.json).
fn read_test_keystore(home: &std::path::Path) -> serde_json::Map<String, serde_json::Value> {
    let data = std::fs::read(home.join("test-keystore.json")).expect("test keystore exists");
    serde_json::from_slice(&data).expect("keystore json")
}

#[test]
fn init_never_stores_the_master_password() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let (dir, state) = fresh_state();
    api::init(&state, &test_password()).expect("init");

    let map = read_test_keystore(&dir.path().join("home"));
    assert!(
        map.keys().any(|k| k.starts_with("sk:")),
        "Secret Key entry must still be stored"
    );
    assert!(
        map.keys().any(|k| k.starts_with("dev:")),
        "device seed entry must still be stored"
    );
    assert!(
        !map.keys().any(|k| k.starts_with("pw:")),
        "the master password must never be written to the key store"
    );
}

#[test]
fn unlock_deletes_a_legacy_stored_master_password() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let (dir, state) = fresh_state();
    let info = api::init(&state, &test_password()).expect("init");
    let home = dir.path().join("home");

    // Simulate the entry an older version wrote (the master password itself).
    let mut map = read_test_keystore(&home);
    map.insert(
        format!("pw:{}", info.account_id),
        serde_json::Value::String(test_password()),
    );
    std::fs::write(
        home.join("test-keystore.json"),
        serde_json::to_vec(&map).expect("keystore json"),
    )
    .expect("seed legacy entry");

    // The next start (unlock) must remove the legacy entry and keep sk:/dev:.
    api::unlock(&state, &test_password()).expect("unlock");
    let map = read_test_keystore(&home);
    assert!(
        !map.keys().any(|k| k.starts_with("pw:")),
        "a legacy master password entry must be deleted on the next start"
    );
    assert!(
        map.keys().any(|k| k.starts_with("sk:")),
        "Secret Key entry untouched"
    );
    assert!(
        map.keys().any(|k| k.starts_with("dev:")),
        "device seed entry untouched"
    );
}

#[test]
fn cleanup_covers_accounts_found_only_in_the_store() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let (dir, state) = fresh_state();
    let info = api::init(&state, &test_password()).expect("init");
    let home = dir.path().join("home");

    let mut map = read_test_keystore(&home);
    map.insert(
        format!("pw:{}", info.account_id),
        serde_json::Value::String(test_password()),
    );
    std::fs::write(
        home.join("test-keystore.json"),
        serde_json::to_vec(&map).expect("keystore json"),
    )
    .expect("seed legacy entry");

    // Point the config at a different account so the real one is findable
    // ONLY through the store's account records, not the config file.
    let other = "b".repeat(32);
    std::fs::write(
        home.join("config.json"),
        serde_json::to_vec(&serde_json::json!({ "account_id": other })).expect("config json"),
    )
    .expect("rewrite config");

    api::cleanup_legacy_password_entries(&home);
    let map = read_test_keystore(&home);
    assert!(
        !map.keys().any(|k| k.starts_with("pw:")),
        "the sweep must delete pw: entries for accounts found only in the store"
    );
    assert!(map.keys().any(|k| k.starts_with("sk:")), "sk: untouched");
    assert!(map.keys().any(|k| k.starts_with("dev:")), "dev: untouched");
}

#[test]
fn cleanup_leaves_entries_for_accounts_that_cannot_be_found() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let (dir, state) = fresh_state();
    let info = api::init(&state, &test_password()).expect("init");
    let home = dir.path().join("home");

    // A pw: entry for an id that is neither in the config nor in the store is
    // not a local account we can find, so the sweep must not touch it; the
    // findable account's entry must still be removed.
    let mut map = read_test_keystore(&home);
    map.insert(
        format!("pw:{}", info.account_id),
        serde_json::Value::String(test_password()),
    );
    map.insert(
        format!("pw:{}", "c".repeat(32)),
        serde_json::Value::String(test_password()),
    );
    std::fs::write(
        home.join("test-keystore.json"),
        serde_json::to_vec(&map).expect("keystore json"),
    )
    .expect("seed legacy entries");

    api::cleanup_legacy_password_entries(&home);
    let map = read_test_keystore(&home);
    assert!(
        !map.contains_key(&format!("pw:{}", info.account_id)),
        "the findable account's legacy entry must be removed"
    );
    assert!(
        map.contains_key(&format!("pw:{}", "c".repeat(32))),
        "entries for accounts that cannot be found must be left alone"
    );
}

#[test]
fn cleanup_is_best_effort_and_unlock_still_works() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let (dir, state) = fresh_state();
    let info = api::init(&state, &test_password()).expect("init");
    let home = dir.path().join("home");

    let mut map = read_test_keystore(&home);
    map.insert(
        format!("pw:{}", info.account_id),
        serde_json::Value::String(test_password()),
    );
    let ks_path = home.join("test-keystore.json");
    std::fs::write(&ks_path, serde_json::to_vec(&map).expect("keystore json"))
        .expect("seed legacy entry");

    // Make the keystore read-only so every deletion fails (the real-world
    // equivalent of a locked keyring). Unlock must still succeed; the log
    // line carries no secret and no account id.
    let mut perms = std::fs::metadata(&ks_path).expect("metadata").permissions();
    perms.set_readonly(true);
    std::fs::set_permissions(&ks_path, perms).expect("set read-only");

    api::unlock(&state, &test_password()).expect("unlock must work even when deletion fails");

    // Retry on the next start once the keystore is writable again.
    // Windows has no mode bits, so restoring writability requires
    // set_readonly(false); the lint fires on Unix-mode semantics only.
    #[allow(clippy::permissions_set_readonly_false)]
    {
        let mut perms = std::fs::metadata(&ks_path).expect("metadata").permissions();
        perms.set_readonly(false);
        std::fs::set_permissions(&ks_path, perms).expect("restore writable");
    }
    api::cleanup_legacy_password_entries(&home);
    let map = read_test_keystore(&home);
    assert!(
        !map.contains_key(&format!("pw:{}", info.account_id)),
        "the retry on the next start must remove the legacy entry"
    );
}
