//! OS credential-store access for the Secret Key and the device signing seed.
//!
//! The master password is never stored: it lives only in memory while the
//! vault is unlocked. Older versions wrote it to the keyring under
//! `pw:<account_id>`; `delete_stored_password` removes such legacy entries
//! on the next start.
//!
//! With the `test-keystore` feature (tests only, never in release builds) the
//! "keystore" is a JSON file under `$STUDGE_HOME/test-keystore.json`, exactly
//! like the CLI's test harness, so tests never touch the real OS keyring.

#[cfg(all(feature = "test-keystore", not(debug_assertions)))]
compile_error!("test-keystore feature is not allowed in release builds");

#[cfg(feature = "test-keystore")]
use std::collections::BTreeMap;
#[cfg(feature = "test-keystore")]
use std::path::PathBuf;
use zeroize::Zeroizing;

#[cfg(not(feature = "test-keystore"))]
const SERVICE: &str = "studge-pass-desktop";

/// Selects the platform credential store as keyring-core's default, exactly
/// like the CLI does. Without this every `Entry::new` fails with
/// `NoDefaultStore`, so the real (non-test) app could never read or write the
/// OS keyring at all. Called before every real store operation; setting the
/// same store twice is harmless.
#[cfg(not(feature = "test-keystore"))]
fn ensure_store() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use windows_native_keyring_store::Store;
        let store = Store::new().map_err(|e| e.to_string())?;
        keyring_core::set_default_store(store);
    }
    #[cfg(target_os = "macos")]
    {
        use apple_native_keyring_store::keychain;
        let store = keychain::Store::new().map_err(|e| e.to_string())?;
        keyring_core::set_default_store(store);
    }
    #[cfg(target_os = "linux")]
    {
        use linux_keyutils_keyring_store::Store;
        let store = Store::new().map_err(|e| e.to_string())?;
        keyring_core::set_default_store(store);
    }
    Ok(())
}

#[cfg(feature = "test-keystore")]
fn keystore_path() -> PathBuf {
    let home = std::env::var("STUDGE_HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join("test-keystore.json")
}

#[cfg(feature = "test-keystore")]
fn ks_load() -> BTreeMap<String, String> {
    let path = keystore_path();
    if let Ok(data) = std::fs::read(&path) {
        serde_json::from_slice(&data).unwrap_or_default()
    } else {
        BTreeMap::new()
    }
}

#[cfg(feature = "test-keystore")]
fn ks_save(map: &BTreeMap<String, String>) -> Result<(), String> {
    let path = keystore_path();
    let data = serde_json::to_vec(map).map_err(|e| e.to_string())?;
    std::fs::write(&path, data).map_err(|e| e.to_string())
}

#[cfg(feature = "test-keystore")]
fn store_set(key: &str, value: &str) -> Result<(), String> {
    let mut map = ks_load();
    map.insert(key.to_string(), value.to_string());
    ks_save(&map)
}

#[cfg(feature = "test-keystore")]
fn store_get(key: &str) -> Result<Option<String>, String> {
    Ok(ks_load().get(key).cloned())
}

#[cfg(not(feature = "test-keystore"))]
fn store_set(key: &str, value: &str) -> Result<(), String> {
    ensure_store()?;
    use keyring_core::{Entry, Error};
    let entry = Entry::new(SERVICE, key).map_err(|e: Error| e.to_string())?;
    entry.set_password(value).map_err(|e: Error| e.to_string())
}

#[cfg(not(feature = "test-keystore"))]
fn store_get(key: &str) -> Result<Option<String>, String> {
    ensure_store()?;
    use keyring_core::{Entry, Error};
    let entry = Entry::new(SERVICE, key).map_err(|e: Error| e.to_string())?;
    match entry.get_password() {
        Ok(v) => Ok(Some(v)),
        Err(Error::NoEntry) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// Stores the Secret Key (hex) for an account in the OS keyring.
pub fn store_secret_key(account_id_hex: &str, sk_hex: &str) -> Result<(), String> {
    store_set(&format!("sk:{account_id_hex}"), sk_hex)
}

/// Loads the Secret Key (hex) for an account, if present.
pub fn load_secret_key(account_id_hex: &str) -> Result<Option<Zeroizing<String>>, String> {
    Ok(store_get(&format!("sk:{account_id_hex}"))?.map(Zeroizing::new))
}

/// Deletes a legacy stored master password (`pw:<account_id>`), if present.
/// Older versions wrote the master password itself to the OS keyring; the
/// app never read it back and current versions never write it. Called on
/// every unlock so existing entries are removed on the next start. The
/// Secret Key (`sk:`) and device seed (`dev:`) entries are not touched.
pub fn delete_stored_password(account_id_hex: &str) -> Result<(), String> {
    store_delete(&format!("pw:{account_id_hex}"))
}

#[cfg(feature = "test-keystore")]
fn store_delete(key: &str) -> Result<(), String> {
    let mut map = ks_load();
    map.remove(key);
    ks_save(&map)
}

#[cfg(not(feature = "test-keystore"))]
fn store_delete(key: &str) -> Result<(), String> {
    ensure_store()?;
    use keyring_core::{Entry, Error};
    let entry = Entry::new(SERVICE, key).map_err(|e: Error| e.to_string())?;
    match entry.delete_credential() {
        Ok(()) => Ok(()),
        Err(Error::NoEntry) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// Stores the device signing seed (hex) for an account in the OS keyring.
pub fn store_device_seed(account_id_hex: &str, seed_hex: &str) -> Result<(), String> {
    store_set(&format!("dev:{account_id_hex}"), seed_hex)
}

/// Loads the device signing seed (hex) for an account, if present.
pub fn load_device_seed(account_id_hex: &str) -> Result<Option<Zeroizing<String>>, String> {
    Ok(store_get(&format!("dev:{account_id_hex}"))?.map(Zeroizing::new))
}

/// Removes all entries (account deletion path).
pub fn delete_entries(account_id_hex: &str) -> Result<(), String> {
    store_delete(&format!("sk:{account_id_hex}"))?;
    store_delete(&format!("pw:{account_id_hex}"))?;
    store_delete(&format!("dev:{account_id_hex}"))?;
    Ok(())
}
