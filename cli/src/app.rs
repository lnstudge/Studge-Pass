use anyhow::{Context, Result};
use std::path::PathBuf;
use studge_core::storage::SqliteStore;

pub struct App {
    pub home: PathBuf,
    pub store_path: PathBuf,
    pub config_path: PathBuf,
}

impl App {
    pub fn new() -> Result<Self> {
        let home = if let Ok(v) = std::env::var("STUDGE_HOME") {
            PathBuf::from(v)
        } else {
            let base = std::env::var("HOME")
                .or_else(|_| std::env::var("USERPROFILE"))
                .unwrap_or_else(|_| ".".to_string());
            PathBuf::from(base).join(".studge")
        };
        std::fs::create_dir_all(&home).context("create home")?;
        let store_path = home.join("studge.db");
        let config_path = home.join("config.json");
        Ok(Self {
            home,
            store_path,
            config_path,
        })
    }

    /// B3 (2027-01-01b): open the EXISTING vault file only — never creates
    /// one. Every command except init uses this, so a deleted vault file
    /// can never silently turn into a new empty database.
    pub fn open_store(&self) -> Result<SqliteStore> {
        SqliteStore::open_existing(&self.store_path).context("open store")
    }

    /// B3: the one open that may create the vault file — init only.
    pub fn create_store(&self) -> Result<SqliteStore> {
        SqliteStore::open(&self.store_path).context("open store")
    }
}
