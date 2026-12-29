//! `studge emergency …` — vault-scoped emergency access (SPEC §10.4, D-1205).
//!
//! Like `share` and `recovery`, these build the artifacts locally and print the
//! exact relay call (the CLI has no session transport yet). Grants are tracked
//! in a local `emergency.json` marker file.

use super::recovery::{hex_decode, hex_encode, hex_id16, load_context};
use crate::app::App;
use crate::config::Config;
use anyhow::{Context, Result};
use std::fs;
use studge_core::crypto::signing::Timestamp;
use studge_core::emergency::EmergencyGrant;
use studge_core::kt::KtEntry;

fn emergency_state_path(app: &App) -> std::path::PathBuf {
    app.home.join("emergency.json")
}

fn now() -> Result<Timestamp> {
    Timestamp::now().map_err(|e| anyhow::anyhow!("{e}"))
}

fn load_grants(app: &App) -> Result<Vec<serde_json::Value>> {
    let path = emergency_state_path(app);
    if !path.exists() {
        return Ok(Vec::new());
    }
    serde_json::from_str(&fs::read_to_string(&path).context("read emergency state")?)
        .context("parse emergency state")
}

fn save_grants(app: &App, grants: &[serde_json::Value]) -> Result<()> {
    fs::write(
        emergency_state_path(app),
        serde_json::to_string_pretty(grants).context("serialize")?,
    )
    .context("write emergency state")
}

/// `studge emergency grant --contact-entry <hexKtEntry> --vault <hex> --wait-days N`.
pub fn grant(contact_entry_hex: String, vault_hex: String, wait_days: u64) -> Result<()> {
    let app = App::new()?;
    let cfg = Config::load(&app.config_path)?;
    let ctx = load_context(&app, &cfg)?;
    let contact = KtEntry::from_cbor(&hex_decode(&contact_entry_hex)?)
        .map_err(|e| anyhow::anyhow!("bad contact KT entry: {e}"))?;
    let vault_id = hex_id16(&vault_hex)?;
    let mut store = app.open_store()?;
    // K2: load every stored vault key (verified against its key id); the
    // grant carries the write key. No DAG is needed to write a grant.
    let dag = studge_core::oplog::Dag::new(vault_id);
    let ring =
        studge_core::oplog::load_vault_keyring(&mut store, &ctx.account_key, &vault_id, &dag)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    let vk = ring.write_key().map_err(|e| anyhow::anyhow!("{e}"))?;
    let wait_seconds = wait_days
        .checked_mul(24 * 3600)
        .context("wait-days out of range")?;
    let grant = EmergencyGrant::create(
        &ctx.identity,
        ctx.account_id,
        &contact,
        vault_id,
        1, // key_epoch: the CLI tracks no rotations yet
        vk.as_bytes(),
        wait_seconds,
        &now()?,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    let full = grant.to_cbor().map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut grants = load_grants(&app)?;
    grants.push(serde_json::json!({
        "grant_id": hex_encode(&grant.grant_id),
        "contact_id": hex_encode(&grant.contact_id),
        "vault_id": hex_encode(&grant.vault_id),
        "key_epoch": grant.key_epoch,
        "wait_seconds": grant.wait_seconds,
        "revoked": false,
    }));
    save_grants(&app, &grants)?;
    println!("grant (hex): {}", hex_encode(&full));
    println!("grant_id: {}", hex_encode(&grant.grant_id));
    println!("(POST /v1/emergency/grants with this blob and your session token)");
    Ok(())
}

/// `studge emergency list`.
pub fn list() -> Result<()> {
    let app = App::new()?;
    let grants = load_grants(&app)?;
    if grants.is_empty() {
        println!("no grants");
        return Ok(());
    }
    for g in &grants {
        println!(
            "grant {} contact {} vault {} epoch {} wait {}s revoked {}",
            g["grant_id"],
            g["contact_id"],
            g["vault_id"],
            g["key_epoch"],
            g["wait_seconds"],
            g["revoked"]
        );
    }
    Ok(())
}

/// `studge emergency revoke --grant <hex>` — mark revoked locally; DELETE on the relay.
pub fn revoke(grant_hex: String) -> Result<()> {
    let app = App::new()?;
    let mut grants = load_grants(&app)?;
    let Some(g) = grants
        .iter_mut()
        .find(|g| g["grant_id"].as_str() == Some(&grant_hex))
    else {
        return Err(anyhow::anyhow!("grant not found locally"));
    };
    g["revoked"] = serde_json::json!(true);
    save_grants(&app, &grants)?;
    println!("revoked locally.");
    println!("(DELETE /v1/emergency/grants/{grant_hex} with your session token; if a request");
    println!(" was ever released, also rotate the vault key so old grants stop working)");
    Ok(())
}

/// `studge emergency request --grant <hex>` — contact side.
pub fn request(grant_hex: String) -> Result<()> {
    let _grant_id = hex_id16(&grant_hex)?;
    println!("(POST /v1/emergency/requests with {{\"grant_id\": \"{grant_hex}\"}} and your session token)");
    println!("then poll GET /v1/emergency/requests/<request_id> — the relay releases only after");
    println!("the waiting period and only if you were not rejected (R-1206)");
    Ok(())
}

/// `studge emergency reject --request <hex>` — owner side.
pub fn reject(request_hex: String) -> Result<()> {
    let _request_id = hex_id16(&request_hex)?;
    println!("(POST /v1/emergency/requests/{request_hex}/reject with your session token)");
    Ok(())
}

/// `studge emergency status` — local grants + relay hints.
pub fn status() -> Result<()> {
    list()?;
    println!("(relay-side: GET /v1/emergency/pending with your session token)");
    Ok(())
}
