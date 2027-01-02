use anyhow::{Context, Result};
use clap::Args;
use studge_core::crypto::keys::AccountKey;
use studge_core::crypto::random;
use studge_core::crypto::signing::SigningKeyPair;
use studge_core::oplog::head::VaultHead;
use studge_core::oplog::op::{Op, OpKind};
use studge_core::storage::LocalStore;
use studge_core::vault::items::{Item, ItemKind, UrlMatch};

use crate::app::App;
use crate::config::Config;
use crate::vault_util;

#[derive(Args, Debug)]
pub struct AddLoginArgs {
    #[arg(long)]
    pub title: Option<String>,
    #[arg(long)]
    pub username: Option<String>,
    #[arg(long)]
    pub url: Option<String>,
    #[arg(long)]
    pub password_stdin: bool,
}

pub fn run_with(args: AddLoginArgs) -> Result<()> {
    let app = App::new()?;
    let cfg = Config::load(&app.config_path)?;
    let account_id = cfg.account_id.clone().context("no account")?;
    let device_id_hex = cfg.device_id.clone().context("no device")?;
    let mut device_id = [0u8; 16];
    let db = hex_decode(&device_id_hex)?;
    device_id.copy_from_slice(&db);
    let vault_id_hex = cfg.vault_id.clone().context("no vault")?;
    let mut vault_id = [0u8; 16];
    let vb = hex_decode(&vault_id_hex)?;
    vault_id.copy_from_slice(&vb);

    let seed_hex = cfg.device_key_seed.clone().context("no device key")?;
    let seed_bytes = hex_decode(&seed_hex)?;
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&seed_bytes);
    let device_key = SigningKeyPair::from_seed(seed);

    let now = studge_core::crypto::signing::Timestamp::now().map_err(|e| anyhow::anyhow!("{e}"))?;

    let title = args.title.unwrap_or_else(|| "Login".to_string());
    let username = args.username.unwrap_or_default();
    let url = args.url.clone().unwrap_or_default();

    let password = if args.password_stdin {
        let mut line = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut line).context("read stdin")?;
        line.trim_end_matches('\n')
            .trim_end_matches('\r')
            .to_string()
    } else {
        rpassword::prompt_password("Item password: ").context("read password")?
    };

    let item_id: [u8; 16] = random::array().map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut item = Item::new(item_id, vault_id, ItemKind::Login, now.clone())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    item.set_field("title", &title, &now)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if !username.is_empty() {
        item.set_field("username", &username, &now)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    if !password.is_empty() {
        item.set_field("password", &password, &now)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    if !url.is_empty() {
        item.add_url(&url, UrlMatch::ExactHost, &now)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    }

    // load account key from session
    let session_path = app.home.join("session.bin");
    let (ak_bytes, _) =
        vault_util::load_session_pub(&account_id, device_id, &session_path, now_unix())?;
    let account_key = AccountKey::from_bytes(*ak_bytes);
    let mut store = app.open_store()?;
    let aid = hex_decode(&account_id)?;
    let mut aidb = [0u8; 16];
    aidb.copy_from_slice(&aid);
    let bundle = store
        .get_bundle(&aidb)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .context("no bundle")?;
    // build dag to get parents/lamport (1.7: rejected ops are counted and
    // surfaced, never silently dropped)
    let devices = studge_core::account::device_registry_from_bundle(&account_key, &bundle)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let (mut dag, rejected) = vault_util::load_dag_counted(&mut store, vault_id, &devices)?;
    if rejected > 0 {
        eprintln!(
            "warning: {rejected} op(s) failed verification and were not loaded; they remain on disk"
        );
    }
    // K2: load every stored vault key (verified against its key id); new
    // ops are written with the ring's write key.
    let ring = studge_core::oplog::load_vault_keyring(&mut store, &account_key, &vault_id, &dag)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let vk = ring.write_key().map_err(|e| anyhow::anyhow!("{e}"))?;
    let parents: Vec<_> = dag.heads().to_vec();
    let lamport = dag.lamport_max() + 1;

    let item_id_copy = item_id;
    let payload = item
        .to_payload_bytes()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let envelope = Op::seal_payload(vk, &vault_id, &item_id_copy, OpKind::Create, &payload)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let op_id: [u8; 16] = random::array().map_err(|e| anyhow::anyhow!("{e}"))?;
    let stored = Op::new(
        vault_id,
        op_id,
        parents.clone(),
        lamport,
        device_id,
        now.clone(),
        OpKind::Create,
        Some(item_id_copy),
        envelope,
        studge_core::crypto::keys::vault_key_id(vk, &vault_id),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?
    .sign(&device_key)
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    // 1.7: verify first, then store — an op the DAG refuses never reaches
    // the store, and the caller gets a specific error.
    dag.add(stored.clone(), &devices)
        .map_err(|e| anyhow::anyhow!("op failed verification and was not stored: {e}"))?;
    let hash = stored.hash().map_err(|e| anyhow::anyhow!("{e}"))?;

    // update head (the verified dag already contains the new op)
    let head = VaultHead::create(
        &device_key,
        vault_id,
        device_id,
        dag.heads(),
        dag.len() as u64,
        dag.lamport_max(),
        now,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    // S3 B1 (2026-12-30c): op, acceptance mark and head in ONE guarded
    // transaction — a write prepared from replaced history is refused with a
    // clear error and writes nothing, never silently lost as an orphan op.
    store
        .commit_sync_point(&vault_id, &[stored], Some(&head), None, &[hash])
        .map_err(vault_util::map_store_err)?;

    println!("Added login: {}", title);
    Ok(())
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err(anyhow::anyhow!("bad hex"));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| anyhow::anyhow!("bad hex"))?);
    }
    Ok(out)
}
