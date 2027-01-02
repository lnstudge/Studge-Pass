use anyhow::{Context, Result};
use studge_core::crypto::keys::AccountKey;
use studge_core::oplog::materialise;
use studge_core::storage::LocalStore;
use studge_core::vault::items::Item;
use zeroize::Zeroizing;

use crate::app::App;
use crate::config::Config;

pub fn load_session_pub(
    account_id: &str,
    device_id: [u8; 16],
    session_path: &std::path::PathBuf,
    now: u64,
) -> Result<(Zeroizing<[u8; 32]>, [u8; 16])> {
    crate::session::load_session(account_id, device_id, session_path, now)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .context("locked; run unlock")
}

pub fn load_items(app: &App, cfg: &Config) -> Result<(Vec<Item>, [u8; 16])> {
    let vault_hex = cfg.vault_id.clone().context("no vault")?;
    let mut vid = [0u8; 16];
    let vb = hex_decode(&vault_hex)?;
    vid.copy_from_slice(&vb);

    let account_id = cfg.account_id.clone().context("no account")?;
    let device_id_hex = cfg.device_id.clone().context("no device")?;
    let mut device_id = [0u8; 16];
    let db = hex_decode(&device_id_hex)?;
    device_id.copy_from_slice(&db);

    let session_path = app.home.join("session.bin");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (ak_bytes, sess_dev) =
        crate::session::load_session(&account_id, device_id, &session_path, now)?
            .context("locked; run unlock")?;
    if sess_dev != device_id {
        return Err(anyhow::anyhow!("session device mismatch"));
    }
    let account_key = AccountKey::from_bytes(*ak_bytes);

    let mut store = app.open_store()?;
    let aid = hex_decode(&account_id)?;
    let mut aidb = [0u8; 16];
    aidb.copy_from_slice(&aid);
    let bundle = store
        .get_bundle(&aidb)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .context("no bundle")?;

    // build dag (1.7: rejected ops are counted and surfaced, never silently
    // dropped; accepted marks are honoured so a removed device's accepted
    // ops stay visible)
    let devices = studge_core::account::device_registry_from_bundle(&account_key, &bundle)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let (dag, rejected) = load_dag_counted(&mut store, vid, &devices)?;
    if rejected > 0 {
        eprintln!(
            "warning: {rejected} op(s) failed verification and were not loaded; they remain on disk"
        );
    }
    // K2: every stored vault key is unwrapped and verified against its key
    // id (legacy rows are re-keyed); each op opens with the key it names.
    let ring = studge_core::oplog::load_vault_keyring(&mut store, &account_key, &vid, &dag)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let state = materialise(&dag, &ring).map_err(|e| anyhow::anyhow!("{e}"))?;
    let items: Vec<Item> = state.items().cloned().collect();
    let _ = bundle;
    Ok((items, vid))
}

/// 1.7: load the DAG from the store. Ops this device already verified and
/// accepted (S2-C.6 marks) are never re-judged by revocation time on reopen;
/// signatures are still checked on both paths. A rejected op is NOT silently
/// dropped: it stays on disk, the other ops still load, and the count is
/// returned so the caller surfaces it.
pub fn load_dag_counted<S: studge_core::storage::LocalStore>(
    store: &mut S,
    vault_id: [u8; 16],
    devices: &studge_core::oplog::devices::DeviceRegistry,
) -> Result<(studge_core::oplog::Dag, usize)> {
    let accepted: std::collections::BTreeSet<studge_core::oplog::op::OpHash> = store
        .list_accepted_ops(&vault_id)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .into_iter()
        .collect();
    let mut dag = studge_core::oplog::Dag::new(vault_id);
    let mut rejected = 0usize;
    let ops = store
        .list_ops(&vault_id)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    for op in ops {
        let hash = op.hash().map_err(|e| anyhow::anyhow!("{e}"))?;
        let result = if accepted.contains(&hash) {
            dag.add_accepted(op, devices)
        } else {
            dag.add(op, devices)
        };
        match result {
            Ok(_) => {
                if !accepted.contains(&hash) {
                    // Persist the acceptance so a later reopen never
                    // re-judges this op by revocation time.
                    store
                        .mark_op_accepted(&vault_id, &hash)
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                }
            }
            Err(_) => rejected += 1,
        }
    }
    Ok((dag, rejected))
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

/// Maps a store error to a clear CLI message. `UnknownParent` means the
/// write was prepared from history that has since been replaced (a restore,
/// or another writer) — the store's compare-and-swap guard refused it and
/// wrote nothing; say so plainly instead of showing the raw core error.
pub fn map_store_err(e: studge_core::CoreError) -> anyhow::Error {
    match e {
        studge_core::CoreError::UnknownParent => anyhow::anyhow!(
            "the vault changed while this write was being prepared; retry the action"
        ),
        other => anyhow::anyhow!("{other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use studge_core::crypto::keys::VaultKey;
    use studge_core::crypto::signing::{
        DeviceCertificate, DeviceRevocation, SigningKeyPair, Timestamp,
    };
    use studge_core::oplog::devices::DeviceRegistry;
    use studge_core::oplog::op::{Op, OpHash, OpKind};
    use studge_core::storage::{LocalStore, MemoryStore};

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_unix_seconds(secs).expect("ts")
    }

    struct Fixture {
        registry: DeviceRegistry,
        later: DeviceRegistry,
        vk: VaultKey,
        vault: [u8; 16],
        item: [u8; 16],
        id_a: [u8; 16],
        id_b: [u8; 16],
        device_a: SigningKeyPair,
        device_b: SigningKeyPair,
    }

    impl Fixture {
        fn new() -> Self {
            let identity = SigningKeyPair::from_seed([1u8; 32]);
            let device_a = SigningKeyPair::from_seed([2u8; 32]);
            let device_b = SigningKeyPair::from_seed([3u8; 32]);
            let account = [0xA1u8; 16];
            let id_a = [0x0Au8; 16];
            let id_b = [0x0Bu8; 16];
            let mut registry = DeviceRegistry::new(account, identity.public_bytes());
            let cert = DeviceCertificate::create(
                &identity,
                account,
                id_a,
                device_a.public_bytes(),
                ts(500),
            )
            .expect("cert");
            registry.certify(&cert, &ts(600)).expect("certify");
            let mut later = DeviceRegistry::new(account, identity.public_bytes());
            later.certify(&cert, &ts(600)).expect("certify later");
            let revocation =
                DeviceRevocation::create(&identity, account, id_a, ts(500), "test removal")
                    .expect("revocation");
            later.revoke(&revocation).expect("revoke");
            Self {
                registry,
                later,
                vk: VaultKey::from_bytes([3u8; 32]),
                vault: [0x22u8; 16],
                item: [0x33u8; 16],
                id_a,
                id_b,
                device_a,
                device_b,
            }
        }

        fn mk(
            &self,
            op_id: u8,
            parents: Vec<OpHash>,
            lamport: u64,
            created: i64,
            signer: &SigningKeyPair,
            dev: [u8; 16],
        ) -> studge_core::oplog::op::StoredOp {
            let env = Op::seal_payload(&self.vk, &self.vault, &self.item, OpKind::Create, b"")
                .expect("seal");
            Op::new(
                self.vault,
                [op_id; 16],
                parents,
                lamport,
                dev,
                ts(created),
                OpKind::Create,
                Some(self.item),
                env,
                studge_core::crypto::keys::vault_key_id(&self.vk, &self.vault),
            )
            .expect("op")
            .sign(signer)
            .expect("sign")
        }
    }

    /// 1.7: load_dag_counted counts rejected ops (they stay on disk, the
    /// valid ops still load), is stable across reopen, and honours the
    /// saved acceptance marks.
    #[test]
    fn load_dag_counted_counts_rejected_and_honours_marks() {
        let f = Fixture::new();
        let genesis = f.mk(1, vec![], 1, 1000, &f.device_a, f.id_a);
        let genesis_hash = genesis.hash().expect("hash");
        let bad = f.mk(2, vec![genesis_hash], 2, 1000, &f.device_b, f.id_b);
        let mut store = MemoryStore::new();
        store.put_op(&genesis).expect("put");
        store.put_op(&bad).expect("put");

        let (dag, rejected) = load_dag_counted(&mut store, f.vault, &f.registry).expect("load");
        assert_eq!(rejected, 1, "the bad op is counted, not silently dropped");
        assert_eq!(dag.len(), 1, "the valid op still loads");
        assert_eq!(
            store.list_ops(&f.vault).expect("list").len(),
            2,
            "the rejected op stays on disk"
        );

        let (dag2, rejected2) = load_dag_counted(&mut store, f.vault, &f.registry).expect("load2");
        assert_eq!(rejected2, 1, "reopen gives the same count");
        assert_eq!(dag2.len(), 1);

        assert_eq!(
            store.list_accepted_ops(&f.vault).expect("marks").len(),
            1,
            "the valid op was marked accepted"
        );
        let late_op = f.mk(3, vec![genesis_hash], 2, 1000, &f.device_a, f.id_a);
        store.put_op(&late_op).expect("put late");
        let (dag3, rejected3) = load_dag_counted(&mut store, f.vault, &f.later).expect("load3");
        assert_eq!(
            dag3.len(),
            1,
            "an accepted op is not re-judged after its device is revoked"
        );
        assert_eq!(rejected3, 2, "unaccepted ops are still refused");

        // Founder item 5: REOPEN after the device was removed.
        let (dag4, rejected4) =
            load_dag_counted(&mut store, f.vault, &f.later).expect("load4 reopen");
        assert_eq!(
            dag4.len(),
            1,
            "after reopen post-removal the accepted op is still visible"
        );
        assert_eq!(rejected4, 2);
        assert!(
            dag4.has(&genesis_hash),
            "the removed device's accepted op survived the reopen"
        );
    }
}
