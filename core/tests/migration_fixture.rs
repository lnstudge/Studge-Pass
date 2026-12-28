//! 1.9b (founder): migrate a REAL v1 database file written by the real
//! code at main 56462664 (commit 5646266, fake demo data only — demo keys
//! from fixed seeds, no secrets), then prove the migrated vault syncs and
//! a second device gets every item.
//!
//! The fixture `tests/fixtures/v1-real-database.sqlite` was produced by
//! the real v1 `SqliteStore` (schema version 1) with six chained ops
//! (three items, each created then updated) and one head, all signed by
//! the demo device key `SigningKeyPair::from_seed([2u8; 32])` and sealed
//! under the demo vault key `VaultKey::from_bytes([3u8; 32])`.

use std::collections::BTreeSet;

use studge_core::crypto::keys::VaultKey;
use studge_core::crypto::signing::{DeviceCertificate, SigningKeyPair, Timestamp};
use studge_core::oplog::{materialise, Dag, DeviceRegistry, OpHash};
use studge_core::storage::{LocalStore, SqliteStore, SCHEMA_VERSION};
use studge_core::sync::engine::VaultSyncState;
use studge_core::sync::{MemoryTransport, SyncEngine, SyncStateRecord};

const VAULT: [u8; 16] = [0x22; 16];
const ACCOUNT: [u8; 16] = [0xA1; 16];
const DEVICE_A: [u8; 16] = [0xD1; 16];
const DEVICE_B: [u8; 16] = [0xD2; 16];

fn at(text: &str) -> Timestamp {
    Timestamp::parse(text).expect("timestamp")
}

fn demo_registry() -> (DeviceRegistry, SigningKeyPair, SigningKeyPair) {
    let identity = SigningKeyPair::from_seed([1u8; 32]);
    let device_a = SigningKeyPair::from_seed([2u8; 32]);
    let device_b = SigningKeyPair::from_seed([4u8; 32]);
    let mut registry = DeviceRegistry::new(ACCOUNT, identity.public_bytes());
    for (id, key) in [(DEVICE_A, &device_a), (DEVICE_B, &device_b)] {
        let cert = DeviceCertificate::create(
            &identity,
            ACCOUNT,
            id,
            key.public_bytes(),
            at("2026-11-05T09:00:00Z"),
        )
        .expect("cert");
        registry
            .certify(&cert, &at("2026-11-05T09:30:00Z"))
            .expect("certify");
    }
    (registry, device_a, device_b)
}

fn expected_titles(state: &studge_core::oplog::VaultState) -> Vec<String> {
    let mut titles: Vec<String> = state
        .items()
        .map(|item| item.field("title").unwrap_or("<none>").to_string())
        .collect();
    titles.sort();
    titles
}

#[test]
fn real_v1_database_migrates_and_syncs_to_a_second_device() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/v1-real-database.sqlite"
    );
    let mut tmp = std::env::temp_dir();
    tmp.push(format!(
        "studge-migrate-fixture-{}.sqlite",
        std::process::id()
    ));
    std::fs::copy(fixture, &tmp).expect("copy fixture");

    // 1. The real v1 file opens with this build and is stamped v3; all
    //    v1 data (ops, head) is kept; no sync record existed in v1.
    let (registry, device_a, device_b) = demo_registry();
    let vk = VaultKey::from_bytes([3u8; 32]);
    let mut dag = Dag::new(VAULT);
    let mut accepted: BTreeSet<OpHash> = BTreeSet::new();
    {
        let store = SqliteStore::open(&tmp).expect("migrated open");
        assert_eq!(store.schema_version().expect("schema"), SCHEMA_VERSION);
        assert_eq!(SCHEMA_VERSION, 3, "this build writes schema v3 (K2)");
        assert_eq!(
            store.count_ops(&VAULT).expect("count"),
            6,
            "all v1 ops kept"
        );
        assert!(
            store.get_head(&VAULT).expect("head").is_some(),
            "v1 head kept"
        );
        assert!(
            store.get_sync_state(&VAULT).expect("sync").is_none(),
            "v1 had no sync record"
        );
        // 2. Every op verifies against the demo registry and materialises
        //    to the three fixture items.
        for op in store.list_ops(&VAULT).expect("list ops") {
            let hash = op.hash().expect("hash");
            dag.add(op, &registry).expect("op verifies after migration");
            accepted.insert(hash);
        }
    }
    let state = materialise(&dag, &vk).expect("materialise migrated vault");
    assert_eq!(
        expected_titles(&state),
        vec![
            "Fixture Item 0".to_string(),
            "Fixture Item 1".to_string(),
            "Fixture Item 2".to_string()
        ],
        "all three items readable after migration"
    );
    assert_eq!(state.conflicts().len(), 0, "linear fixture history");

    // 3. The migrated vault syncs: device A pushes every op and a head,
    //    device B pulls them and materialises the same three items.
    let engine = SyncEngine::new(registry);
    let mut transport = MemoryTransport::new();
    let record = SyncStateRecord {
        pending: vec![],
        clock_held: vec![],
        last_pull_cursor: None,
        is_tofu: true,
        pinned_head: None,
        head_unpublished: false,
    };
    let mut state_a = VaultSyncState::from_record(record, dag, accepted);
    // 1.3: the queue must hold every local op the relay has not confirmed.
    state_a.enqueue_unconfirmed(&BTreeSet::new());
    let r_a = engine
        .sync(
            VAULT,
            &mut state_a,
            &mut transport,
            &device_a,
            DEVICE_A,
            at("2026-11-05T11:00:00Z"),
        )
        .expect("device A sync");
    assert_eq!(r_a.pushed, 6, "all six migrated ops pushed");
    assert!(r_a.head_advanced, "head published");

    let mut state_b = VaultSyncState::new(VAULT);
    let r_b = engine
        .sync(
            VAULT,
            &mut state_b,
            &mut transport,
            &device_b,
            DEVICE_B,
            at("2026-11-05T11:01:00Z"),
        )
        .expect("device B sync");
    assert_eq!(r_b.pulled, 6, "second device pulled every op");
    let state_b_materialised = materialise(state_b.dag(), &vk).expect("materialise on B");
    assert_eq!(
        expected_titles(&state_b_materialised),
        vec![
            "Fixture Item 0".to_string(),
            "Fixture Item 1".to_string(),
            "Fixture Item 2".to_string()
        ],
        "second device gets every item"
    );

    let _ = std::fs::remove_file(&tmp);
}

/// K2: a storage-schema-v2 database written by the pre-K2 code (main
/// 392ed63 - the same database code as 18f53ce) migrates to v3 in one
/// transaction. Its vault-key row carries no key id (computing one needs
/// the unwrapped key), so it migrates under the legacy sentinel and is
/// re-keyed at first unlock.
#[test]
fn real_v2_database_migrates_and_rekeys_its_vault_key() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/v2-real-database.sqlite"
    );
    let mut tmp = std::env::temp_dir();
    tmp.push(format!(
        "studge-migrate-v2-fixture-{}.sqlite",
        std::process::id()
    ));
    std::fs::copy(fixture, &tmp).expect("copy fixture");

    let (registry, _device_a, _device_b) = demo_registry();
    let ak = studge_core::crypto::keys::AccountKey::from_bytes([5u8; 32]);
    let vk = VaultKey::from_bytes([3u8; 32]);
    let expected_kid = studge_core::crypto::keys::vault_key_id(&vk, &VAULT);

    {
        let mut store = SqliteStore::open(&tmp).expect("migrated open");
        assert_eq!(store.schema_version().expect("schema"), 3, "stamped v3");
        assert_eq!(
            store.count_ops(&VAULT).expect("count"),
            2,
            "both v2 ops kept"
        );
        assert!(
            store.get_head(&VAULT).expect("head").is_some(),
            "v2 head kept"
        );

        // The pre-v3 key row migrated under the legacy sentinel.
        let rows = store.list_vault_keys(&VAULT).expect("list keys");
        assert_eq!(rows.len(), 1, "one key row");
        assert_eq!(
            rows[0].0,
            studge_core::storage::LEGACY_VAULT_KEY_ID,
            "legacy sentinel"
        );

        // Build the DAG from the migrated ops (signed by the demo device).
        let mut dag = Dag::new(VAULT);
        for op in store.list_ops(&VAULT).expect("list ops") {
            dag.add(op, &registry).expect("op verifies after migration");
        }

        // First unlock: the ring unwraps the row, recomputes its key id and
        // re-keys it in one transaction.
        let ring = studge_core::oplog::load_vault_keyring(&mut store, &ak, &VAULT, &dag)
            .expect("load keyring");
        assert_eq!(
            ring.key_ids(),
            vec![expected_kid],
            "re-keyed under the computed id"
        );

        let rows = store.list_vault_keys(&VAULT).expect("list after rekey");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, expected_kid, "sentinel row replaced");
        assert!(
            store
                .get_vault_key(&VAULT, &studge_core::storage::LEGACY_VAULT_KEY_ID)
                .expect("sentinel gone")
                .is_none(),
            "no row left under the sentinel"
        );

        // The migrated vault materialises through the ring (the fixture ops
        // are version-1 ops, so this also exercises first-key identification
        // from the genesis op).
        let state = materialise(&dag, &ring).expect("materialise migrated vault");
        assert_eq!(
            expected_titles(&state),
            vec!["Fixture V2 Item".to_string()],
            "the migrated item is readable"
        );
    }
    let _ = std::fs::remove_file(&tmp);
}

/// K2: the v2 -> v3 migration runs in ONE transaction. A fault in the
/// middle (here: a conflicting table name that makes the ALTER TABLE
/// fail) must leave the old database completely unchanged.
#[test]
fn a_fault_in_the_middle_of_the_migration_leaves_the_old_database_unchanged() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/v2-real-database.sqlite"
    );
    let mut tmp = std::env::temp_dir();
    tmp.push(format!(
        "studge-migrate-v2-fault-{}.sqlite",
        std::process::id()
    ));
    std::fs::copy(fixture, &tmp).expect("copy fixture");

    // Inject the fault: a table that collides with the migration's
    // temporary rename target.
    {
        let conn = rusqlite::Connection::open(&tmp).expect("open raw");
        conn.execute_batch("CREATE TABLE vault_keys_pre_v3 (x INTEGER);")
            .expect("inject fault");
    }

    // The migration must fail...
    assert!(
        SqliteStore::open(&tmp).is_err(),
        "migration must fail on the injected fault"
    );

    // ...and leave the old database completely unchanged.
    {
        let conn = rusqlite::Connection::open(&tmp).expect("open raw");
        let version: Vec<u8> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .expect("version");
        assert_eq!(version, 2u32.to_be_bytes().to_vec(), "still stamped v2");
        let mut stmt = conn
            .prepare("PRAGMA table_info(vault_keys)")
            .expect("pragma");
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .expect("cols")
            .map(|c| c.expect("col"))
            .collect();
        assert_eq!(
            cols,
            vec!["vault_id".to_string(), "envelope".to_string()],
            "old vault_keys shape kept"
        );
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM ops", [], |r| r.get(0))
            .expect("ops");
        assert_eq!(n, 2, "ops untouched");
        let keys: i64 = conn
            .query_row("SELECT COUNT(*) FROM vault_keys", [], |r| r.get(0))
            .expect("keys");
        assert_eq!(keys, 1, "key row untouched");
        // Remove the fault again.
        conn.execute_batch("DROP TABLE vault_keys_pre_v3;")
            .expect("remove fault");
    }

    // With the fault gone the same file migrates cleanly.
    let store = SqliteStore::open(&tmp).expect("migrated open after fault removed");
    assert_eq!(store.schema_version().expect("schema"), 3);
    let _ = std::fs::remove_file(&tmp);
}
